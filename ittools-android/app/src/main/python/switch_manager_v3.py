"""Keith's Ethernet Tools 3.0 - read-only, authorized Cisco switch reporting.

No configuration changes: only terminal pagination changes are issued, and restored
on exit. CDP discovery remains handled by the main app. All switch actions use SSH.
"""
from __future__ import annotations
import base64
import csv
import datetime as dt
import hashlib
import html
import io
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import time
from email.message import EmailMessage
from fiber_capture import (CAPTURE_FIBER_COMMANDS, capture_summary, load_previous, save_snapshot)
from capture_commands import is_safe_capture_command
from connection_transport import checked_transport, CiscoTelnetShell
from legacy_ssh_kex import (
    LegacyKexApprovals, approved_for_fallback, is_kex_negotiation_failure,
    modern_transport_factory, approved_legacy_transport_factory, connect_with_opt_in,
)

CAPTURE_COMMANDS = [
    'term len 0',
    'show mac address-table dynamic',
    'show mac address-table',
    'show etherchannel summary',
    'show etherchannel port-channel',
    'show interfaces port-channel',
    'show interfaces status',
    'show power inline',
    'sh ip int bri',
    'sho run',
    'show environment all',
    'sho env',
    'sho log last 9000',
    'sho log',
    'term len 24',
]

# Maintain the original 15-command base report and its tests, but gather
# additional physical/fiber diagnostics before resetting terminal pagination.
CAPTURE_ALL_COMMANDS = CAPTURE_COMMANDS[:-1] + list(CAPTURE_FIBER_COMMANDS) + CAPTURE_COMMANDS[-1:]

CHANNEL_COMMANDS = [
    'show etherchannel summary',
    'show etherchannel port-channel',
    'show interfaces port-channel',
    'show mac address-table dynamic',
    'show mac address-table',
]
PORT_COMMANDS = lambda iface: [
    f'show running-config interface {iface}',
    f'show interfaces {iface}',
    f'show interfaces {iface} status',
    f'show interfaces {iface} switchport',
    f'show power inline {iface} detail',
    f'show mac address-table interface {iface}',
]
DOWN_COMMANDS = [
    'show interfaces status',
    'show ip interface brief',
    'show logging',
]

SWITCH_PLATFORMS_V3 = ('Cisco IOS / IOS-XE',)


def safe_switch_name(value: str) -> str:
    """Use filesystem-safe, unambiguous switch names for report files."""
    text = re.sub(r'[^A-Za-z0-9._-]+', '_', value.strip()).strip('._-')
    return text[:70] or 'switch'


def report_file_path(folder: Path, switch: str, now: dt.datetime | None = None) -> Path:
    """Use 'switch-month-date.txt' without overwriting existing reports."""
    now = now or dt.datetime.now()
    folder.mkdir(parents=True, exist_ok=True)
    stem = f'{safe_switch_name(switch)}-{now.month:02d}-{now.day:02d}'
    file = folder / (stem + '.txt')
    i = 2
    while file.exists():
        file = folder / f'{stem}-{i}.txt'
        i += 1
    return file


def scrub_terminal(text: str) -> str:
    return re.sub(r'\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\\\)', '', text).replace('\r', '')


def redact_sensitive(text: str) -> str:
    """Conservative best-effort: never promise it catches all proprietary secret formats."""
    out = []
    key = re.compile(r'\b(password|secret|community|private-key|passphrase|pre-shared-key|key-string|auth-key|snmp-server user|radius-server key|tacacs-server key|crypto isakmp key|key 7)\b', re.I)
    for line in text.splitlines():
        if key.search(line) and not line.startswith('====='):
            out.append('[REDACTED: POSSIBLE CREDENTIAL / KEY]')
        else:
            out.append(line)
    return '\n'.join(out)


def _clean_interface(port: str) -> str:
    port = port.strip().strip(',')
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9/._:-]{0,55}', port):
        raise ValueError('Enter a valid switch interface (for example Gi1/0/24).')
    return port


def _canonical_port(port: str) -> str:
    port = port.strip().lower()
    for pattern, repl in [('^gigabitethernet','gi'),('^tengigabitethernet','te'),('^twentyfivegige','tw'),('^fortygigabitethernet','fo'),('^hundredgigabitethernet','hu'),('^fastethernet','fa'),('^ethernet','eth'),('^port-channel','po'),('^portchannel','po')]:
        port = re.sub(pattern, repl, port)
    return port


def _channel_number(interface: str) -> str | None:
    match = re.match(r'(?i)^(?:Po|Port-channel)\s*(\d+)(?:\b|$)', interface.strip())
    return match.group(1) if match else None


def parse_etherchannel_summary(output: str) -> list[dict]:
    """Read Cisco `show etherchannel summary`, including wrapped member lines."""
    groups: list[dict] = []
    current = None
    for raw in scrub_terminal(output).splitlines():
        # 1 Po1(SU) LACP Gi1/0/1(P) Gi1/0/2(P)
        m = re.match(r'^\s*(\d+)\s+(Po\d+)\s*\(([^)]*)\)\s+(LACP|PAgP|[-a-zA-Z]+)\s*(.*)$', raw, re.I)
        if m:
            current = {'id': m.group(1), 'port_channel':m.group(2), 'flags':m.group(3),
                       'protocol':m.group(4), 'members':[], 'macs':[]}
            groups.append(current)
            rest = m.group(5)
        elif current and re.match(r'^\s+(?:[A-Za-z]+\d+(?:/\d+)+\([^)]*\)\s*)+$', raw):
            rest = raw
        else:
            continue
        for member, flag in re.findall(r'([A-Za-z][A-Za-z0-9/._:-]+)\(([A-Za-z]*)\)', rest):
            if member.lower().startswith('po'): continue
            current['members'].append({'port':member,'state':flag})
    return groups


# Complete 48-bit MAC addresses from Cisco, Windows and common device inventories.
# Keep the original CLI spelling in report rows, but normalize for de-duplication.
_MAC_TOKEN = r"(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|(?:[0-9a-f]{2}:){5}[0-9a-f]{2}|(?:[0-9a-f]{2}-){5}[0-9a-f]{2}|[0-9a-f]{12}"
_MAC_TABLE_ROW = re.compile(
    r"^\s*(?:\*\s*)?(\d{1,4}|All)\s+("+_MAC_TOKEN+r")\s+\S+\s+([A-Za-z][A-Za-z0-9/.,_:-]+)", re.I)


def parse_mac_table(output: str) -> list[dict]:
    """Extract learned MACs across xx:xx, xx-xx, xxxx.xxxx and 12-digit formats.

    Matching is case-insensitive and ignores separators; duplicate entries
    printed in multiple formats by a switch count only once per VLAN/port.
    """
    rows = []; seen = set()
    for line in scrub_terminal(output).splitlines():
        m = _MAC_TABLE_ROW.search(line)
        if not m:
            continue
        vlan, mac, port = m.groups()
        normalized = re.sub(r"[^0-9a-f]", "", mac.lower())
        if len(normalized) != 12:
            continue
        key=(vlan.lower(), normalized, _canonical_port(port))
        if key in seen:continue
        seen.add(key)
        rows.append({'vlan':vlan, 'mac':mac.lower(), 'port':port})
    return rows


def parse_portchannel_interface_macs(output: str) -> dict[str,str]:
    """Hardware interface MACs from `show interfaces port-channel` (not learned MACs)."""
    result={};current=None
    for line in scrub_terminal(output).splitlines():
        m=re.match(r'^\s*(Port-channel\d+|Po\d+)\s+is\s+',line,re.I)
        if m: current=_channel_number(m.group(1))
        a=re.search(r'(?i)\baddress is\s+('+_MAC_TOKEN+r')(?=\s|$|\()',line)
        if current and a:result[current]=a.group(1).lower()
    return result


def channel_mac_rows(groups: list[dict], macs: list[dict], interface_macs: dict[str,str] | None = None) -> list[dict]:
    """Report MACs actually learned on Po; do NOT attribute Po MACs to a specific member."""
    rows = []
    interface_macs = interface_macs or {}
    for g in groups:
        logical = g['port_channel']
        learned=[m for m in macs if _channel_number(m['port']) == _channel_number(logical)]
        members=', '.join(f"{m['port']}({m['state']})" for m in g['members']) or '(none advertised)'
        if not learned:
            rows.append({'channel':logical, 'status':g['flags'], 'protocol':g['protocol'],
                         'members':members, 'interface_mac':interface_macs.get(_channel_number(logical),''), 'vlan':'', 'mac':'Not in MAC table', 'learned_on':''})
        else:
            for m in learned:
                rows.append({'channel':logical, 'status':g['flags'], 'protocol':g['protocol'],
                             'members':members, 'interface_mac':interface_macs.get(_channel_number(logical),''), 'vlan':m['vlan'], 'mac':m['mac'], 'learned_on':m['port']})
    return rows


def parse_interface_status(output: str) -> list[dict]:
    """Parse Cisco interface `show interfaces status`: tolerate variable columns."""
    rows=[]
    for line in scrub_terminal(output).splitlines():
        if not line.strip() or re.match(r'^\s*(Port\s+Name\s+Status|--+)',line,re.I):continue
        # status is reliable token, unlike free text interface description.
        m=re.match(r'^\s*([A-Za-z]+\d+(?:[/.:]\d+)*(?:\.\d+)?)\s+(.*?)\s+(connected|notconnect|disabled|err-disabled|inactive|monitoring|sfpAbsent|suspended|up|down|linkFlap)\s+(\S+)(?:\s+.*)?$',line,re.I)
        if not m:continue
        rows.append({'port':m.group(1), 'status':m.group(3).lower(), 'vlan':m.group(4), 'description':m.group(2).strip()})
    return rows


def parse_interface_oper_state(output: str, port: str) -> str:
    """Match short or long Cisco interface spelling before reporting UP/DOWN."""
    target=_canonical_port(port)
    for line in scrub_terminal(output).splitlines():
        m=re.match(r'^\s*([A-Za-z]+\d+(?:[/.:]\d+)*(?:\.\d+)?)\s+is\s+'
                   r'(administratively down|up|down|reset|err-disabled)\s*,\s*'
                   r'line protocol is\s+(up|down)',line,re.I)
        if not m or _canonical_port(m.group(1)) != target:
            continue
        physical=m.group(2).lower(); protocol=m.group(3).lower()
        if physical=='administratively down':return 'ADMIN DOWN'
        if physical=='up' and protocol=='up':return 'LINK UP / protocol UP'
        if physical=='up' and protocol=='down':return 'LINK UP / protocol DOWN'
        if physical=='down':return 'LINK DOWN / protocol '+protocol.upper()
        return 'LINK '+physical.upper()+' / protocol '+protocol.upper()
    return 'NOT VERIFIED: switch did not return an identifiable interface status'


def parse_ip_brief(output: str) -> dict[str,dict]:
    """Cisco admin down is explicit; protocol down may be physical or line protocol."""
    states={}
    for line in scrub_terminal(output).splitlines():
        m=re.match(r'^\s*([A-Za-z]+\d+(?:[/.:]\d+)*(?:\.\d+)?)\s+\S+\s+\S+\s+\S+\s+(administratively down|up|down)\s+(up|down)\s*$',line,re.I)
        if m:states[_canonical_port(m.group(1))]={'admin_up':m.group(2).lower()!='administratively down','oper_up':m.group(2).lower()=='up' and m.group(3).lower()=='up'}
    return states


def parse_log_up_events(output: str, now: dt.datetime | None = None) -> dict[str, dt.datetime]:
    """Only clock timestamps within 7 days; ignore boot-relative / unsynchronized logs."""
    now = now or dt.datetime.now()
    results={}
    months='Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()
    for line in scrub_terminal(output).splitlines():
        # Require an explicit interface link-UP/syslog event rather than arbitrary 'up' text.
        evt=re.search(r'(?i)%((?:LINK|LINEPROTO)-\d+-(?:UPDOWN|CHANGED)):\s*(?:Line protocol on )?Interface\s+([A-Za-z]+\d+(?:[/.:]\d+)*(?:\.\d+)?),\s*changed state to up\b',line)
        if not evt:continue
        prefix=line[:evt.start()].strip()
        # Cisco clock syntax: 'Oct 12 08:20:00.000', '*Oct 12 08:20:00'; with year optionally.
        ts=re.search(r'(?i)(?:^|\s)\*?('+'|'.join(months)+r')\s+(\d{1,2})\s+(?:(\d{4})\s+)?(\d{2}):(\d{2}):(\d{2})', ' '+prefix)
        if not ts:continue
        # A leading '*' in Cisco timestamps means the clock is not synchronized.
        # Such entries cannot prove a seven-day window.
        if '*' in ts.group(0):continue
        month=months.index(ts.group(1).title())+1;day=int(ts.group(2))
        year=int(ts.group(3)) if ts.group(3) else now.year
        try:when=dt.datetime(year,month,day,int(ts.group(4)),int(ts.group(5)),int(ts.group(6)))
        except ValueError:continue
        if when > now + dt.timedelta(minutes=5) and not ts.group(3):
            try:when=when.replace(year=when.year-1)
            except ValueError:continue
        if not (dt.timedelta(0) <= now-when <= dt.timedelta(days=7)):
            continue
        port=_canonical_port(evt.group(2))
        if port not in results or when > results[port]: results[port]=when
    return results


class PortHistory:
    """Remember positively observed UP ports; DOWN alone never creates an alert."""
    def __init__(self, db_path: Path):
        db_path.parent.mkdir(parents=True,exist_ok=True)
        self.db_path=db_path
        with sqlite3.connect(str(db_path)) as c:
            c.execute('CREATE TABLE IF NOT EXISTS up_observations (switch TEXT NOT NULL, port TEXT NOT NULL, seen TEXT NOT NULL, PRIMARY KEY (switch, port))')

    def record_up(self, switch: str, states: list[dict], now: dt.datetime | None = None) -> None:
        now=now or dt.datetime.now()
        with sqlite3.connect(str(self.db_path)) as c:
            for st in states:
                if st['status'] in ('connected','up'):
                    c.execute('INSERT INTO up_observations(switch,port,seen) VALUES (?,?,?) ON CONFLICT(switch,port) DO UPDATE SET seen=excluded.seen',
                              (switch.lower(),_canonical_port(st['port']),now.isoformat(timespec='seconds')))

    def recent_up(self, switch: str, now: dt.datetime | None = None) -> dict[str, dt.datetime]:
        now=now or dt.datetime.now()
        result={}
        with sqlite3.connect(str(self.db_path)) as c:
            for port,stamp in c.execute('SELECT port,seen FROM up_observations WHERE switch=?',(switch.lower(),)):
                try:when=dt.datetime.fromisoformat(stamp)
                except ValueError:continue
                if dt.timedelta(0) <= now-when <= dt.timedelta(days=7):result[port]=when
        return result


def recently_down(status_output: str, ip_output: str, log_output: str, switch: str, history: PortHistory, now: dt.datetime | None = None) -> list[dict]:
    """Only down and administratively enabled, with proven recent UP evidence."""
    now=now or dt.datetime.now()
    states=parse_interface_status(status_output)
    ipstates=parse_ip_brief(ip_output)
    recent=history.recent_up(switch,now)
    log_ups=parse_log_up_events(log_output,now)
    for port,when in log_ups.items():
        if port not in recent or recent[port]<when:recent[port]=when
    result=[]
    for st in states:
        normalized=_canonical_port(st['port'])
        if st['status'] in ('connected','up','disabled','inactive','suspended','sfpabsent'):
            continue
        if st['status'] not in ('notconnect','down','err-disabled','linkflap'):
            continue
        ip_state=ipstates.get(normalized)
        if ip_state and not ip_state['admin_up']:
            continue
        if normalized not in recent:continue
        source='Switch syslog' if log_ups.get(normalized)==recent[normalized] else 'Previous app observation'
        result.append({'port':st['port'],'status':st['status'],'vlan':st['vlan'], 'description':st['description'],
                       'last_up':recent[normalized].strftime('%Y-%m-%d %H:%M:%S'), 'evidence':source,
                       'admin':'Enabled (status inference)' if ip_state is None else 'Up (reported)'})
    return result


def html_channel_chart(switch: str, rows: list[dict], collected: str) -> str:
    headers=['Device Name','Port-Channel','Display Member','Member Flag','IP Address','Learned MAC','VLAN','All Member Ports','Po Hardware MAC','State','Protocol','Actually Learned On','IP Evidence','Device List IP','Mapping Note']
    keys=['device_name','channel','member_port','member_state','ip','mac','vlan','members','interface_mac','status','protocol','learned_on','ip_source','device_ip','placement_note']
    data=''.join('<tr>'+''.join('<td>'+html.escape(str(r.get(k,'') or ('UNKNOWN' if k=='ip' and r.get('mac') else '')))+'</td>' for k in keys)+'</tr>' for r in rows)
    return ("<!doctype html><html><head><meta charset='utf-8'><title>Port-Channel Chart</title>"
            "<style>body{font-family:Segoe UI,Arial;background:#10192a;color:#eaf4ff;padding:24px}"
            "table{border-collapse:collapse;width:100%}th,td{padding:9px;border:1px solid #5c6c84;text-align:left}"
            "th{background:#1f304b;color:#31c6ea}tr:nth-child(even){background:#17243b}</style></head><body>"
            f"<h1>Port-Channel MAC Chart — {html.escape(switch)}</h1><p>{html.escape(collected)}</p>"
            "<p>MACs are learned on the logical Port-Channel. Individual member ports cannot be inferred from a Po MAC entry.</p>"
            '<table><thead><tr>'+''.join('<th>'+h+'</th>' for h in headers)+'</tr></thead><tbody>'+data+'</tbody></table></body></html>')


def channel_csv(rows: list[dict], *, grouped=False) -> str:
    if grouped:
        from channel_member_view_v711 import expand_channel_rows
        rows=expand_channel_rows(rows)
    keys=['device_name','channel','member_port','member_state','ip','mac','vlan','members','interface_mac','status','protocol','learned_on','ip_source','device_ip','placement_note']
    buf=io.StringIO(newline=''); writer=csv.DictWriter(buf,fieldnames=keys)
    writer.writeheader();writer.writerows({k:(r.get(k,'') or ('UNKNOWN' if k=='ip' and r.get('mac') else '')) for k in keys} for r in rows)
    return buf.getvalue()



# Every Cisco report now begins with the exact same port-channel/VLAN/MAC
# chart data used by Switch Utils > 1 CHANNELS. These are read-only commands;
# if a user edits CAPTURE's command list and omits one, the missing channel
# fields are collected separately but do not change CAPTURE's success result.
CHANNEL_CHART_DATA_COMMANDS = (
    'show etherchannel summary',
    'show interfaces port-channel',
    'show mac address-table dynamic',
    'show mac address-table',
)


def _usable_channel_output(output: str) -> bool:
    if not output or not output.strip():
        return False
    if 'ERROR executing command (' in output or output.startswith('[QUERY UNAVAILABLE:'):
        return False
    return not is_cli_error(output)


def get_channel_report_data(session, previous: dict[str, str] | None = None,
                            progress=None) -> dict[str, str]:
    """Reuse earlier output and collect only missing port-channel chart commands.

    This is intentionally independent of editable CAPTURE command validation.
    Failures here do not turn a completed regular CAPTURE into a failed batch,
    and no credentials or configuration commands are issued.
    """
    data = {cmd: (previous or {}).get(cmd, '') for cmd in CHANNEL_CHART_DATA_COMMANDS}
    missing = [cmd for cmd in CHANNEL_CHART_DATA_COMMANDS if not data[cmd]]
    if missing and session is not None:
        # The editable command file may already have restored paging to 24.
        # On a real SSH session, disable it again only for the auxiliary chart.
        reset = hasattr(session, 'set_paging')
        try:
            if reset:
                session.set_paging(0)
            for i, cmd in enumerate(missing, 1):
                if progress:
                    progress(i, len(missing), 'PORT-CHANNEL CHART: ' + cmd)
                try:
                    data[cmd] = session.command(cmd, timeout=95)
                except Exception as exc:
                    data[cmd] = '[QUERY UNAVAILABLE: ' + type(exc).__name__ + ']'
        finally:
            if reset:
                try:
                    session.set_paging(24)
                except Exception:
                    pass
    return data


def build_channel_chart_text(switch: str, outputs: dict[str, str],
                             *, collected: dt.datetime | None = None) -> str:
    """Text version of 1 CHANNELS chart, suitable for TXT and batch reports.

    Includes every parsed learned MAC, VLAN, logical Po interface, and member
    link, without attributing an aggregated Po MAC to any physical member.
    """
    timestamp = (collected or dt.datetime.now()).isoformat(timespec='seconds')
    lines = [
        '=' * 85,
        'PORT-CHANNEL CHART — 1 CHANNELS / FIRST SECTION',
        'Switch: ' + str(switch),
        'Collected: ' + timestamp,
        'Note: A learned MAC on Po belongs to the LOGICAL port-channel, not a specific member.',
        '-' * 85,
    ]
    summary = outputs.get('show etherchannel summary', '')
    if not _usable_channel_output(summary):
        lines += [
            'UNAVAILABLE: show etherchannel summary did not return usable data.',
            'Check command permissions, IOS support, and full CLI output below.',
            '=' * 85,
        ]
        return '\n'.join(lines) + '\n'
    groups = parse_etherchannel_summary(summary)
    if not groups:
        lines += [
            'NO PARSEABLE PORT-CHANNELS: The summary contained no recognized port-channel groups.',
            'This is NOT proof that no port-channels exist.',
            '=' * 85,
        ]
        return '\n'.join(lines) + '\n'
    mac_outputs = [outputs.get(cmd, '') for cmd in
                   ('show mac address-table dynamic', 'show mac address-table')]
    have_macs = any(_usable_channel_output(v) for v in mac_outputs)
    mac_text = '\n'.join(value for value in mac_outputs if _usable_channel_output(value))
    macs = parse_mac_table(mac_text)
    iface_output = outputs.get('show interfaces port-channel', '')
    iface_macs = parse_portchannel_interface_macs(iface_output) if _usable_channel_output(iface_output) else {}
    rows = channel_mac_rows(groups, macs, iface_macs)
    if not have_macs:
        lines.append('WARNING: MAC table data unavailable; learned MACs / VLANs cannot be confirmed.')
    if not _usable_channel_output(iface_output):
        lines.append('NOTE: Port-channel hardware MAC query unavailable; hardware MAC column may be blank.')
    headers = ('Port-Channel', 'State', 'Protocol', 'Member Ports', 'Po Hardware MAC',
               'VLAN', 'Learned MAC', 'Learned On')
    keys = ('channel', 'status', 'protocol', 'members', 'interface_mac',
            'vlan', 'mac', 'learned_on')
    # Long member lists are not truncated. Fixed padding maintains columns in
    # a monospace text viewer; horizontal scrolling is safer than wrapping.
    widths = [max(len(label), *(len(str(row.get(key, ''))) for row in rows))
              for label, key in zip(headers, keys)]
    def format_row(values):
        return ' | '.join(str(v).ljust(w) for v, w in zip(values, widths)).rstrip()
    lines.append(format_row(headers))
    lines.append('-+-'.join('-' * w for w in widths))
    for row in rows:
        values = [row.get(key, '') for key in keys]
        if not have_macs and row['mac'] == 'Not in MAC table':
            values[6] = 'MAC TABLE UNAVAILABLE'
        lines.append(format_row(values))
    lines.append(f'Port-channels: {len(groups)} | Chart rows: {len(rows)} | Learned MAC entries: {len(macs)}')
    lines.append('=' * 85)
    return '\n'.join(lines) + '\n'


def create_email_draft(switch: str, csv_text: str, html_text: str, output_path: Path) -> Path:
    """Create local .eml draft. NEVER send mail automatically."""
    m=EmailMessage()
    m['Subject']=f'Switch {switch} - Port-Channel MAC chart'
    m.set_content(f'Attached: {switch} port-channel membership and MAC address report.\n')
    m.add_attachment(csv_text.encode('utf-8-sig'),maintype='text',subtype='csv',filename=f'{safe_switch_name(switch)}_portchannels.csv')
    m.add_attachment(html_text.encode('utf-8'),maintype='text',subtype='html',filename=f'{safe_switch_name(switch)}_portchannels.html')
    output_path.parent.mkdir(parents=True,exist_ok=True)
    output_path.write_bytes(m.as_bytes())
    return output_path


def is_cli_error(text: str) -> bool:
    return bool(re.search(r'(?im)^\s*(?:%\s*(?:Invalid input|Incomplete command|Ambiguous command|Unknown command|Error)|(?:syntax error|command not found))',text))


def probe_ssh_transport(host: str, port: int = 22, connect_timeout: float = 5.0,
                        banner_timeout: float = 4.0) -> dict[str, str | bool]:
    """Non-authenticating SSH transport probe. No credentials or switch commands sent.

    Passing the probe proves only TCP connectivity and (optionally) an SSH banner;
    it does not establish that a login will succeed.
    """
    result = {'host': host, 'port': str(port), 'dns': '', 'tcp': False,
              'banner': '', 'detail': ''}
    try:
        resolved = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        ips = list(dict.fromkeys(entry[4][0] for entry in resolved))
        result['dns'] = ', '.join(ips[:5])
    except socket.gaierror as exc:
        result['detail'] = 'DNS lookup failed: ' + str(exc)
        return result
    try:
        # Uses the same network stack as Paramiko, but never sends a password.
        with socket.create_connection((host, port), timeout=connect_timeout) as sock:
            result['tcp'] = True
            sock.settimeout(banner_timeout)
            try:
                banner = sock.recv(250).decode('ascii', 'replace').strip()
                if banner.startswith('SSH-'):
                    # SSH banners can include implementation strings. Avoid logging more than needed.
                    result['banner'] = banner.splitlines()[0][:120]
                    result['detail'] = 'TCP port reachable; SSH service replied. Login not tested.'
                else:
                    result['detail'] = ('TCP port reachable but no recognizable SSH banner. '
                                        'Check the SSH service and configured port.')
            except socket.timeout:
                result['detail'] = ('TCP port reachable but SSH banner was not received within the test window. '
                                    'Check switch CPU load / SSH service; login not tested.')
    except TimeoutError:
        result['detail'] = (f'TCP connection to {host}:{port} timed out. '
                            'Possible ACL/firewall, SSH disabled, wrong IP, or network path issue.')
    except OSError as exc:
        result['detail'] = f'TCP connection to {host}:{port} failed: {exc}'
    return result




def ssh_key_fingerprint(key) -> str:
    """OpenSSH-compatible SHA-256 fingerprint of a Paramiko public host key."""
    return 'SHA256:'+base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode('ascii').rstrip('=')


def classify_ssh_host_key(hostname: str, public_key, known_host_keys) -> tuple[str, str]:
    """Return (TRUSTED | NEW | NEW_ALGORITHM | CHANGED, old fingerprint).

    This function NEVER trusts a changed key silently. Pure logic is separately tested.
    """
    matching=known_host_keys.lookup(hostname)
    if not matching:
        return 'NEW', ''
    existing=matching.get(public_key.get_name())
    if existing is None:
        return 'NEW_ALGORITHM', ''
    if existing.asbytes() == public_key.asbytes():
        return 'TRUSTED', ssh_key_fingerprint(existing)
    return 'CHANGED', ssh_key_fingerprint(existing)


def verify_and_trust_cisco_host_key(host: str, known_hosts: Path, approval, port: int=22,
                                    timeout: float=12.0, confirm_legacy=None,
                                    legacy_approvals: Path | None = None) -> dict:
    """Verify a public host key without credentials; never use group1 silently.

    If the server won't negotiate a modern KEX, optionally ask for *separate*
    legacy group1 consent, retry a new unauthenticated connection, and then
    verify the host key against the trusted-hosts file as before.
    """
    import paramiko
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,253}', host):
        raise ValueError('Enter a valid switch IP address or hostname.')
    _, port = checked_transport('SSH', port)
    key_host = host if port == 22 else f'[{host}]:{port}'
    known_hosts=Path(known_hosts)
    known_hosts.parent.mkdir(parents=True,exist_ok=True)
    saved=paramiko.HostKeys()
    if known_hosts.exists():
        saved.load(str(known_hosts))
    store=LegacyKexApprovals(legacy_approvals or known_hosts.with_name('legacy_ssh_kex_approvals.json'))
    for legacy_enabled in (False,True):
        sock=None
        transport=None
        try:
            sock=socket.create_connection((host,port),timeout=timeout)
            factory=approved_legacy_transport_factory if legacy_enabled else modern_transport_factory
            transport=factory(sock)
            transport.banner_timeout=timeout
            transport.start_client(timeout=timeout)
            key=transport.get_remote_server_key()
            if key is None:
                raise ConnectionError('SSH server did not return a host public key.')
            new_fingerprint=ssh_key_fingerprint(key)
            key_type=f'{key.get_name()} ({key.get_bits()} bits)'
            state,old_fingerprint=classify_ssh_host_key(key_host,key,saved)
            if state=='CHANGED':
                raise PermissionError(
                    f'SSH HOST KEY CHANGED for {host}. The connection is BLOCKED. '
                    f'Previously trusted: {old_fingerprint}; now presented: {new_fingerprint}. '
                    'Verify the device identity with your network administrator before changing trusted keys.'
                )
            if state in ('NEW','NEW_ALGORITHM'):
                note='This switch is not yet trusted by IT Switch Tools.'
                if state=='NEW_ALGORITHM':
                    note='A different key algorithm is already trusted for this switch; verify the new key before adding it.'
                prompt_fingerprint=f'{key_type}\n{new_fingerprint}\n\n{note}'
                if not approval(host if port == 22 else key_host,prompt_fingerprint):
                    raise PermissionError('New SSH host key was not approved. No trust entry was saved.')
                saved.add(key_host,key.get_name(),key)
                saved.save(str(known_hosts))
            return {
                'host':host,'fingerprint':new_fingerprint,'algorithm':key_type,
                'status':state,'known_hosts':str(known_hosts),'legacy_kex':legacy_enabled,
            }
        except socket.timeout as exc:
            raise TimeoutError(f'SSH negotiation with {host}:{port} timed out. Test the configured TCP port and SSH banner.') from exc
        except Exception as exc:
            if not legacy_enabled and is_kex_negotiation_failure(exc):
                if confirm_legacy is None:
                    raise ConnectionError('No acceptable modern SSH key exchange. Legacy group1 requires explicit approval.') from exc
                approved_for_fallback(key_host,store,confirm_legacy)
                continue
            raise
        finally:
            if transport is not None:
                transport.close()
            elif sock is not None:
                sock.close()
    raise ConnectionError('No compatible SSH key exchange method could be negotiated.')


class AuthorizedCiscoSession:
    """Interactive SSH for Cisco IOS/IOS-XE. Explicit host-key consent required.

    Read-only show commands; terminal length is session-only. No passwords are logged.
    """
    def __init__(self, host: str, username: str, password: str, confirm_hostkey, known_hosts: Path,
                 enable_secret: str = '', confirm_legacy=None, legacy_approvals: Path | None = None,
                 auto_trust_first_seen_only: bool = False, tcp_port: int = 22,
                 protocol: str = 'SSH'):
        self.host=host;self.username=username;self.password=password
        self.protocol,self.tcp_port=checked_transport(protocol,tcp_port)
        # Automatic trust is allowed ONLY for a host absent from known_hosts.
        # A newly presented algorithm on a previously known hostname is NOT first-seen trust.
        self.auto_trust_first_seen_only=bool(auto_trust_first_seen_only)
        self.confirm_hostkey=confirm_hostkey;self.known_hosts=(Path(known_hosts) if known_hosts is not None else Path.home()/'.it_switch_tools_ssh_known_hosts')
        self.enable_secret=enable_secret;self.client=None;self.shell=None
        self.confirm_legacy=confirm_legacy
        self.legacy_approvals=LegacyKexApprovals(legacy_approvals or self.known_hosts.with_name('legacy_ssh_kex_approvals.json'))
        self.used_legacy_kex=False
        self.default_prompt='';self.max_output=16*1024*1024

    def __enter__(self):
        if self.protocol == 'Telnet':
            # Telnet is explicitly selected in the UI and is UNENCRYPTED.
            try:
                self.shell = CiscoTelnetShell(self.host,self.tcp_port,self.username,
                                               self.password,self.enable_secret).__enter__()
                self._finish_login()
                return self
            except Exception:
                self.close()
                raise
        import paramiko
        self.known_hosts.parent.mkdir(parents=True,exist_ok=True)
        class Confirm(paramiko.MissingHostKeyPolicy):
            def __init__(self,parent):self.parent=parent
            def missing_host_key(self,client,hostname,key):
                # Paramiko itself rejects CHANGED keys of a known algorithm. We must
                # additionally guard against unattended auto-trusting a different
                # algorithm for an already-known hostname.
                prior=client.get_host_keys().lookup(hostname)
                if prior and self.parent.auto_trust_first_seen_only:
                    raise paramiko.SSHException(
                        'SSH host key algorithm changed/was added for an already trusted switch. '
                        'Background approval BLOCKED. Verify fingerprint manually via Verify SSH Key.')
                fp=ssh_key_fingerprint(key)
                summary=f'{key.get_name()} ({key.get_bits()} bits)\n{fp}'
                if not self.parent.confirm_hostkey(hostname,summary):
                    raise paramiko.SSHException('SSH host key NOT APPROVED. Run Batch CAPTURE > VERIFY SSH KEYS FIRST; no commands were sent.')
                client.get_host_keys().add(hostname,key.get_name(),key)
                client.save_host_keys(str(self.parent.known_hosts))

        def make_client():
            client=paramiko.SSHClient()
            if self.known_hosts.exists():
                client.load_host_keys(str(self.known_hosts))
            client.set_missing_host_key_policy(Confirm(self))
            return client

        try:
            try:
                self.client,self.used_legacy_kex=connect_with_opt_in(
                    make_client,self.host,dict(
                        hostname=self.host,port=self.tcp_port,username=self.username,password=self.password,
                        look_for_keys=False,allow_agent=False,timeout=20,
                        auth_timeout=20,banner_timeout=20),
                    self.legacy_approvals,self.confirm_legacy or (lambda _host,_algorithm: False))
            except paramiko.AuthenticationException as exc:
                raise PermissionError('SSH authentication rejected. Verify username/password and switch AAA settings.') from exc
            except (socket.timeout, TimeoutError) as exc:
                raise TimeoutError(f'SSH connection timed out at port {self.tcp_port}. Use Test Connection to check TCP and SSH banner; '
                                   'if reachable, check negotiation/AAA load or ACLs.') from exc
            except paramiko.BadHostKeyException as exc:
                raise PermissionError('SSH HOST KEY CHANGED for '+str(exc.hostname)+
                                      '. Connection blocked. Verify switch identity before changing trusted keys.') from exc
            except paramiko.SSHException as exc:
                raise ConnectionError('SSH negotiation failed: '+str(exc)[:180]) from exc
            except OSError as exc:
                raise ConnectionError('TCP/SSH connection failed: '+str(exc)[:180]) from exc
            self.shell=self.client.invoke_shell(width=220,height=55)
            self._finish_login()
            return self
        except Exception:
            self.close()
            raise

    def _finish_login(self):
            self.shell.settimeout(1)
            self._recv_quiet(timeout=10)
            if self.enable_secret:
                self.shell.send('enable\n')
                output=self._recv_quiet(timeout=6)
                if re.search(r'(?i)password\s*:',output):
                    self.shell.send(self.enable_secret+'\n')
                    result=self._recv_quiet(timeout=7)
                    if re.search(r'(?i)password\s*:|access denied|bad secrets',result):
                        raise PermissionError('Switch enable authentication was rejected.')

    def _recv_quiet(self,timeout: int = 45, quiet: float = 2.5) -> str:
        chunks=[];size=0;start=time.monotonic();last=time.monotonic()
        prompt_seen=False
        while time.monotonic()-start < timeout:
            if self.shell.recv_ready():
                b=self.shell.recv(131072)
                if not b:
                    if getattr(self.shell,'closed',False):break
                    continue
                size+=len(b)
                chunks.append(b.decode('utf-8','replace'))
                last=time.monotonic()
                # Ordinary Cisco interactive prompt is '#', or '>' before enable.
                end_text=''.join(chunks[-2:])[-350:]
                prompt_seen=bool(re.search(r'(?m)(?:^|\n)[^\n\r]{1,100}[#>]\s*$',end_text))
                if size >= self.max_output:
                    chunks.append('\n[WARNING: Output exceeded 16 MiB and was truncated. Re-run command separately to obtain complete results.]\n')
                    return scrub_terminal(''.join(chunks))
            elif prompt_seen and time.monotonic()-last >= 0.3:
                break
            elif time.monotonic()-last >= quiet:
                break
            else:time.sleep(0.12)
        else:
            chunks.append('\n[WARNING: Command response timed out; report may be incomplete.]\n')
        return scrub_terminal(''.join(chunks))

    def command(self, command: str, timeout: int = 55) -> str:
        allowed = set(CAPTURE_ALL_COMMANDS+CHANNEL_COMMANDS+DOWN_COMMANDS+['terminal length 0','terminal length 24'])
        # Optical health commands are read-only Cisco IOS / IOS-XE queries.
        allowed.update(['show ip arp', 'show arp', 'show cdp neighbors detail', 'show lldp neighbors detail',
                        'show interfaces transceiver detail', 'show interfaces transceiver',
                        'show interfaces counters errors', 'show switch',
                        'show switch stack-ports summary'])
        if re.fullmatch(r'show mac address-table address (?:[a-fA-F0-9]{4}\.){2}[a-fA-F0-9]{4}',command):
            return self._send_readonly(command,timeout)
        if re.fullmatch(r'show ip arp (?:\d{1,3}\.){3}\d{1,3}',command):
            return self._send_readonly(command,timeout)
        allowed.update(PORT_COMMANDS('Gi1/0/1'))  # examples only; interface command validated separately
        if command not in allowed and not is_safe_capture_command(command) and not (re.fullmatch(r'show (?:running-config interface|interfaces|power inline|mac address-table interface) [A-Za-z][A-Za-z0-9/._:-]{0,55}(?: (?:status|switchport|detail))?', command)):
            raise ValueError('Command not on the read-only allowlist.')
        self.shell.send(command+'\n')
        return self._recv_quiet(timeout=timeout,quiet=1.25)

    def _send_readonly(self,command,timeout):
        self.shell.send(command+'\n')
        return self._recv_quiet(timeout=timeout,quiet=1.25)

    def tdr_command(self, port: str, results: bool = False) -> str:
        """Explicit diagnostic path; regular capture command allowlist stays read-only."""
        from tdr_test import interface
        port=interface(port)
        command=('show' if results else 'test')+' cable-diagnostics tdr interface '+port
        self.shell.send(command+'\n')
        return self._recv_quiet(timeout=30,quiet=1.25)

    def set_paging(self, length: int = 0):
        if length not in (0,24):raise ValueError('Invalid pager length')
        return self.command(f'term len {length}',timeout=7)

    def close(self):
        if self.shell:
            try:
                if not self.shell.closed:self.set_paging(24)
            except Exception:pass
            try:self.shell.close()
            except Exception:pass
        if self.client:
            try:self.client.close()
            except Exception:pass

    def __exit__(self,*args):self.close()


def execute_capture(session: AuthorizedCiscoSession, host: str, output_dir: Path,
                    now: dt.datetime | None = None, progress=None, commands=None,
                    history_root: Path | None = None) -> tuple[Path,dict]:
    """Run read-only legacy and fiber/physical error commands; keep original output.

    A local numeric baseline (never credentials or config) supports comparisons
    of CRC, drops, input/output errors, resets and FCS between two captures.
    """
    when=now or dt.datetime.now()
    outputs={}
    lines=[f"IT Switch Tools v5.0.6 NO LICENSE — SWITCH CAPTURE + FIBER ERROR COUNTERS",
           f'Switch: {host}', f'Collected: {when.isoformat(timespec="seconds")}',
           'SECURITY: Sensitive lines are redacted on a best-effort basis; review before emailing.',
           'Raw counters alone are historical; repeat CAPTURE to check increases.',
           'Some commands may be unsupported by the selected IOS/IOS-XE version.', '='*65]
    commands=list(CAPTURE_ALL_COMMANDS if commands is None else commands)
    if not commands or len(commands)>100 or any(not is_safe_capture_command(x) for x in commands):
        raise ValueError("CAPTURE command list must contain 1–100 safe read-only commands.")
    for i,command in enumerate(commands,1):
        if progress:progress(i,len(commands),command)
        try:
            output=session.command(command,timeout=145 if command in ('sho run','sho log last 9000','sho log') else 90)
        except Exception as exc:
            # Never leak passwords or raw exception text from network library.
            output='ERROR executing command ('+type(exc).__name__+')'
        outputs[command]=output
        lines.extend(['',f'===== {i:02d}/{len(commands)} : {command} =====',
                      '[SWITCH REPORTED CLI ERROR]' if is_cli_error(output) else '',redact_sensitive(output)])
    report_path=report_file_path(output_dir,host,when)
    history_path=(Path(history_root) if history_root is not None else output_dir)/'counter_history'/(safe_switch_name(host)+'.json')
    old,old_time,note=load_previous(history_path,host)
    summary,metrics,stats=capture_summary(host,outputs,when,old,old_time,note)
    # The SAME 1 CHANNELS port-channel chart leads individual and BATCH CAPTURE
    # files. Existing editable CAPTURE commands and error classification are kept
    # unchanged; query auxiliary chart fields only when absent from the capture.
    channel_data=get_channel_report_data(session, outputs)
    channel_chart=build_channel_chart_text(host, channel_data, collected=when)
    insertion_index=lines.index('='*65)+1
    lines[insertion_index:insertion_index]=['', channel_chart, '', redact_sensitive(summary),
                                           '\n'+'='*65+'\nFULL READ-ONLY CISCO CLI CAPTURE BELOW\n'+'='*65]
    # Never clear/replace the last useful baseline on switches that cannot
    # produce numeric counter results or on failed/partial SSH command reports.
    if metrics:
        try:save_snapshot(history_path,host,when,metrics)
        except OSError as exc:
            lines.insert(insertion_index+1,'[WARNING: Could not update counter baseline: '+type(exc).__name__+']')
    report_path.write_text('\n'.join(lines)+'\n',encoding='utf-8')
    return report_path,outputs
