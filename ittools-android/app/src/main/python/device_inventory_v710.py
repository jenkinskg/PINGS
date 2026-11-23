"""User-maintained name/IP/MAC inventory used to label observed switch MACs.

Never stores credentials or infers a name from an IP address alone.
"""
from __future__ import annotations
import csv
import ipaddress
import io
import json
import os
from pathlib import Path
import re
import tempfile

PREFS = 'device_list_preferences.json'
MAX_BYTES = 4 * 1024 * 1024


def normalize_mac(value):
    value = re.sub(r'[^0-9a-fA-F]', '', str(value or '')).lower()
    if len(value) != 12 or not re.fullmatch(r'[0-9a-f]{12}', value):
        return ''
    if value == '0' * 12 or int(value[:2],16) & 1:
        return ''
    return ':'.join(value[i:i+2] for i in range(0,12,2))


def load_path(folder):
    try:
        data=json.loads((Path(folder)/PREFS).read_text(encoding='utf-8'))
        return data.get('path','') if isinstance(data,dict) and isinstance(data.get('path',''),str) else ''
    except (OSError,ValueError):
        return ''


def save_path(folder, value):
    folder=Path(folder)
    folder.mkdir(parents=True,exist_ok=True)
    path=str(Path(value).expanduser().resolve()) if str(value or '').strip() else ''
    fd,tmp=tempfile.mkstemp(dir=str(folder),prefix='.device_path_',suffix='.tmp')
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as stream:
            json.dump({'schema_version':1,'path':path},stream,indent=2)
            stream.write('\n')
        os.replace(tmp,folder/PREFS)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    return path


def _inventory_column(label):
    """Identify CSV/TSV export columns, including AirWave's AP inventory."""
    key = re.sub(r'[^a-z0-9]', '', str(label).lower())
    if key in ('name', 'devicename', 'apname', 'hostname', 'host'):
        return 'name'
    if key in ('ip', 'ipaddress', 'ipaddressdns', 'ipv4', 'ipv4address', 'managementip'):
        return 'ip'
    if key in ('ethernetmac', 'ethernetmacaddress', 'wiredmac', 'lanmac',
               'mac', 'macaddress', 'radiomac', 'wifimac', 'wirelessmac', 'bssid'):
        return 'mac'
    return ''


def _split_inventory_line(line):
    """Keep quoted CSV names intact and allow tabs, pipes, semicolons or spaces."""
    for sep in ('\t', ',', '|', ';'):
        if sep in line:
            return [value.strip() for value in next(csv.reader([line], delimiter=sep,
                                                 skipinitialspace=True))], True
    # Legacy whitespace file: name (possibly containing spaces), IP, MAC.
    # Also AirWave: AP name, Ethernet MAC, IP, radio MAC.
    four = line.rsplit(None, 3)
    if len(four) == 4 and normalize_mac(four[1]) and normalize_mac(four[3]):
        return four, False
    return line.rsplit(None, 2), False


def read_devices(filename):
    """Read `Name,IP,MAC` AND AirWave `AP Name,Ethernet MAC,IP Address/DNS,MAC`.

    All full unicast MAC columns are searchable aliases for the SAME device.
    The Ethernet MAC and radio MAC may differ; neither is inferred from the IP.
    Conflicting identities for one MAC are excluded, never guessed.
    """
    file = Path(filename)
    if not file.is_file():
        raise ValueError(f'Device list not found: {file}')
    if file.stat().st_size > MAX_BYTES:
        raise ValueError('Device list exceeds 4 MB.')
    # AirWave/Excel exports may be UTF-8, UTF-16 or Windows ANSI.  In
    # particular, UTF-16 files decoded as UTF-8 can appear to contain NULs
    # and previously resulted in hundreds of discarded inventory records.
    raw = file.read_bytes()
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')) or (raw.count(b'\x00') > max(4, len(raw) // 10)):
        try:
            content = raw.decode('utf-16')
        except UnicodeDecodeError as exc:
            raise ValueError('Device list UTF-16 text is damaged.') from exc
    else:
        try:
            content = raw.decode('utf-8-sig')
        except UnicodeDecodeError:
            content = raw.decode('cp1252')
    records = {}
    duplicates = set()
    warnings = []
    header = None
    for line_no, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        try:
            parts, delimited = _split_inventory_line(line)
        except csv.Error:
            warnings.append(f'Line {line_no}: malformed delimited record')
            continue
        kinds = [_inventory_column(value) for value in parts]
        if delimited and 'name' in kinds and 'ip' in kinds and 'mac' in kinds:
            header = {
                'name': kinds.index('name'), 'ip': kinds.index('ip'),
                'macs': [index for index, kind in enumerate(kinds) if kind == 'mac'],
                'width': len(parts),
            }
            continue
        # A copied table's whitespace-separated column titles are not data.
        if (not delimited and re.search(r'(?i)\b(?:ap\s*name|apname)\b',line)
                and re.search(r'(?i)\bethernet\s*mac\b',line)):
            header = None
            continue
        if header:
            if len(parts) < header['width']:
                warnings.append(f'Line {line_no}: fewer columns than the header')
                continue
            name = parts[header['name']].strip()
            ip = parts[header['ip']].strip()
            mac_values = [parts[i] for i in header['macs']]
        elif len(parts) >= 4 and normalize_mac(parts[1]):
            # Common AirWave text export without a header.
            name, ip = parts[0].strip(), parts[2].strip()
            mac_values = [parts[1], parts[3]]
        elif len(parts) >= 3:
            name, ip, mac = (part.strip() for part in parts[:3])
            mac_values = [mac]
        else:
            warnings.append(f'Line {line_no}: expected Name, IP, MAC')
            continue
        if not name or len(name) > 160:
            warnings.append(f'Line {line_no}: missing/too-long device name')
            continue
        # The AirWave 'IP Address/DNS' column can contain a DNS name,
        # 'Unknown', or nothing.  A name and a complete valid MAC are enough
        # to identify the switch port; do not discard such rows.  Do not
        # interpret a DNS name as a verified IP, or resolve it during import.
        if ip:
            try:
                address = ipaddress.IPv4Address(ip)
                if address.is_unspecified or address.is_multicast:
                    raise ValueError('not a usable host address')
                ip = str(address)
            except (ValueError, ipaddress.AddressValueError):
                warnings.append(f'Line {line_no}: non-IPv4 IP/DNS value; MAC/name retained')
                ip = ''
        else:
            warnings.append(f'Line {line_no}: blank IP/DNS; MAC/name retained')
        normalized = [normalize_mac(mac) for mac in mac_values]
        normalized = list(dict.fromkeys(mac for mac in normalized if mac))
        if not normalized:
            warnings.append(f'Line {line_no}: no valid unicast MAC')
            continue
        for key in normalized:
            item = {'device_name': name, 'device_ip': ip, 'mac': key}
            if key in records and records[key] != item:
                duplicates.add(key)
                warnings.append(f'Line {line_no}: conflicting duplicate MAC {key} (excluded)')
            elif key not in duplicates:
                records[key] = item
    for key in duplicates:
        records.pop(key, None)
    return records, warnings


def enrich_rows(rows, devices):
    """Copy rows with device name first; keep live ARP IP as strongest evidence."""
    result=[]
    for original in rows:
        row=dict(original)
        row.setdefault('device_name','')
        row.setdefault('device_ip','')
        device=devices.get(normalize_mac(row.get('mac','')))
        if device:
            row['device_name']=device['device_name'];row['device_ip']=device['device_ip']
            # A missing gateway ARP response is not a missing Device List MAC match.
            # Expose both kinds of evidence separately in the Gateway ARP table.
            if 'evidence' in row:
                original_evidence=str(row.get('evidence') or '').strip()
                row['evidence']='DEVICE LIST MAC MATCH' + (' | '+original_evidence if original_evidence else '')
            observed=str(row.get('ip') or '').strip()
            if not observed or observed.upper()=='UNKNOWN':
                if device['device_ip']:
                    row['ip']=device['device_ip']
                    row['ip_source']='Device list (MAC match; not verified by live ARP)'
                else:
                    row['ip']='UNKNOWN'
                    row['ip_source']='Device list MAC match (no usable listed IP)'
            elif device['device_ip'] and observed!=device['device_ip']:
                row['ip_source']=(row.get('ip_source') or 'Live observation')+' | DEVICE LIST IP CONFLICT: '+device['device_ip']
        result.append(row)
    return result


def device_index_text(rows, switch=''):
    """Lead the batch report with both Po and exact single-port MAC matches."""
    from channel_member_view_v711 import expand_channel_rows
    matched=[r for r in expand_channel_rows(rows) if r.get('device_name')]
    on_channel=[r for r in matched if r.get('type')=='PORT-CHANNEL']
    on_port=[r for r in matched if r.get('type')=='PORT']
    out=['='*88,'DEVICE NAME / IP / MAC / PORT-CHANNEL OR SINGLE PORT INDEX (MAC-MATCHED)',
         'Switch: '+str(switch or 'UNKNOWN'),
         'Device List IP is used only if live ARP could not confirm an IP.',
         'A Po device is shown on the first member ONLY FOR DISPLAY; no LACP member can be proven.']
    for label,part in [('PORT-CHANNEL MATCHES',on_channel),('SINGLE PHYSICAL SWITCH PORT MATCHES',on_port)]:
        out.extend(['---- '+label+' ----',
          'DEVICE NAME | IP | MAC | PORT-CHANNEL | EXACT LEARNED-ON PORT | VLAN | EVIDENCE'])
        for r in part:
            out.append(' | '.join(str(value) for value in (
                r.get('device_name',''),r.get('ip') or 'UNKNOWN',r.get('mac',''),
                r.get('channel','') if r.get('type')=='PORT-CHANNEL' else '',
                r.get('learned_on',''),r.get('vlan',''),r.get('ip_source',''))))
        if not part:out.append('(No Device List MAC matches in this section)')
    out.extend(['='*88,''])
    return '\n'.join(out)+'\n'


def device_index_csv(rows):
    output=io.StringIO(newline='');writer=csv.writer(output)
    writer.writerow(['Device Name','Device IP (Observed or Listed)','Device List IP','MAC Address','Port-Channel','First Display Member','All Member Ports','VLAN','Learned On','Switch IP','Switch Name','IP Evidence','Attachment Type'])
    from channel_member_view_v711 import expand_channel_rows
    for r in expand_channel_rows(rows):
        if not r.get('device_name'):continue
        vals=[r.get(k,'') or ('UNKNOWN' if k=='ip' else '') for k in ('device_name','ip','device_ip','mac','channel','member_port','members','vlan','learned_on','switch_ip','switch_name','ip_source')]
        vals.append('Single switch port' if r.get('type')=='PORT' else 'Port-channel')
        writer.writerow([("'"+str(v) if str(v).lstrip().startswith(('=','+','-','@')) else v) for v in vals])
    return output.getvalue()
