"""Read-only Cisco ARP/MAC/neighbor correlation with a complete text audit log.

No device configuration is changed. SSH credentials and host-key approvals are
owned by the existing AuthorizedCiscoSession supplied by the GUI.
"""
from __future__ import annotations

from collections import deque
from datetime import datetime
from email.message import EmailMessage
import ipaddress
from pathlib import Path
import re
from typing import Callable

from switch_manager_v3 import parse_mac_table, is_cli_error, scrub_terminal
from batch_capture import find_switch_hostname, _filesystem_token, _unique_path

MAC_RE = re.compile(r'(?i)(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|[0-9a-f]{12}')
MAX_ROUTERS = 24
MAX_MACS = 100
MAX_DEVICES = 24
MAX_NEIGHBOR_DEPTH = 4


def normalize_mac(value: str) -> str:
    raw = value.strip()
    if not MAC_RE.fullmatch(raw):
        raise ValueError(f'Invalid MAC address: {raw[:70]}')
    digits = re.sub(r'[^0-9a-f]', '', raw.lower())
    if len(digits) != 12:
        raise ValueError('MAC addresses must have 12 hexadecimal digits.')
    return ':'.join(digits[i:i+2] for i in range(0, 12, 2))


def cisco_mac(value: str) -> str:
    digits = normalize_mac(value).replace(':', '')
    return '.'.join(digits[i:i+4] for i in range(0, 12, 4))


def parse_mac_targets(value: str) -> list[str]:
    macs = []
    for token in re.split(r'[,;\s]+', value.strip()):
        if not token:
            continue
        mac = normalize_mac(token)
        if mac not in macs:
            macs.append(mac)
        if len(macs) > MAX_MACS:
            raise ValueError(f'Limit: {MAX_MACS} MAC addresses per search.')
    if not macs:
        raise ValueError('Enter at least one MAC address.')
    return macs


def parse_router_ips(value: str) -> list[str]:
    ips = []
    for token in re.split(r'[,;\s]+', value.strip()):
        if not token:
            continue
        try:
            address = ipaddress.IPv4Address(token)
        except ipaddress.AddressValueError as exc:
            raise ValueError(f'Router/switch must be an IPv4 address: {token[:70]}') from exc
        if address.is_multicast or address.is_unspecified or address.is_loopback or address.is_reserved or int(address) == 0xffffffff:
            raise ValueError(f'Not a valid unicast router/switch address: {token}')
        ip = str(address)
        if ip not in ips:
            ips.append(ip)
        if len(ips) > MAX_ROUTERS:
            raise ValueError(f'Limit: {MAX_ROUTERS} router/switch IPs per search.')
    if not ips:
        raise ValueError('Enter at least one router, gateway, or switch IP address.')
    return ips


def parse_arp(output: str) -> list[dict]:
    """Read common IOS `show ip arp` lines; exclude Incomplete ARP entries."""
    rows=[]; seen=set()
    for line in scrub_terminal(output).splitlines():
        # Internet 10.23.40.9  2  0011.2233.4455  ARPA Vlan40
        match=re.match(r'^\s*Internet\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\S+)\s+(\S+)\s+(\S+)(?:\s+(\S+))?',line,re.I)
        if not match:
            continue
        ip,age,hardware,kind,interface=match.groups()
        try:
            ip=str(ipaddress.IPv4Address(ip)); mac=normalize_mac(hardware)
        except ValueError:
            continue
        key=(ip,mac,interface or '')
        if key not in seen:
            seen.add(key)
            rows.append({'ip':ip,'mac':mac,'age':age,'type':kind,'interface':interface or '', 'raw':line.strip()})
    return rows


def _if_norm(value: str) -> str:
    s=value.strip().lower().replace(' ', '')
    for pat,abbrev in ((r'^hundredgigabitethernet','hu'),(r'^fortygigabitethernet','fo'),
                       (r'^twentyfivegigabitethernet','tw'),(r'^tengigabitethernet','te'),
                       (r'^gigabitethernet','gi'),(r'^fastethernet','fa'),
                       (r'^port-channel','po'),(r'^portchannel','po'),(r'^ethernet','eth')):
        s=re.sub(pat,abbrev,s)
    return s


def _ip_in(text: str) -> str:
    for match in re.finditer(r'(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)',text):
        try:
            a=ipaddress.IPv4Address(match.group())
            if not a.is_unspecified and not a.is_multicast and not a.is_loopback:
                return str(a)
        except ipaddress.AddressValueError:
            continue
    return ''


def parse_cdp_neighbors(output: str) -> list[dict]:
    result=[]; seen=set()
    chunks=re.split(r'(?=^\s*Device ID\s*:)',scrub_terminal(output),flags=re.M|re.I)
    for block in chunks:
        device=re.search(r'^\s*Device ID\s*:\s*(.+)',block,re.I|re.M)
        interface=re.search(r'^\s*Interface\s*:\s*([^,\r\n]+)',block,re.I|re.M)
        if not device or not interface:
            continue
        ip=''
        # Prefer management address or entry's IP address (not version strings).
        for line in block.splitlines():
            if re.search(r'(?i)\b(?:IP address|IPv4 address|Management address)\s*:',line):
                ip=_ip_in(line)
                if ip:break
        local=interface.group(1).strip(); name=device.group(1).strip()
        key=(_if_norm(local),ip,name)
        if key not in seen:
            result.append({'protocol':'CDP','local':local,'remote_name':name,'remote_ip':ip});seen.add(key)
    return result


def parse_lldp_neighbors(output: str) -> list[dict]:
    """Read Cisco IOS `show lldp neighbors detail` blocks."""
    result=[];seen=set()
    chunks=re.split(r'(?=^\s*Local (?:Intf|Interface)\s*:)',scrub_terminal(output),flags=re.M|re.I)
    for block in chunks:
        interface=re.search(r'^\s*Local (?:Intf|Interface)\s*:\s*([^\r\n]+)',block,re.I|re.M)
        if not interface:continue
        name=re.search(r'^\s*System Name\s*:\s*(.+)',block,re.I|re.M)
        chassis=re.search(r'^\s*Chassis id\s*:\s*(.+)',block,re.I|re.M)
        target=name.group(1).strip() if name else (chassis.group(1).strip() if chassis else '?')
        ip=''
        for line in block.splitlines():
            if re.search(r'(?i)(management address|ip(?:v4)?\s*:)',line):
                ip=_ip_in(line)
                if ip:break
        local=interface.group(1).strip();key=(_if_norm(local),ip,target)
        if key not in seen:
            result.append({'protocol':'LLDP','local':local,'remote_name':target,'remote_ip':ip});seen.add(key)
    return result


def _neighbor_ip_allowed(ip: str) -> bool:
    """Never forward saved SSH credentials to public or non-unicast CDP/LLDP targets."""
    try:
        addr=ipaddress.IPv4Address(ip)
    except ipaddress.AddressValueError:
        return False
    return addr.is_private and not (addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved)


def _filter_raw_matching(output: str, macs: set[str]) -> list[str]:
    lines=[]
    for line in scrub_terminal(output).splitlines():
        for found in MAC_RE.findall(line):
            try:
                if normalize_mac(found) in macs:
                    lines.append(line.rstrip());break
            except ValueError:
                pass
    return lines


def _path_for(host, parent: dict) -> str:
    path=[host];seen={host}
    while host in parent:
        prev,port=parent[host]
        if prev in seen: break
        path.insert(0,f'{prev} [{port}]');host=prev;seen.add(host)
    return ' -> '.join(path)


def locate_macs(routers: list[str], macs: list[str], session_factory: Callable,
                follow_neighbors: bool = False, stop=None, progress=None,
                max_devices: int = MAX_DEVICES, collected_at: datetime | None = None) -> dict:
    """Return matching IP/MAC/ports and chronological report; never modify devices.

    session_factory(host) must return an AuthorizedCiscoSession-like context manager.
    Device traversal only follows private IPv4 CDP/LLDP management addresses when
    explicitly enabled. All SSH connections verify host keys independently.
    """
    if not routers or not macs:
        raise ValueError('Router IPs and MAC addresses are required.')
    timestamp=(collected_at or datetime.now()).strftime('%Y-%m-%d %H:%M:%S')
    targets=set(macs)
    scanned=[]; errors=[]; parent={}; device_reports={}; queue=deque((host,0) for host in routers)
    queued=set(routers)
    arp_evidence={mac:[] for mac in macs}; mac_evidence={mac:[] for mac in macs}
    logs=[f'IT SWITCH TOOLS v5.0.9 - MAC ADDRESS FINDER - COMPLETE TEXT REPORT',
          f'Collected: {timestamp}',f'Starting router/switch IPs: {", ".join(routers)}',
          f'MAC addresses searched: {", ".join(macs)}',
          f'Follow CDP/LLDP neighbors: {"YES (private IPv4 only)" if follow_neighbors else "NO"}',
          f'Max SSH devices: {min(max_devices,MAX_DEVICES)}',
          'Read-only Cisco IOS / IOS-XE SSH. This utility does not alter configuration.',
          'A MAC learned on an uplink/port-channel is NOT proof of the final device port.',
          'A missing result does not prove that a device is offline.', '='*76]
    def notify(message):
        if progress:progress(message)
    while queue and len(scanned)<min(max_devices,MAX_DEVICES):
        if stop is not None and stop.is_set():
            logs.append('SCAN STOPPED BY USER. Partial findings follow.');break
        host,depth=queue.popleft()
        if host in scanned:continue
        scanned.append(host);notify(f'Connecting {host} ({len(scanned)}/{min(max_devices,MAX_DEVICES)})')
        device_start=len(logs)
        device_name=''
        connected=False
        logs.extend(['',f'========== DEVICE {len(scanned)}: {host} ==========',
                     f'Path: {_path_for(host,parent)}'])
        try:
            with session_factory(host) as session:
                connected=True
                outputs={}; neighbors=[]
                if hasattr(session, 'set_paging'):
                    session.set_paging(0)  # Avoid paginated ARP/MAC table responses.
                # Same source-based naming approach as Batch Capture.
                # This read-only command works without running-config privileges.
                try:
                    outputs['show version']=session.command('show version',timeout=25)
                    device_name=find_switch_hostname(outputs)
                except Exception as exc:
                    logs.append(f'HOSTNAME QUERY ERROR on {host}: {type(exc).__name__}')
                logs.append(f'Reported switch name: {device_name or "UNKNOWN"}')
                for cmd in ('show ip arp','show mac address-table dynamic'):
                    if stop is not None and stop.is_set():break
                    notify(f'{host}: {cmd}')
                    try:
                        output=session.command(cmd,timeout=36)
                        outputs[cmd]=output
                        if is_cli_error(output):
                            logs.append(f'COMMAND UNSUPPORTED/FAILED on {host}: {cmd}')
                    except Exception as exc:
                        outputs[cmd]='';logs.append(f'COMMAND ERROR {cmd}: {type(exc).__name__}: {str(exc)[:220]}')
                if follow_neighbors and depth<MAX_NEIGHBOR_DEPTH and not (stop and stop.is_set()):
                    for cmd,parser in (('show cdp neighbors detail',parse_cdp_neighbors),
                                       ('show lldp neighbors detail',parse_lldp_neighbors)):
                        notify(f'{host}: {cmd}')
                        try:
                            output=session.command(cmd,timeout=36)
                            if is_cli_error(output):
                                logs.append(f'COMMAND UNSUPPORTED/FAILED on {host}: {cmd}');continue
                            neighbors.extend(parser(output))
                        except Exception as exc:
                            logs.append(f'COMMAND ERROR {cmd}: {type(exc).__name__}: {str(exc)[:220]}')
                if is_cli_error(outputs.get('show ip arp','')) and not (stop and stop.is_set()):
                    try:
                        outputs['show arp']=session.command('show arp',timeout=36)
                        logs.append('FALLBACK: show arp')
                    except Exception as exc:
                        logs.append(f'COMMAND ERROR show arp: {type(exc).__name__}: {str(exc)[:220]}')
                if is_cli_error(outputs.get('show mac address-table dynamic','')) and not (stop and stop.is_set()):
                    try:
                        outputs['show mac address-table']=session.command('show mac address-table',timeout=36)
                        logs.append('FALLBACK: show mac address-table')
                    except Exception as exc:
                        logs.append(f'COMMAND ERROR show mac address-table: {type(exc).__name__}: {str(exc)[:220]}')
                arp_data=outputs.get('show ip arp','') + '\n' + outputs.get('show arp','')
                l2_data=outputs.get('show mac address-table dynamic','') + '\n' + outputs.get('show mac address-table','')
                arp_rows=parse_arp(arp_data)
                l2_rows=parse_mac_table(l2_data)
                # A targeted query is also useful on switches that only expose
                # address-filtered results or where a massive table was truncated.
                if len(macs) <= 8 and not (stop and stop.is_set()):
                    known={normalize_mac(r['mac']) for r in l2_rows}
                    for target in macs:
                        if target in known:continue
                        cmd='show mac address-table address '+cisco_mac(target)
                        try:
                            output=session.command(cmd,timeout=25)
                            if not is_cli_error(output):
                                l2_data+='\n'+output
                                l2_rows.extend(parse_mac_table(output))
                            else:
                                logs.append(f'COMMAND UNSUPPORTED on {host}: {cmd}')
                        except Exception as exc:
                            logs.append(f'COMMAND ERROR {cmd}: {type(exc).__name__}: {str(exc)[:220]}')
                # Remove redundant entries from fallback/targeted commands.
                l2_rows=list({(r['vlan'],normalize_mac(r['mac']),r['port']):r for r in l2_rows}.values())
                matches_arp=[r for r in arp_rows if r['mac'] in targets]
                matches_l2=[r for r in l2_rows if normalize_mac(r['mac']) in targets]
                logs.append(f'ARP entries parsed: {len(arp_rows)}; target matches: {len(matches_arp)}')
                logs.append(f'Switch MAC entries parsed: {len(l2_rows)}; target matches: {len(matches_l2)}')
                logs.append('MATCHING ARP LINES:')
                logs.extend('  '+r['raw'] for r in matches_arp) if matches_arp else logs.append('  (none)')
                logs.append('MATCHING MAC TABLE LINES:')
                raw_l2=_filter_raw_matching(l2_data,targets)
                logs.extend('  '+line for line in raw_l2) if raw_l2 else logs.append('  (none)')
                neighbor_by_port={}
                if follow_neighbors:
                    logs.append('CDP/LLDP NEIGHBORS:')
                    if not neighbors:logs.append('  (no recognizable neighbors)')
                    for neighbor in neighbors:
                        local,remote,remote_ip=neighbor['local'],neighbor['remote_name'],neighbor['remote_ip']
                        logs.append(f'  {neighbor["protocol"]}: {local} -> {remote} IP={remote_ip or "unknown"}')
                        neighbor_by_port.setdefault(_if_norm(local),neighbor)
                        if (depth<MAX_NEIGHBOR_DEPTH and remote_ip not in queued and
                                _neighbor_ip_allowed(remote_ip) and len(queued)<min(max_devices,MAX_DEVICES)):
                            queue.append((remote_ip,depth+1));queued.add(remote_ip)
                            parent[remote_ip]=(host,local)
                for r in matches_arp:
                    arp_evidence[r['mac']].append({**r,'device':host})
                for r in matches_l2:
                    mac=normalize_mac(r['mac']);port=r['port']
                    neighbor=neighbor_by_port.get(_if_norm(port))
                    logical=_if_norm(port).startswith('po')
                    if neighbor:
                        port_type=f'UPLINK to {neighbor["remote_name"]} ({neighbor["remote_ip"] or "IP unknown"})'
                    elif logical:
                        port_type='PORT-CHANNEL / LIKELY UPLINK; member endpoint unverified'
                    else:
                        port_type='POSSIBLE ACCESS PORT; physical endpoint unverified'
                    mac_evidence[mac].append({'device':host,'mac':mac,'vlan':r['vlan'],
                                              'port':port,'type':port_type,'path':_path_for(host,parent)})
        except Exception as exc:
            explanation=f'{host}: {type(exc).__name__}: {str(exc)[:350]}'
            errors.append(explanation)
            logs.append('SSH CONNECTION ERROR: '+explanation)
            notify(f'Unable to connect to {host}; recorded in TXT log.')
        finally:
            device_reports[host]={
                'ip':host,'name':device_name,'status':'OK' if connected else 'ERROR',
                'log':('IT SWITCH TOOLS - MAC FINDER - DEVICE REPORT\n'
                       'Device IP: '+host+'\n'
                       'Switch name: '+(device_name or 'UNKNOWN')+'\n'
                       'Collected: '+timestamp+'\n\n'+'\n'.join(logs[device_start:])+'\n')
            }
    if queue:
        logs.append(f'DEVICE LIMIT OR STOP: {len(queue)} discovered/pending IP(s) not queried.')
    rows=[]
    logs.extend(['','='*76,'SEARCH RESULTS BY MAC ADDRESS','='*76])
    for mac in macs:
        arps=arp_evidence[mac];l2=mac_evidence[mac]
        iptext=', '.join(dict.fromkeys(r['ip'] for r in arps)) or 'Not found in queried ARP tables'
        logs.extend(['',f'MAC: {mac}',f'IP(s): {iptext}',
                     f'ARP mappings ({len(arps)}):'])
        if arps:
            for r in arps:
                logs.append(f'  Router/Switch={r["device"]} | IP={r["ip"]} | Interface={r["interface"]} | Age={r["age"]} | Type={r["type"]}')
        else:logs.append('  No ARP mapping returned by the queried devices.')
        logs.append(f'MAC address-table learning locations ({len(l2)}):')
        if l2:
            for r in l2:
                logs.append(f'  Device={r["device"]} | VLAN={r["vlan"]} | Port={r["port"]} | {r["type"]} | Trace={r["path"]}')
                rows.append({'mac':mac,'ip':iptext,'device':r['device'],
                             'vlan':r['vlan'],'port':r['port'],'classification':r['type'],'path':r['path']})
        else:
            logs.append('  No learned switch port found. Query the access switches or enable neighbor tracing.')
            rows.append({'mac':mac,'ip':iptext,'device':'','vlan':'','port':'',
                         'classification':'No MAC table match','path':''})
    logs.extend(['','='*76,'CONNECTION / COMMAND ERRORS', '='*76])
    logs.extend('  '+e for e in errors) if errors else logs.append('  (none)')
    logs.extend(['',f'SSH devices attempted: {len(scanned)}',
                 'NOTE: Stale ARP/MAC entries can misidentify a moved host. Switch ARP/MAC tables age out.',
                 'NOTE: With a routed gateway, the access port usually resides on a downstream L2 switch.',
                 'NOTE: CDP/LLDP and SSH visibility are necessary to trace beyond the first neighbor.',
                 'NOTE: MAC addresses are not unique to a single IP (virtual/proxy/bridged systems).',
                 'END OF REPORT',''])
    return {'rows':rows,'log':'\n'.join(logs),'devices':scanned,'errors':errors,
            'stopped':bool(stop and stop.is_set()),'when':timestamp,'device_reports':device_reports}



def save_report_bundle(result: dict, folder: Path, when: datetime | None = None) -> dict:
    """Auto-save a timestamped batch-like run and every attempted device report.

    Name each switch report SwitchName-IP.txt, ERROR-IP.txt on failure,
    plus MAC_FINDER_SUMMARY.txt for the complete MAC correlation.
    This mirrors the existing Cisco Batch Capture naming system.
    """
    folder=Path(folder)
    stamp=(when or datetime.now()).strftime('%Y-%m-%d_%H-%M-%S')
    run_dir=folder/('MAC_Finder_'+stamp)
    n=2
    while run_dir.exists():
        run_dir=folder/(f'MAC_Finder_{stamp}-{n}')
        n+=1
    run_dir.mkdir(parents=True)
    paths=[]
    for ip, device in result.get('device_reports',{}).items():
        # Fully sanitize device-supplied hostnames to prevent file traversal.
        # Use UNKNOWN when the switch does not report a recognizable name.
        name=_filesystem_token(device.get('name',''),'UNKNOWN')
        if device.get('status')=='OK':
            filename=f'{name}-{ip}.txt'
        elif device.get('name'):
            filename=f'ERROR-{name}-{ip}.txt'
        else:
            filename=f'ERROR-{ip}.txt'
        path=_unique_path(run_dir,filename)
        path.write_text(device.get('log',''),encoding='utf-8-sig')
        paths.append(path)
    summary=run_dir/'MAC_FINDER_SUMMARY.txt'
    listing='\n'.join('  '+p.name for p in paths) or '  (none; scan was stopped before contacting devices)'
    body=result['log'].rstrip()+'\n\nDEVICE REPORT FILES (batch-style naming)\n'+listing+'\n'
    summary.write_text(body,encoding='utf-8-sig')
    return {'report_path':summary,'folder':run_dir,'device_paths':paths}

def save_report(data: str, folder: Path, when: datetime | None = None) -> Path:
    folder=Path(folder);folder.mkdir(parents=True,exist_ok=True)
    stamp=(when or datetime.now()).strftime('%Y%m%d_%H%M%S')
    path=folder/f'MAC_Finder_{stamp}.txt';n=2
    while path.exists():
        path=folder/f'MAC_Finder_{stamp}_{n}.txt';n+=1
    path.write_text(data,encoding='utf-8-sig')
    return path


def create_email_report(report_path: Path, target_path: Path) -> Path:
    """Create a real MIME message with the TXT attached. Do NOT auto-send."""
    report_path=Path(report_path);target_path=Path(target_path)
    if not report_path.is_file():raise FileNotFoundError('Save the text report first.')
    m=EmailMessage();m['Subject']='IT Switch Tools - MAC Address Finder Report'
    m.set_content('MAC / IP / switch-port lookup results are attached as a text file.\n'
                  'Please review the report and recipient before sending.\n')
    m.add_attachment(report_path.read_bytes(),maintype='text',subtype='plain',filename=report_path.name)
    target_path.parent.mkdir(parents=True,exist_ok=True);target_path.write_bytes(m.as_bytes())
    return target_path
