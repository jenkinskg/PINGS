"""Batch fleet port-channel and MAC/IP/port inventory (read-only Cisco queries).

Uses the same data parsers as Switch Utils > 1 CHANNELS and Gateway ARP.
A Layer-2 Po has zero or more downstream IPs, NOT one assigned Po IP.
"""
from __future__ import annotations
import csv
import io
import ipaddress
import re
from switch_manager_v3 import (get_channel_report_data, parse_etherchannel_summary,
    parse_mac_table, parse_portchannel_interface_macs, channel_mac_rows, is_cli_error)
from switch_arp_inventory_v7 import (enrich_channel_rows, correlate,
    parse_gateway_addresses, MAX_GATEWAYS)
from mac_finder import normalize_mac
from channel_member_view_v711 import expand_channel_rows

HEADERS = ('Device Name','Device List IP','Switch IP','Switch Name','Type','Port-Channel','IP Address','MAC Address',
           'VLAN','Member Ports','Learned On / Physical Port','State','Protocol',
           'Gateway ARP Source','IP Evidence','Po Interface MAC','Member Port','Member State','Mapping Note')
KEYS = ('device_name','device_ip','switch_ip','switch_name','type','channel','ip','mac','vlan','members','learned_on',
        'status','protocol','gateway','ip_source','interface_mac','member_port','member_state','placement_note')


def _unicast(mac):
    try:
        norm=normalize_mac(mac)
        bits=int(norm[:2],16)
        return norm != '00:00:00:00:00:00' and not bits&1
    except ValueError:
        return False


def _usable(response):
    return bool(response and response.strip() and not is_cli_error(response)
                and not re.search(r'\[(?:QUERY UNAVAILABLE|WARNING: Command response timed out|WARNING: Output exceeded)',response,re.I)
                and not 'ERROR executing command' in response)


def collect_mapping(session, switch_ip, capture_outputs, *, explicit_gateways=(),
                    discover_gateways=False, gateway_session=None, progress=None):
    """Collect live ARP from the batch switch and optionally approved gateway hosts.

    gateway_session is a supplied context manager factory, or None (no remote gateway SSH).
    The function never initiates an unauthorised connection by itself.
    """
    def notify(msg):
        if progress: progress(msg)
    warning=[]
    data=get_channel_report_data(session,capture_outputs)
    extras=('show ip arp','show ip interface brief','show ip default-gateway','show ip route')
    try:
        session.set_paging(0)
        for command in extras:
            result=capture_outputs.get(command,'') or ''
            if not _usable(result):
                notify(f'Batch port mapping: {command}')
                try: result=session.command(command,timeout=45)
                except Exception as exc:
                    result='';warning.append(f'{command}: {type(exc).__name__}')
            if not _usable(result):
                warning.append(f'{command}: no usable response')
                result=''
            data[command]=result
    finally:
        try:session.set_paging(24)
        except Exception: pass
    arp_by_host={switch_ip:data['show ip arp']} if data.get('show ip arp') else {}
    hosts=[]
    if gateway_session is not None:
        discovered = parse_gateway_addresses(data.get('show ip interface brief',''),
                     data.get('show ip default-gateway',''),data.get('show ip route','')) if discover_gateways else []
        for candidate in list(explicit_gateways)+discovered:
            try: address=ipaddress.IPv4Address(candidate)
            except ipaddress.AddressValueError: continue
            if not address.is_private or address.is_multicast or address.is_loopback or str(address)==switch_ip:continue
            if str(address) not in hosts: hosts.append(str(address))
            if len(hosts)>=MAX_GATEWAYS:break
    for host in hosts:
        notify(f'Batch port mapping: gateway {host} ARP')
        try:
            with gateway_session(host) as router:
                router.set_paging(0)
                value=router.command('show ip arp',timeout=45)
                if _usable(value): arp_by_host[host]=value
                else: warning.append(f'Gateway {host}: ARP query unavailable')
        except Exception as exc:
            warning.append(f'Gateway {host}: {type(exc).__name__} obtaining ARP')

    mac_text='\n'.join(data.get(cmd,'') for cmd in ('show mac address-table dynamic','show mac address-table') if _usable(data.get(cmd,'')))
    macs=[m for m in parse_mac_table(mac_text) if _unicast(m.get('mac',''))]
    groups=parse_etherchannel_summary(data.get('show etherchannel summary',''))
    hw=parse_portchannel_interface_macs(data.get('show interfaces port-channel',''))
    base=channel_mac_rows(groups,macs,hw)
    channel_rows=enrich_channel_rows(base,arp_by_host,data.get('show ip interface brief',''),switch_ip)
    # Physical-port rows share the same ARP correlation and don't receive Po member attribution.
    inventory=correlate(mac_text,arp_by_host,data.get('show etherchannel summary',''),
                        data.get('show ip interface brief',''),data.get('show interfaces port-channel',''),switch_ip)
    rows=[]
    for row in channel_rows:
        rows.append(dict(switch_ip=switch_ip, switch_name='', type='PORT-CHANNEL',
            channel=row.get('channel',''),ip=row.get('ip',''),mac=row.get('mac',''),
            vlan=row.get('vlan',''),members=row.get('members',''),learned_on=row.get('learned_on',''),
            status=row.get('status',''),protocol=row.get('protocol',''),
            gateway='',ip_source=row.get('ip_source',''),interface_mac=row.get('interface_mac','')))
    # v7.15: a MAC reported on a member interface must not be labelled as a
    # standalone endpoint on that LACP member. Keep the raw CLI capture for audit.
    from switch_manager_v3 import _canonical_port
    channel_member_ports={_canonical_port(member['port']) for group in groups
                          for member in group['members']}
    excluded_members=set()
    for row in inventory.get('other_ports',[]):
        if not _unicast(row.get('mac','')):continue
        if _canonical_port(row.get('port','')) in channel_member_ports:
            excluded_members.add(row.get('port',''))
            continue
        rows.append(dict(switch_ip=switch_ip,switch_name='',type='PORT',channel='',
            ip=row.get('ip',''),mac=row.get('mac',''),vlan=row.get('vlan',''),
            members='',learned_on=row.get('port',''),status='',protocol='',
            gateway=row.get('gateway',''),ip_source=row.get('evidence',''),interface_mac=''))
    # Preserve gateway source on channel rows where match evidence identifies a gateway.
    # Do not invent a gateway for an absent/ambiguous MAC match.
    from mac_finder import parse_arp
    for row in rows:
        if row['type']!='PORT-CHANNEL' or not row['ip']: continue
        for gw,output in arp_by_host.items():
            if any(item.get('ip')==row['ip'] and item.get('mac')==row.get('mac') for item in parse_arp(output)):
                row['gateway']=gw;break
    def sort_key(row):
        try: return (0,int(ipaddress.IPv4Address(row['ip'])),row['switch_ip'],row['channel'],row['mac'])
        except (KeyError,ValueError):return (1,2**32,row['switch_ip'],row['channel'],row['mac'])
    rows.sort(key=sort_key)
    if excluded_members:
        warning.append('Excluded MACs learned on Po member interfaces from SINGLE PORT matching: '
                       +', '.join(sorted(excluded_members))+'; inspect raw MAC table for details.')
    if not arp_by_host:
        warning.append('No usable ARP table: IP matching requires an L3 switch or configured VLAN gateways.')
    if not groups:
        warning.append('No parseable EtherChannel summary returned; check permissions/IOS support.')
    return rows,warning,list(arp_by_host)


def rows_to_csv(rows, *, grouped=False):
    if grouped: rows=expand_channel_rows(rows)
    stream=io.StringIO(newline='')
    writer=csv.writer(stream)
    writer.writerow(HEADERS)
    for row in rows:
        values=[]
        for key in KEYS:
            value=str(row.get(key,'') or ('UNKNOWN' if key=='ip' and row.get('mac') else ''))
            # Prevent formula execution if arbitrary IOS descriptions reach Excel.
            if value.lstrip().startswith(('=','+','-','@')): value="'"+value
            values.append(value)
        writer.writerow(values)
    return stream.getvalue()


def rows_to_text(rows, warnings=(), gateway_hosts=()):
    """Group by Po number, show every physical member in bundle order."""
    visual=expand_channel_rows(rows)
    output=['='*100, 'BATCH PORT-CHANNEL / MAC / IP / VLAN MAPPING — GROUPED BY PO',
        'MAC/IP shown on FIRST LISTED member for DISPLAY ONLY; actual learned-on Po is retained.',
        'LACP hashing does NOT allow the specific forwarding member to be inferred from a Po MAC entry.',
        'All member ports and Cisco member flags are listed; P=bundled, D=down, s=suspended.',
        'UNKNOWN IP means no matching ARP or device-list evidence.',
        'ARP sources: '+(', '.join(gateway_hosts) if gateway_hosts else 'NONE'),'']
    # v7.15: put confirmed Device List MAC matches on individual switch ports
    # in their own discoverable section; no Po match is required.
    matched_single=[r for r in visual if r.get('type')=='PORT' and r.get('device_name')]
    output += [f'---- DEVICE LIST MATCHES ON SINGLE SWITCH PORTS ({len(matched_single)}) ----',
        'DEVICE NAME | SWITCH PORT | IP (LIVE OR LISTED) | DEVICE LIST IP | MAC | VLAN | IP EVIDENCE']
    if matched_single:
        for r in matched_single:
            output.append(' | '.join(str(v) for v in (
                r.get('device_name',''),r.get('learned_on',''),r.get('ip','') or 'UNKNOWN',
                r.get('device_ip',''),r.get('mac',''),r.get('vlan',''),r.get('ip_source',''))))
    else:
        output.append('No device-list MACs were observed on non-bundled physical ports.')
    output.append('')
    for label,group in [('PORT-CHANNELS',[r for r in visual if r.get('type')=='PORT-CHANNEL']),
                        ('OTHER PHYSICAL PORTS',[r for r in visual if r.get('type')=='PORT'])]:
        output += [f'---- {label} ({len(group)} display rows) ----',
                   'DEVICE NAME | CHANNEL | MEMBER PORT | MEMBER STATE | IP | MAC | VLAN | ACTUAL LEARNED ON | NOTE']
        for r in group:
            output.append(' | '.join(str(x) for x in (
                r.get('device_name',''),r.get('channel',''),r.get('member_port',''),r.get('member_state',''),
                r.get('ip') or ('UNKNOWN' if r.get('mac') else ''),r.get('mac',''),r.get('vlan',''),
                r.get('learned_on',''),r.get('placement_note',''))))
        if not group:output.append('No matching entries returned')
        output.append('')
    if warnings:output += ['WARNINGS / LIMITATIONS:', *(' - '+w for w in warnings), '']
    output += ['='*100]
    return '\n'.join(output)+'\n'
