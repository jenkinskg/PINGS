"""Read-only Cisco gateway ARP to switch-port MAC correlation, with Po grouping.

Layer-2 port-channels carry multiple IP/MAC endpoints; the interface itself does
not have an IP unless configured as L3. Unobserved mappings stay UNKNOWN.
"""
from __future__ import annotations
from datetime import datetime
import csv
import io
import ipaddress
import json
from pathlib import Path
import re
from switch_manager_v3 import parse_mac_table, parse_etherchannel_summary, parse_portchannel_interface_macs, scrub_terminal, is_cli_error, _channel_number
from mac_finder import parse_arp, normalize_mac, _if_norm
from channel_member_view_v711 import expand_channel_rows, channel_order

MAX_GATEWAYS=12
MAX_ROWS=15000

def parse_gateway_addresses(brief='', default_gateway='', routing=''):
    """Suggest ONLY gateways explicit in default gateway and route next-hops.

    SVI addresses are local interface IPs, not automatically upstream gateways.
    """
    found=set()
    text=default_gateway+'\n'+routing
    for m in re.finditer(r'(?im)\b(?:default[ -]gateway(?: is)?|gateway of last resort is|via)\s+(?:(?:to\s+)?(?:ip\s*)?)?((?:\d{1,3}\.){3}\d{1,3})\b',text):
        try:
            address=ipaddress.IPv4Address(m.group(1))
            if address.is_private and not(address.is_loopback or address.is_link_local or address.is_multicast):found.add(str(address))
        except ipaddress.AddressValueError:pass
    return sorted(found,key=lambda s:int(ipaddress.IPv4Address(s)))[:MAX_GATEWAYS]

def parse_layer3_portchannels(brief):
    """IP assigned directly to a port-channel, not IPs of devices beyond it."""
    found={}
    for line in scrub_terminal(brief).splitlines():
        parts=line.split()
        if len(parts)<2 or not re.fullmatch(r'(?:Port-channel|Po)\d+(?:\.\d+)?',parts[0],re.I):continue
        try:ip=ipaddress.IPv4Address(parts[1])
        except ipaddress.AddressValueError:continue
        if not ip.is_unspecified: found[_if_norm(parts[0])]=str(ip)
    return found

def ip_sort(row):
    try:return (0,int(ipaddress.IPv4Address(row.get('ip',''))),row.get('mac',''))
    except ipaddress.AddressValueError:return (1,2**32,row.get('mac',''))

def correlate(mac_output,arp_by_host,channel_output='',brief_output='',interface_output='',switch_host=''):
    """Build observed Po and non-Po MAC/IP rows; ARP from gateways may be partial/stale."""
    macs=parse_mac_table(mac_output)
    groups=parse_etherchannel_summary(channel_output)
    direct_ip=parse_layer3_portchannels(brief_output)
    group_members={_if_norm(g['port_channel']):', '.join(f"{m['port']}({m['state']})" for m in g['members']) for g in groups}
    po_hw=parse_portchannel_interface_macs(interface_output)
    arp={}; conflicts=set()
    for host,output in arp_by_host.items():
        for entry in parse_arp(output):
            mac=entry['mac'];vlan_match=re.search(r'(?i)\bVlan(\d+)',entry.get('interface',''))
            vlan=vlan_match.group(1) if vlan_match else ''
            key=(mac,vlan)
            arp.setdefault(key,[]).append({'ip':entry['ip'],'gateway':host,'interface':entry['interface']})
    rows=[];seen=set()
    for m in macs[:MAX_ROWS]:
        try:mac=normalize_mac(m['mac'])
        except ValueError:continue
        vlan=str(m['vlan']); port=m['port'];is_po=_if_norm(port).startswith('po')
        candidates=arp.get((mac,vlan),[])
        if not candidates:
            # If VLAN cannot be verified from the router's ARP interface, only
            # attribute the IP with an explicit warning about ambiguity.
            candidates=arp.get((mac,''),[])
            evidence='ARP match; gateway VLAN NOT VERIFIED' if candidates else 'NO ARP MATCH'
        else:evidence='ARP VLAN + switch MAC match'
        for entry in candidates or [None]:
            ip=entry['ip'] if entry else ''
            key=(mac,vlan,_if_norm(port),ip)
            if key in seen:continue
            seen.add(key)
            rows.append({'type':'PORT-CHANNEL' if is_po else 'PORT', 'port':port,'vlan':vlan,
                 'mac':mac,'ip':ip,'gateway':entry['gateway'] if entry else '',
                 'evidence':evidence, 'state':'', 'members':group_members.get(_if_norm(port),'') if is_po else '', 'learned_on':port, 'note':'Learned through uplink; NOT necessarily final device port' if is_po else ''})
    for logical,ip in direct_ip.items():
        # Only addresses configured directly on layer-3 Po interfaces qualify as Po IPs.
        physical=next((g['port_channel'] for g in groups if _if_norm(g['port_channel'])==logical),logical)
        rows.append({'type':'PORT-CHANNEL','port':physical,'vlan':'L3','mac':normalize_mac(po_hw[_channel_number(logical)]) if _channel_number(logical) in po_hw else '',
          'ip':ip,'gateway':switch_host,'evidence':'IP CONFIGURED ON PORT-CHANNEL','state':'','members':group_members.get(_if_norm(physical),''),'learned_on':'LOCAL L3', 'note':'Local routed port-channel IP'})
    # Include Po without learned MAC, rather than silently missing new/empty channels.
    existing={_if_norm(r['port']) for r in rows if r['type']=='PORT-CHANNEL'}
    for group in groups:
        logical=group['port_channel'];norm=_if_norm(logical)
        if norm in existing:continue
        rows.append({'type':'PORT-CHANNEL','port':logical,'vlan':'','mac':'','ip':'','gateway':'',
                     'evidence':'NO MAC LEARNED','state':'','members':group_members.get(norm,''),'learned_on':'', 'note':'No endpoint MAC/IP observed on this logical channel'})
    rows=sorted(rows,key=ip_sort)
    return {'port_channels':[r for r in rows if r['type']=='PORT-CHANNEL'],
            'other_ports':[r for r in rows if r['type']=='PORT'],
            'group_count':len(groups),'mac_count':len(macs),'arp_entries':sum(len(parse_arp(x)) for x in arp_by_host.values()),
            'truncated':len(macs)>MAX_ROWS,'errors':[], 'gateway_hosts':list(arp_by_host)}

def baseline_key(row):
    return '|'.join((row['type'],row['port'].lower(),row['vlan'],row['mac'],row['ip']))

def compare_baseline(inventory, baseline):
    """Mark new/changed observations while preserving the previous snapshot."""
    prior=set(baseline or [])
    for section in ('port_channels','other_ports'):
        for row in inventory[section]:row['state']='NEW / CHANGED' if prior and baseline_key(row) not in prior else ('BASELINE NOT SET' if not prior else 'SEEN BEFORE')
    return inventory

def snapshot(inventory):
    return sorted({baseline_key(r) for sec in ('port_channels','other_ports') for r in inventory[sec]})

def to_csv(inventory):
    """Backward-compatible name used by earlier v7 tests."""
    return export_inventory_csv(inventory)


EXPORT_COLUMNS = ('Device Name','Device List IP','Type', 'IP Address', 'MAC Address', 'VLAN', 'Switch Port / Port-Channel',
                  'Gateway Queried', 'Evidence', 'Compare', 'Notes', 'Member Port', 'Member State', 'All Member Ports', 'Actually Learned On', 'Mapping Note')


def gateway_grouped_rows(inventory):
    """Grouped Po data + other ports; do not alter raw baseline observations."""
    source=[dict(x,channel=x.get('port','')) for x in inventory.get('port_channels',[])]
    source+=list(inventory.get('other_ports',[]))
    return expand_channel_rows(source)


def inventory_export_rows(inventory):
    """All entries by numeric Po, then members, then regular physical ports."""
    entries=gateway_grouped_rows(inventory)
    return [[r.get('device_name', ''),r.get('device_ip',''),r.get('type', ''),
             r.get('ip') or ('UNKNOWN' if r.get('mac') else ''),r.get('mac') or ('UNKNOWN' if r.get('type')=='PORT' else ''),
             r.get('vlan', ''), r.get('port', ''), r.get('gateway', ''), r.get('evidence', ''),
             r.get('state', ''), r.get('note', ''), r.get('member_port',''),r.get('member_state',''),
             r.get('members',''),r.get('learned_on',''),r.get('placement_note','')] for r in entries]


def export_inventory_csv(inventory):
    """Export the actual matched entries; never export only the status or count."""
    buffer = io.StringIO(newline='')
    writer = csv.writer(buffer)
    writer.writerow(EXPORT_COLUMNS)
    writer.writerows(inventory_export_rows(inventory))
    return buffer.getvalue()


def export_inventory_text(inventory, switch=''):
    """Gateway ARP text view matches grouped Po rows, preserving original evidence."""
    lines=['IT SWITCH TOOLS — GATEWAY ARP / SWITCH PORT INVENTORY',
           'Switch: '+(switch or 'UNKNOWN'),
           'Captured: '+datetime.now().isoformat(timespec='seconds'),
           'MAC/IP on the first listed Po member is DISPLAY ONLY: NOT a physical-member forwarding claim.',
           'Sorted by numeric Port-Channel, then physical member ports.','']
    rows=gateway_grouped_rows(inventory)
    for label,part in (('PORT CHANNELS',[r for r in rows if r.get('type')=='PORT-CHANNEL']),
                       ('OTHER PORTS',[r for r in rows if r.get('type')=='PORT'])):
        lines.append('==== '+label+' ====')
        lines.append('DEVICE | Po | MEMBER | FLAG | IP | MAC | VLAN | ACTUAL LEARNED ON | EVIDENCE')
        for r in part:
            lines.append(' | '.join(str(x) for x in (r.get('device_name',''),r.get('port',''),
                r.get('member_port',''),r.get('member_state',''),r.get('ip',''),r.get('mac',''),
                r.get('vlan',''),r.get('learned_on',''),r.get('evidence',''))))
        if not part:lines.append('(No rows observed)')
        lines.append('')
    if inventory.get('errors'):
        lines.extend(['QUERY ERRORS / WARNINGS:',*map(str,inventory['errors'])])
    return '\n'.join(lines)+'\n'


def enrich_channel_rows(rows, arp_by_host=None, brief_output='', switch_host='', cached_rows=None):
    """Attach observed IPs to each Po's learned endpoint MAC, preserving ambiguity.

    A Layer-2 port channel can learn MANY MAC/IP endpoints, not one Po IP.
    An L3 port-channel interface address is listed as a separate local entry.
    Unknown addresses stay UNKNOWN, and rows are not fabricated from gateway IPs.
    """
    arp_by_host = arp_by_host or {}
    observations = []
    for host, output in arp_by_host.items():
        for item in parse_arp(output):
            try: mac = normalize_mac(item['mac'])
            except ValueError: continue
            vlan_match = re.search(r'(?i)\bVlan(\d+)', item.get('interface', ''))
            observations.append(dict(ip=item['ip'], mac=mac,
                vlan=vlan_match.group(1) if vlan_match else '',
                source='LIVE ARP: '+host))
    # Cached evidence is lower priority and must be marked explicitly.
    for item in cached_rows or []:
        try: mac = normalize_mac(item.get('mac', ''))
        except ValueError: continue
        try: ip = str(ipaddress.IPv4Address(item.get('ip','')))
        except ipaddress.AddressValueError: continue
        observations.append(dict(ip=ip, mac=mac, vlan=str(item.get('vlan','')),
                                 source='CACHED Gateway ARP (refresh for live data)'))
    direct = parse_layer3_portchannels(brief_output)
    # Match same VLAN first; never turn a mismatched VLAN into a certain match.
    output=[]
    for row in rows:
        mac_text=row.get('mac','')
        try: mac=normalize_mac(mac_text)
        except ValueError: mac=''
        vlan=str(row.get('vlan',''))
        exact=[x for x in observations if x['mac']==mac and x['vlan']==vlan] if mac and vlan else []
        weak=[x for x in observations if x['mac']==mac and not x['vlan']] if mac and not exact else []
        matches=exact or weak
        # Prefer fresh over cache for each IPv4; retain multiple IPs per MAC.
        unique={}
        for x in matches:
            if x['ip'] not in unique or x['source'].startswith('LIVE ARP:'):
                unique[x['ip']]=x
        if unique:
            for ip, entry in sorted(unique.items(),key=lambda kv:int(ipaddress.IPv4Address(kv[0]))):
                enriched=dict(row)
                enriched['ip']=ip
                enriched['ip_source']=entry['source'] + (' (VLAN verified)' if exact else ' (VLAN unverified)')
                output.append(enriched)
        else:
            enriched=dict(row);enriched['ip']='';enriched['ip_source']='No matching ARP observation'
            output.append(enriched)
    # Routed Po IP is distinct from remote IPs *behind* that Po.
    for logical, ip in direct.items():
        matching=[r for r in rows if _if_norm(r['channel'])==logical]
        if matching:
            representative=matching[0]
            route_row=dict(representative, mac='(LOCAL PORT-CHANNEL)', vlan='L3',learned_on='LOCAL L3',
                           ip=ip, ip_source='CONFIGURED ON ROUTED PORT-CHANNEL')
            # If unlearned Po row is a placeholder, use it for L3 data instead of duplicating.
            if len(matching)==1 and matching[0].get('mac')=='Not in MAC table':
                output=[x for x in output if not(x['channel']==representative['channel'] and x['mac']=='Not in MAC table')]
            output.append(route_row)
    def sort_key(r):
        try: return (0,int(ipaddress.IPv4Address(r['ip'])),r.get('channel',''),r.get('mac',''))
        except (ValueError,KeyError): return (1,2**32,r.get('channel',''),r.get('mac',''))
    return sorted(output,key=sort_key)
