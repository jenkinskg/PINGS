"""IT Switch Tools v8.0: locate Device List MACs in a Cisco switch's learned MAC table.

This read-only report describes the observed forwarding interface; it cannot prove
that a host is directly connected rather than reachable through another switch.
"""
from __future__ import annotations
import csv
import io
import ipaddress
import re
from datetime import datetime
from device_inventory_v710 import normalize_mac
from switch_manager_v3 import parse_mac_table, parse_etherchannel_summary
from mac_finder import parse_arp, _if_norm

COLUMNS=('Device Name','Device List IP','Observed ARP IP','MAC Address','VLAN',
         'Learned On Switch Port','Attachment','Port-Channel Members','IP Evidence','Notes')


def lookup_devices(mac_output, channel_output, devices, arp_output=''):
    """Match by complete normalized MAC only, without inventing a final hop.

    Returns all unique observed MAC/VLAN/port matches, even on regular access ports.
    An ambiguous MAC observed on several ports is shown several times, not guessed.
    """
    groups=parse_etherchannel_summary(channel_output)
    grouped={_if_norm(g['port_channel']):g for g in groups}
    members={_if_norm(m['port']):g for g in groups for m in g['members']}
    arp={}
    for item in parse_arp(arp_output):
        key=normalize_mac(item['mac'])
        if not key:continue
        vlan_match=re.search(r'(?i)\bVlan(\d+)',item.get('interface',''))
        vlan=vlan_match.group(1) if vlan_match else ''
        arp.setdefault(key,[]).append((str(item['ip']),vlan))
    rows=[];seen=set()
    for item in parse_mac_table(mac_output):
        key=normalize_mac(item['mac'])
        if not key or key not in devices:continue
        port=item['port'];vlan=str(item['vlan']);canonical=_if_norm(port)
        signature=(key,vlan,canonical)
        if signature in seen:continue
        seen.add(signature)
        device=devices[key]
        group=grouped.get(canonical)
        member_group=members.get(canonical)
        if group:
            kind='PORT-CHANNEL'
            all_members=', '.join(f"{m['port']}({m['state']})" for m in group['members'])
            note='Learned on logical port-channel; exact physical member cannot be determined.'
        elif member_group:
            kind='PORT-CHANNEL MEMBER'
            all_members=', '.join(f"{m['port']}({m['state']})" for m in member_group['members'])
            note=f"Learned on {port}; part of {member_group['port_channel']}. Downstream endpoint location is unverified."
        else:
            kind='PHYSICAL PORT'
            all_members=''
            note='Learned on this switch interface; a downstream switch/phone may still be present.'
        entries=arp.get(key,[])
        same_vlan=sorted({ip for ip,v in entries if v==vlan},key=lambda ip:int(ipaddress.IPv4Address(ip)))
        untagged=sorted({ip for ip,v in entries if not v},key=lambda ip:int(ipaddress.IPv4Address(ip)))
        observed=same_vlan or untagged
        ip_observed=', '.join(observed)
        evidence=('Local switch ARP (VLAN verified)' if same_vlan else
                  'Local switch ARP (VLAN unverified)' if observed else
                  'Device List IP only (not verified by ARP)' if device['device_ip'] else
                  'Device List MAC/name match (no listed IPv4)')
        if observed and device['device_ip'] and device['device_ip'] not in observed:
            note+=' Device List IP differs from observed ARP IP.'
        rows.append({'device_name':device['device_name'],'device_ip':device['device_ip'],
                     'observed_ip':ip_observed,'mac':key,'vlan':vlan,'port':port,
                     'attachment':kind,'members':all_members,'ip_evidence':evidence,'note':note})
    def order(row):
        match=re.match(r'(?i)^(?:Po|Port-channel)(\d+)',row['port'])
        return (row['device_name'].casefold(),0 if row['attachment']=='PHYSICAL PORT' else 1,
                int(match.group(1)) if match else 0,row['port'].casefold(),row['vlan'],row['mac'])
    return sorted(rows,key=order)


def to_csv(rows):
    output=io.StringIO(newline='');writer=csv.writer(output)
    writer.writerow(COLUMNS)
    for r in rows:
        data=[r.get(key,'') for key in ('device_name','device_ip','observed_ip','mac','vlan','port',
                                       'attachment','members','ip_evidence','note')]
        # Avoid CSV formula injection when exported data is opened in Excel.
        writer.writerow(["'"+str(v) if str(v).lstrip().startswith(('=','+','-','@')) else v for v in data])
    return output.getvalue()


def to_text(rows,switch=''):
    lines=['IT SWITCH TOOLS v8.0.1 — DEVICE TO PORT MAPPING',
           'Switch: '+str(switch),'Captured: '+datetime.now().isoformat(timespec='seconds'),
           'Only MAC addresses in the saved Device List are shown.',
           'A learned physical switch port may be an uplink or have devices behind a phone/switch.',
           'A MAC learned on Po cannot be assigned to one physical member without other evidence.','']
    lines+=[' | '.join((r['device_name'],r['device_ip'],r['observed_ip'] or 'NO LOCAL ARP',r['mac'],
                        r['vlan'],r['port'],r['attachment'],r['members'],r['ip_evidence'],r['note'])) for r in rows]
    if not rows:lines.append('No Device List MACs were learned on this switch in the captured table.')
    return '\n'.join(lines)+'\n'


def match_diagnostics(mac_output, devices, warnings=(), device_list_path='', switch=''):
    """Auditable explanation of why a switch scan did or did not match.

    Uses the exact same MAC normalization and CLI parser as live lookup.
    It never guesses a port from a similar OUI/IP, and includes no passwords.
    """
    from collections import Counter
    from switch_manager_v3 import parse_mac_table
    parsed = parse_mac_table(mac_output)
    usable = [(normalize_mac(r.get('mac')), r) for r in parsed]
    usable = [(key,r) for key,r in usable if key]
    observed = {key for key,_ in usable}
    indexed = set(devices)
    both = observed & indexed
    reasons = Counter(re.sub(r'^Line \d+: ', '', str(w)) for w in warnings)
    lines = [
        'IT SWITCH TOOLS v8.0.1 - DEVICE TO PORT MATCH DIAGNOSTICS',
        'Switch: ' + str(switch),
        'Device List path: ' + str(device_list_path or '(not selected)'),
        f'Switch learned MAC/VLAN/port entries: {len(parsed)}',
        f'Usable distinct switch MACs: {len(observed)}',
        f'Indexed Device List MAC aliases: {len(indexed)}',
        f'MACs present in BOTH files: {len(both)}',
        f'Device List warnings: {len(warnings)}',
        '', 'WHAT THIS MEANS',
    ]
    if not parsed:
        lines.append('No recognizable entries in show mac address-table; check switch command output.')
    elif not indexed:
        lines.append('Device List has no usable MACs. Verify saved file path and format.')
    elif not both:
        lines.extend([
            'ZERO MAC OVERLAP: None of the MACs returned by this switch occur in the loaded Device List.',
            'Check that you selected the intended AP inventory and queried the intended switch/VLAN.',
            'Compare the switch MACs below with your Device List Ethernet MAC field.',
            'Missing IPs do NOT prevent name-to-port matches.',
        ])
    else:
        lines.append(f'{len(both)} MAC(s) overlap. If the GUI is empty, inspect the port-column parser and CLI format.')
    lines.extend(['', 'INVENTORY WARNING TYPES (not every warning means a skipped device)'])
    for reason, count in sorted(reasons.items(), key=lambda x:(-x[1], x[0])):
        lines.append(f'{count:6d}  {reason}')
    if not reasons:
        lines.append('(none)')
    lines.extend(['', 'FIRST 40 INVENTORY WARNINGS'])
    lines.extend(str(w) for w in list(warnings)[:40])
    if not warnings:lines.append('(none)')
    lines.extend(['', 'ALL LEARNED SWITCH MACS (MAC | VLAN | LEARNED PORT | INVENTORY MATCH)'])
    for key, row in usable[:10000]:
        device = devices.get(key)
        match = (f"{device['device_name']} | {device.get('device_ip') or '(no IPv4 listed)'}" if device else 'NOT IN DEVICE LIST')
        lines.append(' | '.join((key, str(row.get('vlan','')), str(row.get('port','')), match)))
    if len(usable) > 10000:lines.append('(additional entries omitted)')
    lines.extend(['', 'FIRST 40 LOADED DEVICE LIST MAC ALIASES'])
    for key in sorted(indexed)[:40]:
        item = devices[key]
        lines.append(' | '.join((key, str(item.get('device_name','')),str(item.get('device_ip','')))))
    return '\n'.join(lines)+'\n'
