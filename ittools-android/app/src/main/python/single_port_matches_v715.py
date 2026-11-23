"""v7.15: match known devices learned on individual switch interfaces.

The user-selected Device List is used only by MAC; a name/IP is never
fabricated from an arbitrary address or attributed to a Po physical member.
"""
from __future__ import annotations
import re
from switch_arp_inventory_v7 import correlate
from switch_manager_v3 import parse_etherchannel_summary, _canonical_port
from device_inventory_v710 import enrich_rows, normalize_mac


def _port_order(text):
    return tuple(int(s) if s.isdigit() else s.casefold() for s in re.findall(r"[0-9]+|[^0-9]+", str(text or "")))


def find_named_single_ports(mac_output, devices, *, arp_by_host=None,
                            channel_output='', brief_output='',
                            interface_output='', switch_ip=''):
    """Return named, MAC-confirmed non-bundled physical-port observations.

    ARP is optional. When absent, the Device List IP is labelled unverified.
    MAC entries on EtherChannel member interfaces are excluded because the
    logical channel, not a physical member, owns forwarding attribution.
    """
    if not devices:
        return []
    member_ports={_canonical_port(m['port']) for g in parse_etherchannel_summary(channel_output)
                  for m in g['members']}
    observed=correlate(mac_output,arp_by_host or {},channel_output,
                       brief_output,interface_output,switch_ip)
    candidates=[]
    for original in observed['other_ports']:
        actual_port=str(original.get('port','')).strip()
        if _canonical_port(actual_port) in member_ports:
            continue
        mac=normalize_mac(original.get('mac',''))
        if not mac or mac not in devices:
            continue
        candidates.append(dict(original))
    named=enrich_rows(candidates,devices)
    result=[];seen=set()
    for entry in named:
        port=str(entry.get('port','')).strip()
        key=(normalize_mac(entry.get('mac','')),_canonical_port(port),str(entry.get('vlan','')),
             str(entry.get('ip','')))
        if key in seen:
            continue
        seen.add(key)
        evidence=str(entry.get('evidence',''))
        result.append({
            'type':'PORT','channel':'SINGLE PORT', 'port':port, 'learned_on':port,
            'members':'','member_port':port,'member_state':'',
            'status':'','protocol':'','interface_mac':'',
            'device_name':entry['device_name'],'device_ip':entry['device_ip'],
            'mac':entry['mac'],'vlan':entry.get('vlan',''),
            'ip':entry.get('ip',''), 'ip_source':entry.get('ip_source', evidence),
            'gateway':entry.get('gateway',''),
            'placement_note':'Device List matched MAC learned on '+port+
                 '; check whether this is an endpoint or an uplink/trunk.'
        })
    return sorted(result,key=lambda r:(_port_order(r['learned_on']),str(r['vlan']),r['mac'],r['ip']))
