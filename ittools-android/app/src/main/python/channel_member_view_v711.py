"""v7.11: logical port-channel grouping and exact member-port display.

MAC entries learned on PoXX cannot identify a physical LACP member. For readability,
we display matched device details alongside the FIRST listed member, but preserve
the actual learned-on logical interface and label this as display only.
"""
from __future__ import annotations
from collections import OrderedDict
import re


def channel_order(value):
    match=re.search(r"(?i)(?:port-channel|po)\s*(\d+)",str(value or ""))
    return (0,int(match.group(1))) if match else (1,str(value or "").casefold())


def split_members(value):
    """Return the complete ordered list of advertised ports plus their flags."""
    if isinstance(value,list):
        return [(str(x.get('port','')),str(x.get('state',''))) for x in value if x.get('port')]
    members=[]
    for item in str(value or '').split(','):
        item=item.strip()
        match=re.fullmatch(r'([^()\s,]+)\(([^()]*)\)',item)
        if match:members.append((match.group(1),match.group(2)))
        elif item and item!='(none advertised)':members.append((item,''))
    return members


def expand_channel_rows(rows, *, include_other_ports=True):
    """One row per member, matched MAC/IP shown on the first member only.

    With multiple MACs on the same channel, repeated matched rows use the FIRST
    member as a visual anchor. Remaining member ports appear once each. These
    rows must never be interpreted as a forwarding-member determination.
    """
    grouped=OrderedDict();others=[]
    for original in rows:
        r=dict(original)
        channel=r.get('channel') or (r.get('port') if str(r.get('type','')).upper()=='PORT-CHANNEL' else '')
        if channel and (str(r.get('type','')).upper()=='PORT-CHANNEL' or not r.get('type')):
            key=(str(r.get('switch_ip','')),str(channel).lower())
            grouped.setdefault(key,[]).append(r)
        else:
            others.append(r)
    out=[]
    for key,entries in sorted(grouped.items(), key=lambda pair:(pair[0][0],channel_order(pair[1][0].get('channel') or pair[1][0].get('port')))):
        first=entries[0]
        channel=first.get('channel') or first.get('port') or ''
        members=split_members(next((r.get('members') for r in entries if r.get('members')),''))
        if not members:members=[('', '')]
        first_port,first_state=members[0]
        matching=[]
        for r in entries:
            row=dict(r)
            mac=str(row.get('mac','')).strip()
            if mac and mac.upper() not in ('UNKNOWN','NOT IN MAC TABLE'):
                matching.append(row)
        if not matching:matching=[dict(first)]
        for r in matching:
            row=dict(r)
            row.update(member_port=first_port,member_state=first_state,group_channel=channel,
                       placement_note=('LOCAL L3 IP configured on logical Po; displayed first member only.'
                                       if str(r.get('ip_source') or r.get('evidence') or '').startswith(('CONFIGURED ON','IP CONFIGURED ON')) else 'DISPLAY ONLY on first member; learned on '+str(r.get('learned_on') or channel)+
                                       '; exact forwarding member NOT determined.'
                                       if r.get('mac') and str(r.get('mac')).upper() not in ('NOT IN MAC TABLE','UNKNOWN')
                                       else 'No learned endpoint MAC on this channel.'))
            out.append(row)
        for port,state in members[1:]:
            row=dict(first)
            # Additional member rows cannot inherit an endpoint identity/IP/VLAN.
            for field in ('device_name','device_ip','ip','mac','vlan','gateway','ip_source','evidence','learned_on','interface_mac'):
                row[field]=''
            row.update(member_port=port,member_state=state,group_channel=channel,
                placement_note='Bundle member only; no endpoint-to-member attribution.')
            out.append(row)
    if include_other_ports:
        for original in others:
            row=dict(original)
            row.update(member_port=row.get('learned_on') or row.get('port') or '',member_state='',
                group_channel='',placement_note='Physical port observation (not a port-channel member).')
            out.append(row)
    return out
