"""Shared v8.8 TDR labels grounded in the current switch's channel report.

Names on Po interfaces describe channel associations, never a verified forwarding
member. Preserve every distinct name and that evidence in the report/export.
"""
import re
from channel_member_view_v711 import split_members
from tdr_test import interface

_EMPTY={'','-','—','unknown','n/a','none','not in mac table'}

def labels_for_switch(rows,host,report_host):
    host=str(host).strip().casefold()
    if not host or host!=str(report_host).strip().casefold():return {}
    collected={}
    for row in rows:
        observed=str(row.get('switch_ip') or '').strip().casefold()
        if observed and observed!=host:continue
        name=str(row.get('device_name') or '').strip()
        if name.casefold() in _EMPTY:continue
        logical=str(row.get('group_channel') or row.get('channel') or '').strip()
        if not logical and str(row.get('type','')).upper()=='PORT-CHANNEL':logical=str(row.get('port',''))
        channel=re.fullmatch(r'(?:Po|Port-channel)(\d+)',logical,re.I)
        if channel:
            channel='Po'+channel[1]
            members=split_members(row.get('members',''))
            # Expanded display rows may only retain member_port. Its name is
            # still a channel association, not member-specific forwarding proof.
            if not members and row.get('member_port'):members=[(row['member_port'],'')]
            basis='Port-channel association; exact forwarding member not determined'
        else:
            channel=''
            physical=row.get('member_port') or row.get('learned_on') or row.get('port') or ''
            members=[(physical,'')]
            basis='Physical port observation in channel view'
        for port,_ in members:
            try:port=interface(port)
            except ValueError:continue
            item=collected.setdefault(port,{'names':set(),'channels':set(),'basis':set()})
            item['names'].add(name)
            if channel:item['channels'].add(channel)
            item['basis'].add(basis)
    return {port:{'device_name':'; '.join(sorted(v['names'],key=str.casefold)),
                  'port_channel':'; '.join(sorted(v['channels'])),
                  'name_basis':'; '.join(sorted(v['basis']))}
            for port,v in collected.items()}

def label_for_port(labels,port):
    try:port=interface(port)
    except ValueError:return {'device_name':'','port_channel':'','name_basis':''}
    return dict(labels.get(port,{'device_name':'','port_channel':'','name_basis':''}))
