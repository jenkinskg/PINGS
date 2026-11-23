"""Summarize Cisco PC-through-VoIP-phone switch ports without inventing device IDs."""
from __future__ import annotations
import re

_MAC = re.compile(r'(?i)\b((?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})\b')

def _clean_mac(value):
    clean=re.sub('[^0-9a-f]','',value.lower())
    return ':'.join(clean[i:i+2] for i in range(0,12,2)) if len(clean)==12 else value

def _get_line(output, pattern):
    m=re.search(pattern,output,re.I|re.M)
    return m.group(1).strip() if m else ''

def summarize_port(host: str, iface: str, outputs: dict[str,str]) -> str:
    """Report evidence separately from topology guesses; switch data is authoritative."""
    config=outputs.get('SWITCHPORT / VLANS','')+'\n'+outputs.get('FULL PORT RUNNING CONFIG','')
    access=_get_line(config,r'^\s*(?:Access Mode VLAN\s*:\s*|switchport access vlan\s+)(\d+[^\r\n]*)')
    voice=_get_line(config,r'^\s*(?:Voice VLAN\s*:\s*|switchport voice vlan\s+)(\d+[^\r\n]*)')
    opmode=_get_line(config,r'^\s*Operational Mode\s*:\s*([^\r\n]+)')
    macs=outputs.get('MAC ADDRESS TABLE','')
    discovered=[];seen=set()
    for line in macs.splitlines():
        match=re.search(r'^\s*(\d{1,4})\s+((?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})\s+(?:DYNAMIC|STATIC|dynamic|static)\s+(\S+)',line,re.I)
        if not match:continue
        vlan,mac,port=match.groups();identifier=(vlan,_clean_mac(mac),port)
        if identifier not in seen:
            seen.add(identifier);discovered.append(identifier)
    cdp=outputs.get('CDP NEIGHBOR DETAILS','');lldp=outputs.get('LLDP NEIGHBOR DETAILS','')
    phone=bool(re.search(r'(?i)\b(?:IP\s*Phone|SEP[0-9A-F]{12}|Polycom|Yealink|Avaya IP Phone|Grandstream|Mitel|Telephone)\b',cdp+'\n'+lldp))
    neighbor=_get_line(cdp+'\n'+lldp,r'^\s*(?:Device ID|System Name)\s*:\s*([^\r\n]+)')
    lines=['========== SWITCH PORT / PHONE / PC SUMMARY ==========','Switch: '+host+'    Interface: '+iface,
           'Operational mode: '+(opmode or 'not reported'),
           'DATA / ACCESS VLAN: '+(access or 'not reported'),
           'VOICE VLAN: '+(voice or 'not reported'),
           'Direct neighbor: '+(neighbor or 'not reported'),
           'Phone identified by CDP/LLDP: '+('YES' if phone else 'NO / NOT REPORTED'),
           'LEARNED MAC ADDRESSES ON THIS PORT:']
    if not discovered:lines+=['  Not reported (may be aged out, or hardware/firmware differs)']
    voice_num=re.match(r'^\d+',voice).group() if re.match(r'^\d+',voice) else None
    access_num=re.match(r'^\d+',access).group() if re.match(r'^\d+',access) else None
    for vlan,mac,port in discovered:
        note=''
        if phone and voice_num and vlan==voice_num:note=' — possible PHONE MAC (voice VLAN)'
        elif phone and access_num and vlan==access_num:note=' — possible PC MAC (data VLAN)'
        lines.append(f'  VLAN {vlan} | {mac} | learned {port}{note}')
    if phone:
        lines.append('Phone may shield upstream CDP/LLDP from PC. Switch CLI can identify its real physical port.')
        lines.append('MAC-to-device labels are inferred by VLAN and MUST be verified; phones/PCs can use unusual VLANs.')
    else:
        lines.append('No verified phone neighbor; device names cannot be inferred reliably from MAC table alone.')
    lines.append('==============================================')
    return '\n'.join(lines)+'\n'
