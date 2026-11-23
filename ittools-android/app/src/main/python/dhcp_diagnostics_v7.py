"""DHCP option evidence for network technicians. Scapy/Npcap optional.

Passive capture avoids modifying a lease. Optional DHCPINFORM never asks for an address
assignment, but servers are free to ignore it. Option 60 is CLIENT-sent, not a
server-supplied lease value. A missing option cannot be inferred without observing
an appropriate DHCP exchange on the correct VLAN/monitor port.
"""
from __future__ import annotations
from dataclasses import dataclass
import time
import ipaddress
import re

# Scapy may return either these symbolic names or numeric strings.
OPTION_CODES = {
 'subnet_mask':1,'time_zone':2,'router':3,'time_server':4,'name_server':5,
 'domain_name_server':6,'log_server':7,'hostname':12,'domain':15,
 'domain_name':15,'broadcast_address':28,'requested_addr':50,'lease_time':51,
 'message_type':53,'server_id':54,'param_req_list':55,'vendor_class_id':60,
 'vendor_specific':43,'vendor_specific_information':43,'vendor_class_identifier':60,
 'tftp_server_name':66,'boot_file_name':67,'tftp_server':150,
 'ntp_servers':42,'client_id':61,'classless_static_routes':121,
}
OPTION_LABELS={1:'Subnet mask',3:'Gateway/router',6:'DNS servers',15:'DNS domain',
 42:'NTP server',43:'Vendor-specific (Aruba)',50:'Requested IP',51:'Lease time',
 53:'DHCP message type',54:'DHCP server',55:'Requested options',60:'Vendor class (client)',
 61:'Client identifier',66:'TFTP server',67:'Boot filename',119:'Search domain',
 121:'Classless routes',150:'TFTP servers'}
MESSAGE_TYPES={1:'DISCOVER',2:'OFFER',3:'REQUEST',4:'DECLINE',5:'ACK',6:'NAK',7:'RELEASE',8:'INFORM'}
REQUIRED={6:'Server DNS (option 6)',43:'Server vendor info (option 43)',60:'Client vendor class (option 60)'}

def option_code(name):
    if isinstance(name,int):return name
    key=str(name).strip().lower().replace('-','_')
    if key.isdigit():return int(key)
    if key.startswith('option_') and key[7:].isdigit():return int(key[7:])
    return OPTION_CODES.get(key)

def show_value(value):
    """Never quietly decode opaque option 43 as text. Show bytes as hex."""
    if isinstance(value, (bytes,bytearray)):
        if not value:return '(empty)'
        return 'HEX '+bytes(value).hex(' ').upper()
    if isinstance(value,(list,tuple)):
        return ', '.join(show_value(item) for item in value)
    return str(value)

def decode_options(options, *, source='unknown', client_mac='', server_ip='', message=''):
    """Pure function for Scapy DHCP.options list; safe without Scapy installed."""
    rows=[];message_type=message
    for opt in options:
        if not isinstance(opt,tuple) or len(opt)<2: continue
        code=option_code(opt[0]);value=opt[1]
        if code==53:
            if isinstance(value,int):message_type=MESSAGE_TYPES.get(value,str(value))
            elif isinstance(value,bytes) and len(value)==1:message_type=MESSAGE_TYPES.get(value[0],str(value[0]))
            else:message_type=str(value).upper()
        rows.append({'code':code, 'name':OPTION_LABELS.get(code,str(opt[0])) if code is not None else str(opt[0]),
            'value':show_value(value), 'source':source,'client':client_mac,'server':server_ip})
    for row in rows:row['message']=message_type
    return rows

def extract_packet(packet):
    """Backward-compatible option-only decoder."""
    capture=capture_dhcp_packet(packet)
    return capture['rows'] if capture else []

def _ipv4_or_blank(value):
    """Treat all-zero DHCP address slots as not assigned (including DHCPINFORM)."""
    if isinstance(value, (bytes, bytearray)) and len(value) == 4:
        value = str(ipaddress.IPv4Address(bytes(value)))
    try:
        address = ipaddress.IPv4Address(str(value).strip())
    except (ipaddress.AddressValueError, ValueError, TypeError):
        return ''
    return '' if address.is_unspecified else str(address)


def event_from_bootp(*, op, xid, chaddr, yiaddr='0.0.0.0', ciaddr='0.0.0.0',
                     giaddr='0.0.0.0', siaddr='0.0.0.0', options=(), source_ip=''):
    """Describe one DORA packet without claiming REQUEST/INFORM is a lease.

    In DHCPOFFER and normal DHCPACK the offered/acknowledged address is BOOTP
    yiaddr. For DHCPINFORM the server may ACK options but does NOT assign an IP.
    """
    decoded = decode_options(options)
    message = (decoded[0]['message'] if decoded else '').upper()
    binary = bytes(chaddr or b'')[:6]
    mac = ':'.join(f'{part:02x}' for part in binary) if len(binary)==6 and any(binary) else ''
    offered = _ipv4_or_blank(yiaddr) if message in ('OFFER','ACK') and int(op)==2 else ''
    if message=='OFFER':status='OFFERED (not yet assigned)' if offered else 'OFFER; address not shown'
    elif message=='ACK':status='ACKNOWLEDGED' if offered else 'ACK; no new address in yiaddr'
    elif message=='NAK':status='DECLINED / NAK (no address assigned)'
    elif message=='REQUEST':status='CLIENT REQUEST (not confirmed)'
    elif message=='DISCOVER':status='CLIENT DISCOVER (not confirmed)'
    elif message=='INFORM':status='DHCPINFORM (options only; no new lease)'
    else:status=message or 'UNKNOWN'
    # Server identifier (option 54) may differ from the packet IP source (relay).
    from_options = {}
    for opt in options:
        if isinstance(opt,tuple) and len(opt)>=2:
            code=option_code(opt[0])
            if code in (50,54):from_options[code]=opt[1]
    server_identifier = _ipv4_or_blank(from_options.get(54,''))
    requested = _ipv4_or_blank(from_options.get(50,''))
    return dict(observed=time.strftime('%H:%M:%S'),message=message or 'UNKNOWN',
        status=status, client=mac, xid=f'0x{int(xid):08X}',
        offered_ip=offered,requested_ip=requested,
        current_ip=_ipv4_or_blank(ciaddr),relay_ip=_ipv4_or_blank(giaddr),
        next_server=_ipv4_or_blank(siaddr),server_id=server_identifier,
        source_ip=_ipv4_or_blank(source_ip),direction='server' if int(op)==2 else 'client')


def extract_dhcp_event(packet):
    """Parse a DHCP frame into client/transaction/address evidence."""
    from scapy.layers.dhcp import BOOTP, DHCP
    from scapy.layers.inet import IP
    if not packet.haslayer(DHCP) or not packet.haslayer(BOOTP):return None
    bootp=packet[BOOTP]
    source_ip=str(packet[IP].src) if packet.haslayer(IP) else ''
    return event_from_bootp(op=bootp.op, xid=bootp.xid, chaddr=bootp.chaddr,
        yiaddr=bootp.yiaddr,ciaddr=bootp.ciaddr,giaddr=bootp.giaddr,siaddr=bootp.siaddr,
        options=packet[DHCP].options,source_ip=source_ip)


def capture_dhcp_packet(packet):
    """Return one event and its option rows, preserving packet association."""
    event=extract_dhcp_event(packet)
    if event is None:return None
    from scapy.layers.dhcp import DHCP
    rows=decode_options(packet[DHCP].options,source=event['direction'],
        client_mac=event['client'], server_ip=event['source_ip'], message=event['message'])
    for row in rows:row['xid']=event['xid']
    return {'event':event,'rows':rows}


def parse_required_codes(text):
    codes=[]
    for chunk in re.split(r'[,;\s]+',str(text).strip()):
        if not chunk:continue
        if not chunk.isdigit() or not 1<=int(chunk)<=254:
            raise ValueError('Required DHCP options must be numeric codes from 1 to 254.')
        code=int(chunk)
        if code not in codes:codes.append(code)
        if len(codes)>24:raise ValueError('Maximum 24 required DHCP options.')
    if not codes:raise ValueError('Enter at least one required DHCP option.')
    return codes

def evaluate_required(rows, *, vendor_class='ArubaAP', required_codes=None):
    """Return statuses; missing only when a suitable exchange was actually observed."""
    clients=[r for r in rows if r['source']=='client']
    servers=[r for r in rows if r['source']=='server']
    server_reply=any(str(r.get('message','')).upper() in ('OFFER','ACK') for r in servers)
    client_request=any(str(r.get('message','')).upper() in ('DISCOVER','REQUEST','INFORM') for r in clients)
    result=[]
    for code in (list(REQUIRED) if required_codes is None else required_codes):
        title=REQUIRED.get(code,OPTION_LABELS.get(code,f'Option {code}'))
        side='client' if code==60 else 'server'
        relevant=clients if side=='client' else servers
        matched=[r for r in relevant if r['code']==code]
        if matched:
            status='PASS' if any(r['value'] not in ('(empty)','') for r in matched) else 'EMPTY'
            if code==60 and vendor_class:
                # A passive observation could include other clients: report observed 60,
                # not wrong value for an unrelated device.
                status='OBSERVED'
            values='; '.join(sorted({r['value'] for r in matched}))[:500]
        elif (client_request if side=='client' else server_reply):
            status='NOT SEEN';values='Not present in observed '+('client' if side=='client' else 'server')+' packets'
        else:
            status='NOT TESTED';values='No appropriate '+side+' DHCP packet captured'
        result.append({'code':code,'name':title,'status':status,'details':values})
    return result

def vendor_class_bytes(s):
    value=s.strip()
    if not value or len(value)>200 or '\x00' in value or '\n' in value:
        raise ValueError('Enter a valid vendor class (1-200 characters).')
    return value.encode('ascii')

def create_inform_frame(interface_name, vendor_class, client_ip):
    """Compose read-only DHCPINFORM probe from the actual Windows adapter address."""
    from scapy.all import Ether,IP,UDP,BOOTP,DHCP,get_if_hwaddr
    from random import getrandbits
    address=ipaddress.IPv4Address(client_ip)
    if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
        raise ValueError('Selected adapter needs a normal assigned IPv4 address.')
    mac=get_if_hwaddr(interface_name)
    binary=bytes.fromhex(re.sub(r'[^0-9a-f]','',mac.lower()))
    if len(binary)!=6: raise ValueError('Could not read the selected adapter MAC.')
    xid=getrandbits(32)
    options=[('message-type','inform'),('vendor_class_id',vendor_class_bytes(vendor_class)),
      ('param_req_list',[1,3,6,15,42,43,54,66,67,119,121,150]),'end']
    frame=(Ether(src=mac,dst='ff:ff:ff:ff:ff:ff')/
      IP(src=str(address),dst='255.255.255.255')/UDP(sport=68,dport=67)/
      BOOTP(op=1,ciaddr=str(address),chaddr=binary,xid=xid,flags=0x8000)/DHCP(options=options))
    return frame,xid
