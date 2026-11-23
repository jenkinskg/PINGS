"""Import and export host lists for Ping Bounce (standard library only)."""
from __future__ import annotations

import ipaddress
from pathlib import Path
import re
from mac_manufacturers import manufacturer

MAX_IMPORT_HOSTS = 65536
MAX_FILE_BYTES = 5 * 1024 * 1024
MAC_PATTERN = re.compile(r'(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}')
IP_PATTERN = r'(?:\d{1,3}\.){3}\d{1,3}'


def parse_ipv4_list(text: str, limit: int = MAX_IMPORT_HOSTS) -> tuple[list[str], list[str]]:
    """Accept one/multiple IPv4s per line, blank lines, inline # or // comments.

    Report invalid entries (do not silently expand subnets or DNS names).
    """
    addresses: list[str] = []
    seen: set[str] = set()
    rejected: list[str] = []
    for line_number, line in enumerate(text.splitlines(), 1):
        line = line.split('#', 1)[0].split('//', 1)[0].strip()
        if not line:
            continue
        for item in re.split(r'[\s,;]+', line):
            if not item:
                continue
            try:
                parsed = ipaddress.IPv4Address(item)
            except ipaddress.AddressValueError:
                rejected.append(f'line {line_number}: {item[:80]}')
                continue
            address = str(parsed)
            if address not in seen:
                if len(addresses) >= limit:
                    raise ValueError(f'Too many IP addresses. Limit: {limit:,} unique IPv4 addresses.')
                seen.add(address)
                addresses.append(address)
    if not addresses:
        raise ValueError('No valid IPv4 addresses found. Use one address per line, e.g. 192.168.1.20.')
    return addresses, rejected


def read_ipv4_file(path: str | Path) -> tuple[list[str], list[str]]:
    path = Path(path)
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError('IP list file exceeds 5 MB. Use a smaller plain text file.')
    raw = path.read_bytes()
    if raw.startswith((b'\xff\xfe', b'\xfe\xff')):
        data = raw.decode('utf-16')
    else:
        try:
            data = raw.decode('utf-8-sig')
        except UnicodeDecodeError:
            data = raw.decode('cp1252')
    return parse_ipv4_list(data)


def neighbor_macs(arp_output: str, *, windows: bool = True) -> dict[str, str]:
    """Extract only direct L2 neighbor MACs; ARP cannot identify remote hosts.

    In particular do not label routed hosts with the next-hop gateway MAC.
    """
    found: dict[str, str] = {}
    if windows:
        # Windows `arp -a`: 192.168.1.3  0c-11-22-33-44-55  dynamic
        pattern = re.compile(r'^\s*(' + IP_PATTERN + r')\s+(' + MAC_PATTERN.pattern + r')(?=\s|$)', re.I)
    else:
        # Linux `ip neigh`: 192.168.1.3 dev eth0 lladdr 0c:11:22:33:44:55 REACHABLE
        pattern = re.compile(r'^\s*(' + IP_PATTERN + r')\s+.*?\blladdr\s+(' + MAC_PATTERN.pattern + r')(?=\s|$)', re.I)
    for line in arp_output.splitlines():
        match = pattern.search(line)
        if not match:
            continue
        ip, mac = match.groups()
        try:
            parsed = ipaddress.IPv4Address(ip)
        except ipaddress.AddressValueError:
            continue
        mac = mac.upper().replace('-', ':')
        if (not parsed.is_multicast and not parsed.is_unspecified
                and mac not in ('FF:FF:FF:FF:FF:FF', '00:00:00:00:00:00')):
            found[str(parsed)] = mac
    return found


def responding_report(rows: list[dict], source: str, generated: str,
                      tested: int, requested: int, interrupted: bool = False) -> str:
    """One readable text row per responding host; no false MAC claims."""
    lines = [
        'IT SWITCH TOOLS v6.0.1 - RESPONDING PING HOSTS',
        f'Generated: {generated}',
        f'Source: {source}',
        f'Hosts in list: {requested:,}',
        f'Hosts tested: {tested:,}',
        f'Responding to ping: {len(rows):,}',
        f'Status: {"STOPPED EARLY - PARTIAL RESULTS" if interrupted else "COMPLETE"}',
        '',
        'MAC addresses come from the local ARP/neighbor table only; MACs of devices across routers normally cannot be resolved.',
        'DNS names are from reverse DNS (PTR), where available.',
        'MFG is a best guess based on the first 3 MAC bytes (OUI); Unknown means not in the available offline database.',
        'A dash means the value could not be determined.',
        '',
        f'{"IP Address":<17} {"DNS Name":<45} {"MAC Address":<20} {"MFG":<40} RTT (ms)',
        '-' * 145,
    ]
    for item in sorted(rows, key=lambda r: int(ipaddress.IPv4Address(r['ip']))):
        dns = item.get('dns') or '—'
        if dns in ('(no PTR record)', 'Resolving...', '—'):
            dns = '-'
        mac = item.get('mac') or '-'
        rtt = item.get('ms')
        lines.append(f'{item["ip"]:<17} {dns[:45]:<45} {mac:<20} {manufacturer(mac)[:40]:<40} {rtt if rtt is not None else "-"}')
    return '\n'.join(lines) + '\n'
