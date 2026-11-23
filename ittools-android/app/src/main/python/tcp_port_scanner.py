"""Bounded, cancellable TCP connect scanner. ICMP/ping is never used.

A successful TCP connection is affirmative evidence of an open TCP port.
A refused or timed-out connection is *not* evidence the host is offline.
Uses the Python standard library and does not require administrator rights.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
import ipaddress
import itertools
import re
import socket
import threading
import time

COMMON_TCP_PORTS = (
    '20-23,25,53,67-68,80,110,111,135,139,143,179,389,443,445,465,514,515,'
    '587,636,873,989-990,993,995,1080,1433-1434,1521,1723,1883,2049,2375-2376,'
    '3000,3306,3389,3690,4443,5000,5060-5061,5432,5601,5672,5900-5903,5985-5986,'
    '6379,6443,8000,8008,8080,8081,8088,8443,8883,8888,9000,9090,9100,9200,9443,10000,'
    '27017')
MAX_HOSTS = 10000
MAX_PROBES = 2000000


def parse_targets(target_string: str, max_hosts: int = MAX_HOSTS) -> list[str]:
    """Parse IPv4, hostname, CIDR, or IPv4 ranges separated by comma/space/semicolon.

    Explicit range syntax: 192.168.1.10-192.168.1.50 or 192.168.1.10-50.
    /31 and /32 prefixes are supported, larger prefixes omit network/broadcast.
    """
    # Permit spaces around a range dash: 10.0.0.1 - 10.0.0.20.
    # Do not alter hyphens in hostnames.
    normalized = re.sub(r'(?<=\d)\s+-\s+(?=\d)', '-', target_string.strip())
    normalized = re.sub(r'(?<=\d)\s*-(?=\d)', '-', normalized)
    items = re.split(r'[,;\s]+', normalized)
    if not items or not items[0]:
        raise ValueError('Enter an IP address, hostname, IP range, or IPv4 subnet (CIDR).')
    result = []
    seen = set()

    def add(addr):
        if addr not in seen:
            seen.add(addr)
            result.append(addr)
            if len(result) > max_hosts:
                raise ValueError(f'Maximum {max_hosts:,} hosts per scan. Select a smaller subnet or range.')

    for item in items:
        if '/' in item:
            try:
                network = ipaddress.IPv4Network(item, strict=False)
            except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError) as exc:
                raise ValueError(f'Invalid IPv4 subnet {item!r}: {exc}') from exc
            if network.num_addresses > max_hosts + 2:
                raise ValueError(f'Subnet {network} too large; maximum {max_hosts:,} hosts per scan.')
            for ip in network.hosts():
                add(str(ip))
        elif '-' in item and re.fullmatch(r'[\d.]+-[\d.]+', item):
            left, right = item.split('-', 1)
            if '.' not in right and right.isdigit():
                right = left.rsplit('.', 1)[0] + '.' + right
            try:
                start = int(ipaddress.IPv4Address(left))
                end = int(ipaddress.IPv4Address(right))
            except ipaddress.AddressValueError as exc:
                raise ValueError(f'Invalid IPv4 range {item!r}: {exc}') from exc
            if end < start:
                raise ValueError(f'IP range ends before it starts: {item}')
            if end - start + 1 > max_hosts:
                raise ValueError(f'IP range contains more than {max_hosts:,} hosts.')
            for number in range(start, end + 1):
                add(str(ipaddress.IPv4Address(number)))
        else:
            try:
                add(str(ipaddress.IPv4Address(item)))
            except ipaddress.AddressValueError:
                if re.fullmatch(r'[\d.]+', item):
                    raise ValueError(f'Invalid IPv4 address: {item!r}') from None
                if len(item) > 253 or not re.fullmatch(r'(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?', item):
                    raise ValueError(f'Invalid target: {item!r}') from None
                add(item)
    return result


def parse_ports(port_string: str) -> list[int]:
    """Accept lists/ranges of valid TCP ports, sorted and de-duplicated."""
    if not port_string.strip():
        raise ValueError('Enter one or more TCP ports, e.g. 22,80,443,8000-8100.')
    ports = set()
    for item in re.split(r'[,;\s]+', port_string.strip()):
        if not item:
            continue
        if re.fullmatch(r'\d+', item):
            start = end = int(item)
        elif re.fullmatch(r'\d+-\d+', item):
            start, end = map(int, item.split('-', 1))
        else:
            raise ValueError(f'Invalid TCP port or range: {item!r}')
        if not 1 <= start <= end <= 65535:
            raise ValueError(f'TCP ports must be between 1 and 65535: {item!r}')
        ports.update(range(start, end + 1))
    if not ports:
        raise ValueError('No valid TCP ports provided.')
    return sorted(ports)


def tcp_connect_probe(host: str, port: int, timeout: float) -> tuple[bool, float | None]:
    """Positive detection only. No ICMP, packet capture, or special privileges."""
    start = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, round((time.monotonic() - start) * 1000, 1)
    except (OSError, TimeoutError):
        return False, None


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, 'tcp')
    except OSError:
        return {
            135: 'MS RPC', 139: 'NetBIOS', 445: 'SMB', 3389: 'RDP',
            5985: 'WinRM HTTP', 5986: 'WinRM HTTPS', 8080: 'HTTP Alt',
            8443: 'HTTPS Alt', 9100: 'JetDirect', 27017: 'MongoDB',
            5000: 'App / NAS', 8000: 'HTTP Alt', 8888: 'HTTP Alt',
        }.get(port, 'Unknown')


def run_scan(hosts: list[str], ports: list[int], *, timeout: float = 0.6,
             workers: int = 96, cancel: threading.Event | None = None,
             on_open=None, on_progress=None) -> dict:
    """Run a limited TCP scan, yielding opened ports as soon as detected.

    The pending future count stays small even for a 65,535-port scan.
    Callbacks execute on the scan's background coordinator thread.
    """
    total = len(hosts) * len(ports)
    if not hosts or not ports:
        raise ValueError('At least one target and one port are required.')
    if total > MAX_PROBES:
        raise ValueError(f'{total:,} checks exceed the {MAX_PROBES:,}-check limit. Use fewer hosts or ports.')
    if not 0.1 <= timeout <= 10.0:
        raise ValueError('Timeout must be between 0.1 and 10 seconds.')
    if not 1 <= workers <= 128:
        raise ValueError('Worker count must be between 1 and 128.')
    cancel = cancel if cancel is not None else threading.Event()
    completed = opened = 0
    started = time.monotonic()
    latest_progress = started
    pairs = iter(itertools.product(hosts, ports))
    max_pending = workers * 3

    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix='TCPScan') as pool:
        pending = {}

        def fill_pending():
            while len(pending) < max_pending and not cancel.is_set():
                item = next(pairs, None)
                if item is None:
                    break
                host, port = item
                pending[pool.submit(tcp_connect_probe, host, port, timeout)] = (host, port)

        fill_pending()
        while pending:
            if cancel.is_set():
                break
            done, _ = wait(tuple(pending), timeout=0.2, return_when=FIRST_COMPLETED)
            for future in done:
                host, port = pending.pop(future)
                try:
                    is_open, rtt = future.result()
                except Exception:
                    is_open, rtt = False, None
                completed += 1
                if is_open:
                    opened += 1
                    if on_open:
                        on_open(host, port, rtt)
            now = time.monotonic()
            if on_progress and (now - latest_progress >= 0.25 or completed == total):
                on_progress(completed, total, opened, round(now - started, 1))
                latest_progress = now
            fill_pending()
        if cancel.is_set():
            for future in pending:
                future.cancel()

    elapsed = round(time.monotonic() - started, 1)
    if on_progress:
        on_progress(completed, total, opened, elapsed)
    return {'checked': completed, 'total': total, 'opened': opened,
            'seconds': elapsed, 'cancelled': cancel.is_set()}
