"""Cisco switch fiber/error-counter evidence for the Windows 4 CAPTURE tool.

All commands are read-only. The comparison baseline contains only numeric counters;
never switch configuration or SSH credentials. Historical counts alone are not
interpreted as currently failing interfaces.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
import re
from typing import Any

from fiber_health import analyze_fiber, canonical_port

# Additional diagnostics, run after the long-standing capture commands and
# before the existing term len 24 session cleanup command.
CAPTURE_FIBER_COMMANDS = (
    'show interfaces counters errors',
    'show interfaces counters',
    'show interfaces',
    'show interfaces transceiver detail',
    'show interfaces transceiver',
    'show switch',
    'show switch stack-ports summary',
)

# Important diagnostics that may identify actual physical connection trouble.
# Keep Cisco's specific counter names rather than merging counts which could
# be duplicative between `show interfaces` and `show interfaces counters errors`.
_COUNTER_WORDS = {
    'align-err', 'fcs-err', 'xmit-err', 'rcv-err', 'undersize', 'outdiscards',
    'indiscards', 'outputdiscards', 'rxdiscards', 'in-errors', 'out-errors',
    'input-errors', 'output-errors', 'crc', 'crcs', 'collisions', 'runts', 'giants',
    'late-col', 'excess-col', 'carri-sen', 'single-col', 'multi-col',
    'symbol-err', 'code-violations', 'input-drops', 'output-drops',
}
_PORT_ROW = re.compile(
    r'(?i)^\s*((?:(?:Gi|GigabitEthernet|Te|TenGigabitEthernet|Twe|TwentyFiveGigE|Fo|FortyGigabitEthernet|Hu|HundredGigE|Fa|FastEthernet|Eth|Ethernet|Po|Port-channel)\d[\w/.:_-]*))\s+(.+)$'
)
_INTERFACE_SECTION = re.compile(
    r'(?im)^\s*((?:GigabitEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|HundredGigE|FastEthernet|Ethernet|Port-channel|Gi|Te|Twe|Fo|Hu|Fa|Eth|Po)\d[\w/.:_-]*)\s+is\s+(?:administratively\s+)?(?:up|down|reset|deleted|unknown)\b'
)
# Example: 31 input errors, 25 CRC, 0 frame, 0 overrun, 0 ignored
_DETAIL = re.compile(
    r'(?i)(?<![\w.-])(\d+)\s+(input errors|output errors|CRC|frame|overrun|ignored|'
    r'interface resets|carrier transitions|collisions|late collisions|deferred|'
    r'runts|giants|output buffer failures|output drops|input drops|'
    r'input queue drops|output queue drops)\b'
)
_PREFIXED = re.compile(r'(?i)\b(total output drops|input queue drops|output queue drops)\s*:\s*(\d+)\b')
_EVENT = re.compile(
    r'(?i)(?:%LINK-\d+-UPDOWN|%LINEPROTO-\d+-UPDOWN|%TRANSCEIVER-|%GBIC-|'
    r'%SFP-|%UDLD-|%PM-\d+-ERR_DISABLE|%ETHPORT-|%STACK-|'
    r'link flap|flapp?ing|loss of signal|rx loss|local fault|remote fault|'
    r'transceiver.*(?:alarm|fault)|(?:crc|fcs) error|err.disable)'
)
_BAD_EVENT = re.compile(r'(?i)err.disable|loss of signal|local fault|remote fault|%UDLD-|%GBIC-.*INVALID|transceiver.*alarm')
_ERROR_MARKER = re.compile(r'(?im)^\s*(?:%\s*(?:Invalid input|Ambiguous command|Incomplete command|Unrecognized command)|\[?ERROR executing command|\[?QUERY UNAVAILABLE|% ?Permission denied)')


def _usable(raw: str) -> bool:
    return bool(raw and raw.strip()) and not bool(_ERROR_MARKER.search(raw))


def _port(name: str) -> str:
    return canonical_port(name).lower()


def parse_error_table(raw: str) -> dict[str, dict[str, int]]:
    """Parse *every* supported Cisco error-counter table with its own header.

    Cisco outputs multiple independent tables; do not re-use an earlier header
    if the next table has a different number of columns.
    """
    result: dict[str, dict[str, int]] = {}
    if not _usable(raw):
        return result
    headings: list[str] = []
    for row in raw.splitlines():
        stripped = row.strip()
        if re.match(r'(?i)^Port\s+', stripped):
            columns = re.split(r'\s+', stripped)
            columns = [c.lower() for c in columns[1:]]
            headings = columns if any(c in _COUNTER_WORDS for c in columns) else []
            continue
        m = _PORT_ROW.match(row)
        if not m or not headings:
            continue
        values = m.group(2).strip().split()
        if len(values) < len(headings) or not all(re.fullmatch(r'\d+', x) for x in values[:len(headings)]):
            continue
        target = result.setdefault(_port(m.group(1)), {})
        for name, raw_value in zip(headings, values):
            if name in _COUNTER_WORDS:
                target['table:' + name] = int(raw_value)
    return result


def parse_interface_details(raw: str) -> dict[str, dict[str, int]]:
    """Extract Cisco's per-interface physical-layer and reliability counters."""
    result: dict[str, dict[str, int]] = {}
    if not _usable(raw):
        return result
    starts = list(_INTERFACE_SECTION.finditer(raw))
    for i, match in enumerate(starts):
        end = starts[i+1].start() if i+1 < len(starts) else len(raw)
        data = raw[match.end():end]
        numbers: dict[str, int] = {}
        for m in _DETAIL.finditer(data):
            label = 'interface:' + m.group(2).lower().replace(' ', '_')
            numbers[label] = int(m.group(1))
        for m in _PREFIXED.finditer(data):
            label = 'interface:' + m.group(1).lower().replace(' ', '_')
            numbers[label] = int(m.group(2))
        # For example "Last link flapped 00:01:19" is a timestamp/age, not
        # a numeric count that can be subtracted on the next capture.
        if numbers:
            result[_port(match.group(1))] = numbers
    return result


def read_counters(outputs: dict[str, str]) -> dict[str, dict[str, int]]:
    result = parse_error_table(outputs.get('show interfaces counters errors', ''))
    extra = parse_error_table(outputs.get('show interfaces counters', ''))
    for port, values in extra.items():
        target = result.setdefault(port, {})
        for key, value in values.items():
            target.setdefault(key, value)
    for port, values in parse_interface_details(outputs.get('show interfaces', '')).items():
        result.setdefault(port, {}).update(values)
    return result


def notable_logs(outputs: dict[str, str], limit: int = 60) -> list[str]:
    """The last N relevant link/optic syslog lines in supplied CLI order.

    Does NOT claim they occurred in the last hour/day: device clock and syslog
    retention may differ, and duplicated data is de-duplicated.
    """
    seen: set[str] = set()
    events: list[str] = []
    for command in ('sho log last 9000', 'sho log'):
        for line in outputs.get(command, '').splitlines():
            line = line.strip()
            if not _EVENT.search(line) or line in seen:
                continue
            seen.add(line)
            # avoid embedding unexpectedly huge log lines
            events.append(line[:700])
    return events[-limit:]


def load_previous(path: Path, host: str) -> tuple[dict[str, dict[str, int]], str, str]:
    if not path.exists():
        return {}, '', 'No previous snapshot; a baseline will be saved.'
    try:
        doc = json.loads(path.read_text(encoding='utf-8'))
        if doc.get('schema') != 1 or doc.get('host') != host:
            return {}, '', 'Earlier snapshot was incompatible; starting a new baseline.'
        raw = doc.get('counters', {})
        if not isinstance(raw, dict) or any(not isinstance(x, dict) for x in raw.values()):
            raise ValueError('Unexpected counter structure')
        clean = {p: {k: v for k, v in values.items() if isinstance(v, int) and v >= 0}
                 for p, values in raw.items() if isinstance(p, str)}
        return clean, str(doc.get('captured', '')), 'Compared against the prior saved capture.'
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return {}, '', 'Earlier snapshot could not be read; starting a new baseline.'


def save_snapshot(path: Path, host: str, when: dt.datetime,
                  current: dict[str, dict[str, int]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = {'schema': 1, 'host': host, 'captured': when.isoformat(timespec='seconds'),
            'counters': current}
    new_path = path.with_name(path.name + '.tmp')
    try:
        new_path.write_text(json.dumps(data, indent=2, sort_keys=True) + '\n', encoding='utf-8')
        new_path.replace(path)
    finally:
        new_path.unlink(missing_ok=True)


def _counter_label(name: str) -> str:
    return name.replace('table:', '').replace('interface:', '').replace('_', ' ')


def capture_summary(host: str, outputs: dict[str,str], now: dt.datetime,
                    prev: dict[str,dict[str,int]] | None = None,
                    prev_time: str = '', previous_note: str = '') -> tuple[str,dict[str,dict[str,int]],dict[str,int]]:
    prev = prev or {}
    metrics = read_counters(outputs)
    fiber = analyze_fiber(outputs, host, captured=now)
    optical = {p.name.lower(): p for p in fiber.ports}
    events = notable_logs(outputs)
    output = [
        "FIBER / PHYSICAL-LINK ERROR COUNTERS — CAPTURE EVIDENCE",
        f"Switch: {host}  Captured: {now.isoformat(timespec='seconds')}",
        f"Optical assessment: {fiber.overall} | Observed optical ports: {len(fiber.ports)} | Connected: {fiber.active_optics}",
        f"Stack members: {fiber.stack_members if fiber.stack_members is not None else 'unavailable'}",
    ]
    if fiber.stack_warning:
        output.append('YELLOW WARNING: Only one active fiber link observed in a multi-member stack; verify redundancy and DOM coverage.')
    output += [
        'Optical readings require switch/transceiver DOM support; UP does not imply healthy light levels.',
        'Counters are cumulative since last clear/reboot and can only indicate new errors if compared with a previous capture.',
        (f'Comparison baseline: {prev_time}' if prev_time else 'Comparison baseline: not available'),
        previous_note,
        '',
        'OPTICAL PORTS (Rx/Tx dBm; transceiver alarm/threshold state):',
    ]
    if fiber.ports:
        for p in sorted(fiber.ports, key=lambda x:x.name.lower()):
            rx = f'{p.rx_dbm:.2f}' if p.rx_dbm is not None else 'N/A'
            tx = f'{p.tx_dbm:.2f}' if p.tx_dbm is not None else 'N/A'
            output.append(f'  {p.name} | {p.health} | link={p.link} | Rx={rx} | Tx={tx} | '
                          f'optic alarm={p.active_alarm} | warning={p.active_warn}')
            for note in p.notes:
                output.append('    ' + note)
    else:
        output.append('  No confirmed optical interfaces. This does not establish no fiber exists; the switch may not support DOM.')
    output.extend(['', 'COUNTER SNAPSHOT / CHANGES:',
                   '  +N means a counter increased since the previous CAPTURE; nonzero unchanged is historical, not an active fault.'])
    total_growing = 0
    ports_growing = set()
    resets = 0
    for port in sorted(metrics):
        optical_label = 'FIBER' if port in optical else 'PHY TYPE UNVERIFIED'
        output.append(f'  {port} [{optical_label}]')
        curr = metrics[port]
        for label in sorted(curr):
            value = curr[label]
            old = prev.get(port, {}).get(label)
            if old is None:
                change = 'baseline / no comparable earlier sample'
            elif value < old:
                change = f'COUNTER RESET/ROLLOVER (was {old}); delta invalid'
                resets += 1
            elif value > old:
                change = f'+{value - old} NEW since {prev_time or "previous scan"}'
                total_growing += 1
                ports_growing.add(port)
            else:
                change = 'no increase since last capture'
            output.append(f'    {_counter_label(label)} = {value}  | {change}')
        if not curr:
            output.append('    No numeric counters retrieved')
    if not metrics:
        output.append('  UNAVAILABLE: No parseable counters. Review CLI errors below and check privileged SSH access.')
    unsupported = [cmd for cmd in CAPTURE_FIBER_COMMANDS if not _usable(outputs.get(cmd,''))]
    if unsupported:
        output.extend(['', 'DIAGNOSTIC COMMANDS UNAVAILABLE / UNSUPPORTED:'])
        output.extend('  '+x for x in unsupported)
    output.extend(['', 'POSSIBLE LINK / TRANSCEIVER EVENTS IN SWITCH SYSLOG (device clock may vary):'])
    output.extend('  '+e for e in events if e)
    if not events:
        output.append('  No matching events in captured logs (not proof there were no past failures).')
    high_events=sum(1 for item in events if _BAD_EVENT.search(item))
    output.extend(['', 'SUMMARY / NEXT STEPS:',
                   f'  Interfaces with increasing recorded counters: {len(ports_growing)}',
                   f'  Individual counters that increased: {total_growing}',
                   f'  Counter resets/rollovers: {resets}',
                   f'  Related syslog events found: {len(events)} (potentially critical: {high_events})'])
    if total_growing:
        output.append('  INVESTIGATE: Counters grew. Repeat CAPTURE after a known interval to estimate frequency and confirm affected interfaces.')
    elif metrics and prev:
        output.append('  OBSERVED: No increases in comparable counters. Check optical thresholds and timestamps before declaring a link healthy.')
    else:
        output.append('  BASELINE ONLY: Repeat this capture later to observe whether CRC/FCS, drops, and resets increase.')
    output.append('  Frequent CRC/FCS/receive errors can suggest cabling, optics, or an interface fault; review both ends.')
    output.append('  Packet drops can instead indicate congestion; interface resets or LINK events can indicate flapping.')
    output.append('  Compare Tx power on one end against Rx on the OTHER end; inspect patch cords, SFPs, errors, and switch logs.')
    output.append('  This report does not actively generate failures or clear counters; it only reads switch data.')
    return '\n'.join(output) + '\n', metrics, {'ports_growing': len(ports_growing),
                   'counters_growing': total_growing, 'ports_with_metrics': len(metrics),
                   'optical_ports': len(fiber.ports), 'log_events': len(events)}
