"""Read-only Cisco fiber optical DOM health reporting for Keith's Ethernet Tools.

Optical levels are compared with *switch/transceiver-reported* thresholds only.
StackWise/cascade cables are NOT Ethernet fiber uplinks. A single observed active
fiber in a multi-member stack is a warning to VERIFY redundancy, not a fault.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional
import datetime as dt
import re

FIBER_COMMANDS = (
    'show interfaces status',
    'show interfaces transceiver detail',
    'show interfaces transceiver',
    'show interfaces counters errors',
    'show switch',
    'show switch stack-ports summary',
    'show etherchannel summary',
)

_LEVELS = {'BAD': 4, 'WARNING': 3, 'GOOD': 2, 'UNKNOWN': 1}
_INTERFACE = r'(?:Gi|GigabitEthernet|Te|TenGigabitEthernet|Twe|TwentyFiveGigE|Fo|FortyGigabitEthernet|Hu|HundredGigE|Fa|FastEthernet|Eth|Ethernet)\d[\w/.:_-]*'
_STATUS = re.compile(rf'^\s*({_INTERFACE})\s+.*?\b(connected|notconnect|err-disabled|disabled|inactive|sfpAbsent|notpresent|suspended)\s+\S+(?:\s+.*)?$', re.I)
_PORT = re.compile(rf'^\s*({_INTERFACE})(?:\s+|\s*[:])', re.I)
_GENERIC_READING = re.compile(r'\b(rx|receive|tx|transmit)(?:\s+(?:optical|output|input))?\s+power\s*[:=]\s*([-+]?\d+(?:\.\d+)?)\s*dBm', re.I)
_THRESH = re.compile(r'\b(rx|receive|tx|transmit)(?:\s+(?:optical|output|input))?\s+power\s+(high|low)\s+(alarm|warn(?:ing)?)\s+threshold\s*[:=]\s*([-+]?\d+(?:\.\d+)?)', re.I)
_NUMBER = re.compile(r'(?<![\w/])[-+]?\d+(?:\.\d+)?')
_STACK_MEMBER = re.compile(r'^\s*\*?\s*(\d+)\s+(Active|Standby|Member|Master)\b.*\b(Ready|Active|Standby|Member)\s*$', re.I)
_STACK_MEMBER_REAR = re.compile(r'^\s*\*?\s*(\d+)\s+\S+\s+\d+\s+\S+\s+(Ready|Active|Standby)\s*$', re.I)
_CLI_ERROR = re.compile(r'(?im)^\s*(?:%\s*(?:invalid input|ambiguous command|incomplete command|unrecognized command)|error:|command not supported|syntax error)', re.I)
_FIBER_TYPE = re.compile(r'(?i)(?:\bSFP\b|SFP\+|QSFP|1000Base(?:SX|LX|LH|FX|ZX)|10GBase(?:SR|LR|ER|ZR)|40GBase(?:SR|LR)|100GBase(?:SR|LR)|(?:optic|fiber))')
_COPPER_TYPE = re.compile(r'(?i)(?:10/100/1000BaseTX|(?:1000|10G)Base-T\b|CU-?SFP|DAC\b|Twinax)')


def canonical_port(name: str) -> str:
    name = name.strip().rstrip(':,')
    for prefix, short in [('TwentyFiveGigE','Twe'),('HundredGigE','Hu'),('FortyGigabitEthernet','Fo'),('TenGigabitEthernet','Te'),('GigabitEthernet','Gi'),('FastEthernet','Fa'),('Ethernet','Eth')]:
        if name.lower().startswith(prefix.lower()):return short + name[len(prefix):]
    return name


def _not_error(value: str) -> bool:
    return bool(value and value.strip()) and not bool(_CLI_ERROR.search(value))


@dataclass
class FiberPort:
    name: str
    link: str = 'unknown'
    module: str = ''
    optic_present: bool = False
    rx_dbm: Optional[float] = None
    tx_dbm: Optional[float] = None
    thresholds: dict[str, float] = field(default_factory=dict)
    errors: str = 'not reported'
    active_alarm: bool = False
    active_warn: bool = False
    notes: list[str] = field(default_factory=list)
    health: str = 'UNKNOWN'

    @property
    def active(self) -> bool:
        return self.optic_present and self.link.lower() == 'connected'


@dataclass
class FiberAnalysis:
    ports: list[FiberPort]
    stack_members: Optional[int]
    active_optics: int
    stack_warning: bool
    inventory_complete: bool
    overall: str
    summary: str
    report: str


def _parse_stack(output: str) -> Optional[int]:
    if not _not_error(output):return None
    members = set()
    for line in output.splitlines():
        matched = _STACK_MEMBER.search(line) or _STACK_MEMBER_REAR.search(line)
        if matched:members.add(int(matched.group(1)))
    return len(members) if members else None


def _parse_status(output: str, ports: dict[str, FiberPort]):
    if not _not_error(output):return
    for line in output.splitlines():
        m = _STATUS.match(line)
        if not m:continue
        port = canonical_port(m.group(1));key=port.lower()
        link=m.group(2).lower()
        p=ports.setdefault(key,FiberPort(port))
        p.link=link
        tail=line[m.end(2):]
        p.module=tail.strip().split()[-1] if tail.strip() else ''
        if _FIBER_TYPE.search(line) and not _COPPER_TYPE.search(line):p.optic_present=True


def _parse_dom(output: str, ports: dict[str, FiberPort]):
    """Parse Cisco IOS/IOS-XE transceiver tables and colon-labelled readings.

    Cisco may print one combined Tx/Rx table, or separate Tx and Rx tables
    with five numeric columns (reading, high alarm, high warn, low warn,
    low alarm).  Sections for temperature/voltage/current also have five
    numeric columns and MUST NOT be mistaken for optical power readings.
    """
    if not _not_error(output):
        return
    current = None
    section = None  # 'combined', 'rx', 'tx' or 'other'
    for line in output.splitlines():
        low = line.lower()
        m = _PORT.match(line)
        if m:
            name = canonical_port(m.group(1))
            current = ports.setdefault(name.lower(), FiberPort(name))
            rest = line[m.end():]
            nums = [float(n.group()) for n in _NUMBER.finditer(rest)]
            if section == 'combined' and len(nums) >= 5:
                current.tx_dbm, current.rx_dbm = nums[-2], nums[-1]
                current.optic_present = True
            elif section in ('rx', 'tx') and len(nums) >= 5:
                # Table values: measured dBm; high alarm, high warning,
                # low warning, low alarm thresholds, also all in dBm.
                side = section
                reading, high_alarm, high_warn, low_warn, low_alarm = nums[:5]
                if -70 <= reading <= 40 and all(-70 <= v <= 40 for v in nums[1:5]):
                    if side == 'rx':
                        current.rx_dbm = reading
                    else:
                        current.tx_dbm = reading
                    current.thresholds.update({
                        f'{side}_high_alarm': high_alarm,
                        f'{side}_high_warn': high_warn,
                        f'{side}_low_warn': low_warn,
                        f'{side}_low_alarm': low_alarm,
                    })
                    current.optic_present = True
            if re.search(r'(?i)\b(?:SFP\+?|QSFP|SR|LR|ER|SX|LX)\b', rest):
                current.optic_present = True
        else:
            # Mode from the latest header: optical power sections, not
            # temperature/current/voltage thresholds.
            if re.search(r'\b(?:temperature|voltage|laser bias|laser current)\b', low) and (
                'threshold' in low or 'port' in low or 'celsius' in low or 'volts' in low
            ) and 'power' not in low:
                section = 'other'
            if re.search(r'(?:optical\s+)?(?:transmit|tx)\s+power', low):
                if re.search(r'(?:optical\s+)?(?:receive|rx)\s+power', low):
                    section = 'combined'
                else:
                    section = 'tx'
            elif re.search(r'(?:optical\s+)?(?:receive|rx)\s+power', low):
                section = 'rx'
            # Combined power columns are sometimes split across lines:
            # 'Optical   Optical' then 'Tx Power   Rx Power'.
            if 'port' in low and 'power' in low and ('tx' in low or 'transmit' in low) and ('rx' in low or 'receive' in low):
                section = 'combined'

        if current is None:
            continue
        # Colon-labelled readings are unambiguous even in partial outputs.
        for mm in _GENERIC_READING.finditer(line):
            val = float(mm.group(2))
            side = mm.group(1).lower()
            if side in ('rx', 'receive'):
                current.rx_dbm = val
            else:
                current.tx_dbm = val
            current.optic_present = True
        for tm in _THRESH.finditer(line):
            side = 'rx' if tm.group(1).lower() in ('rx', 'receive') else 'tx'
            hilo = tm.group(2).lower()
            severity = 'alarm' if tm.group(3).lower() == 'alarm' else 'warn'
            current.thresholds[f'{side}_{hilo}_{severity}'] = float(tm.group(4))
            current.optic_present = True
        if re.search(r'(?i)\b(?:rx|tx|optical|transceiver).*?\balarm\s*[:=]\s*(?:active|on|yes|asserted|true|1)\b', line):
            current.active_alarm = True
        if re.search(r'(?i)\b(?:rx|tx|optical|transceiver).*?\bwarn(?:ing)?\s*[:=]\s*(?:active|on|yes|asserted|true|1)\b', line):
            current.active_warn = True

def _parse_errors(output: str, ports: dict[str,FiberPort]):
    if not _not_error(output):return
    header=''
    for line in output.splitlines():
        if re.search(r'(?i)\b(?:FCS-Err|Rcv-Err|Align-Err|CRC|Input-Errors)\b',line):
            header=line.strip()
        m=_PORT.match(line)
        if not m or not header:continue
        name=canonical_port(m.group(1));p=ports.get(name.lower())
        if not p or not p.optic_present:continue
        nums=[int(x) for x in re.findall(r'\b\d+\b',line[m.end():])]
        if nums:
            p.errors=str(sum(nums))+' cumulative error/discard counters (not a live rate)'
            if sum(nums):p.notes.append('Nonzero historical counters; compare a second snapshot to verify errors are increasing')


def _apply_limit(p: FiberPort, side: str, value: Optional[float]):
    if value is None:return
    def limit(k):return p.thresholds.get(f'{side}_{k}')
    display=side.upper()+f' {value:.2f} dBm'
    if (limit('low_alarm') is not None and value<=limit('low_alarm')) or (limit('high_alarm') is not None and value>=limit('high_alarm')):
        p.health='BAD';p.notes.append(f'{display} outside module ALARM limit')
    elif (limit('low_warn') is not None and value<=limit('low_warn')) or (limit('high_warn') is not None and value>=limit('high_warn')):
        if p.health!='BAD':p.health='WARNING'
        p.notes.append(f'{display} outside module WARNING limit')
    elif any(limit(k) is not None for k in ('low_alarm','high_alarm','low_warn','high_warn')):
        if p.health=='UNKNOWN':p.health='GOOD'
        p.notes.append(f'{display} within reported module limits')
    else:
        p.notes.append(f'{display}; module thresholds not provided')


def _assess(p: FiberPort):
    if not p.optic_present:return
    if p.active_alarm:p.health='BAD';p.notes.append('Optical transceiver reports active ALARM')
    elif p.active_warn:p.health='WARNING';p.notes.append('Optical transceiver reports active warning')
    _apply_limit(p,'rx',p.rx_dbm)
    _apply_limit(p,'tx',p.tx_dbm)
    if p.link in ('notconnect','err-disabled','inactive','sfpabsent','notpresent','suspended'):
        p.health='BAD';p.notes.append('Fiber port not connected / error-disabled ('+p.link+')')
    elif p.link=='disabled':
        p.notes.append('Administratively disabled; check whether intentionally off')
        # Do not call intentionally disabled a failed link, except an independently reported alarm.
        if p.health=='GOOD':p.health='UNKNOWN'
    # Successful link negotiation is NOT a measure of fiber quality. A Tx-only
    # reading without Rx diagnostics cannot certify the receiver path.
    if p.health == 'GOOD' and (p.rx_dbm is None or not any(k.startswith('rx_') for k in p.thresholds)):
        p.health = 'UNKNOWN'
        p.notes.append('Receive optical power or receive thresholds unavailable; cannot verify Rx fiber margin')
    if p.health=='UNKNOWN' and not p.notes:
        p.notes.append('Connected does not prove healthy optics; no usable optical thresholds/status')


def analyze_fiber(outputs: dict[str,str], host: str, captured:Optional[dt.datetime]=None) -> FiberAnalysis:
    when=captured or dt.datetime.now()
    ports: dict[str, FiberPort]={}
    _parse_status(outputs.get('show interfaces status',''),ports)
    detail=outputs.get('show interfaces transceiver detail','')
    _parse_dom(detail,ports)
    if not any(p.rx_dbm is not None or p.tx_dbm is not None for p in ports.values()):
        _parse_dom(outputs.get('show interfaces transceiver',''),ports)
    _parse_errors(outputs.get('show interfaces counters errors',''),ports)
    members=_parse_stack(outputs.get('show switch',''))
    optics=[p for p in ports.values() if p.optic_present]
    for p in optics:_assess(p)
    active=sum(p.active for p in optics)
    # If only one recognized connected fiber interface was found, warn on a multi-member stack.
    # An unsupported/partial optics command can underestimate the number; report this limitation.
    single=bool(members is not None and members>1 and active==1)
    if any(p.health=='BAD' for p in optics):overall='BAD'
    elif single or any(p.health=='WARNING' for p in optics):overall='WARNING'
    elif optics and all(p.health=='GOOD' for p in optics):overall='GOOD'
    else:overall='UNKNOWN'
    verified_rx=sum(1 for p in optics if p.rx_dbm is not None and any(k.startswith('rx_') for k in p.thresholds))
    optical_readings=sum(1 for p in optics if p.rx_dbm is not None or p.tx_dbm is not None)
    # An accepted SSH command is not itself proof of complete DOM support.
    complete=_not_error(detail) and optical_readings>0
    lines=["IT SWITCH TOOLS v5.0 — WINDOWS FIBER LINK HEALTH",
        f'Switch: {host}  •  Collected: {when.isoformat(timespec="seconds")}',
        f'OVERALL FIBER HEALTH: {overall}',
        f'Stack members reported: {members if members is not None else "UNAVAILABLE"}',
        f'Active optical fiber ports DETECTED: {active}',
        f'Ports with optical power readings: {optical_readings} / {len(optics)}',
        f'Ports with Rx threshold values: {verified_rx} / {len(optics)}',
        f'Optic DOM inventory: {"readings returned (completeness not guaranteed)" if complete else "UNSUPPORTED / INCOMPLETE"}', '']
    if single:
        lines.extend(['YELLOW WARNING — ONLY ONE ACTIVE FIBER LINK DETECTED IN A MULTI-MEMBER STACK.',
            'Possible reduced uplink redundancy. Verify actual design and cabling; this is NOT a proven failure.',''])
    elif members is None:
        lines.extend(['Stack member count unavailable. Cannot assess single-fiber/multi-switch condition.',''])
    if not complete:
        lines.extend(['NOTE: Optical power readings are missing or unsupported; link UP does not verify light levels.',''])
    if overall=='UNKNOWN' and optics and active:
        lines.extend([f'EXPLANATION: {active} fiber port(s) show LINK UP but optical quality is UNKNOWN.',
                      'A working link can still have low optical margin; power/threshold data must be compared to judge health.',''])
    if not optics:lines.extend(['UNKNOWN: No optical DOM or identifiable fiber-port status was returned.',''])
    lines.extend(['PORT | HEALTH | LINK | RX (dBm) | TX (dBm) | COUNTER NOTES', '-'*84])
    for p in sorted(optics,key=lambda port:port.name):
        rx=f'{p.rx_dbm:.2f}' if p.rx_dbm is not None else 'not reported'
        tx=f'{p.tx_dbm:.2f}' if p.tx_dbm is not None else 'not reported'
        lines.append(f'{p.name} | {p.health} | {p.link} | {rx} | {tx} | {p.errors}')
        for note in p.notes:lines.append(f'    • {note}')
    lines.extend(['', 'GUIDANCE:',
        'RED BAD = optical alarm or confirmed failed optical interface (not just a low dBm value).',
        'YELLOW WARNING = module warning threshold OR exactly one active fiber seen in multi-member stack.',
        'GREEN GOOD = optical DOM reading(s) within the module-reported thresholds.',
        'GRAY UNKNOWN = not enough data to judge optical quality.',
        'Module threshold values vary by SFP; NO universal -dBm cutoff was invented.',
        'Counter totals are cumulative and do not demonstrate an ongoing error rate.',
        'StackWise/cascade cabling is separate from Ethernet optical uplinks.',
        'No data obtained here proves two links lead to separate redundant paths.',
        '', 'ORIGINAL CISCO CLI OUTPUT (review before sharing):'])
    for command in FIBER_COMMANDS:
        lines.extend(['',f'===== {command} =====',outputs.get(command,'[Not run]')])
    state=(f'{active} LINK UP; optical quality UNVERIFIED (no complete Rx/Tx thresholds)'
           if overall=='UNKNOWN' and active else f'{active} LINK UP')
    summary=(f'{overall} | {host} | {len(optics)} fiber port(s) | {state} | stack '+
             (str(members) if members else 'unknown')+
             (' | WARNING: ONLY ONE ACTIVE FIBER' if single else ''))
    return FiberAnalysis(optics,members,active,single,complete,overall,summary,'\n'.join(lines))
