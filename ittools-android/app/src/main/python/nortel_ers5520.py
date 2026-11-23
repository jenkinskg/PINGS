"""Read-only ERS 5520 diagnostics. Tested parsers, but SSH still requires live validation.

Commands use the classic Nortel/Avaya ERS NNCLI, not the unrelated modern Extreme
5520 SwitchEngine family. Unsupported commands are reported explicitly.
"""
from __future__ import annotations
import re
import datetime as dt
from switch_manager_v3 import AuthorizedCiscoSession, redact_sensitive, is_cli_error

POE_COMMANDS = ('show poe-main-status','show poe-port-status','show poe-power-measurement')
FAN_COMMANDS = ('show system verbose','show sys-info')
STACK_COMMANDS = ('show stack-info','show stack health','show stack port-statistics')
PORT_COMMANDS = ('show interfaces','show vlan','show mac-address-table','show mlt')
HEALTH_COMMANDS = dict(PoE=POE_COMMANDS, Fans=FAN_COMMANDS, Stack=STACK_COMMANDS,
                       Ports=PORT_COMMANDS, All=POE_COMMANDS+FAN_COMMANDS+STACK_COMMANDS+PORT_COMMANDS)
_ALLOWED = set(sum((list(c) for c in HEALTH_COMMANDS.values()),[]))
_ALLOWED.update(['terminal length 0','terminal length 24'])

class NortelERS5520Session(AuthorizedCiscoSession):
    def command(self, command: str, timeout: int = 55) -> str:
        if command not in _ALLOWED:
            raise ValueError('Nortel command not in read-only allowlist')
        if not self.shell:
            raise RuntimeError('No active SSH shell')
        self.shell.send(command+'\n')
        return self._recv_quiet(timeout=timeout,quiet=1.5)

    def set_paging(self,length: int = 0):
        if length not in (0,24):raise ValueError('Invalid pager length')
        return self.command(f'terminal length {length}',timeout=9)


def parse_poe_summary(text: str) -> dict:
    """Parse global budget. Never guess Watts if a field is absent."""
    result = {}
    for label,key in [
        ('Available DTE Power','available_w'),('DTE Power Consumption','consumed_w'),
        ('DTE Power Status','power_status'),('AC Power Status','ac_power'),
        ('DC Power Status','dc_power'),('Power Source Present','source'),
    ]:
        m=re.search(r'^\s*'+re.escape(label)+r'\s*:\s*(.*?)\s*$',text,re.I|re.M)
        if m:result[key]=m.group(1)
    return result


def parse_poe_ports(text: str) -> list[dict]:
    rows=[]
    for line in text.splitlines():
        # 1/14 Enable Delivering Power 2 16 Low / or 14 Enable Detecting 0 16 Low
        m=re.match(r'^\s*(\d+(?:/\d+)?)\s+(Enable|Disable)\s+(Delivering Power|Detecting|Disabled|Fault|Searching|Overload|Power Denied|Other Fault)\s+(\d+)\s+(\d+(?:\.\d+)?)\s+(Low|High|Critical)\s*$',line,re.I)
        if m:
            rows.append({'port':m.group(1),'admin':m.group(2), 'status':m.group(3),
                         'class':m.group(4),'limit_w':m.group(5),'priority':m.group(6)})
    return rows


def parse_poe_measurements(text: str) -> list[dict]:
    rows=[]
    for line in text.splitlines():
        m=re.match(r'^\s*(\d+(?:/\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s*$',line)
        if m:rows.append({'port':m.group(1),'volts':float(m.group(2)),
                          'milliamps':float(m.group(3)),'watts':float(m.group(4))})
    return rows


def parse_fan_status(text: str) -> list[dict]:
    """Extract explicit fan status only; absent sensor output is not 'OK'."""
    result=[]
    unit='Unknown'
    for line in text.splitlines():
        unit_match=re.search(r'\bUnit\s*#?\s*(\d+)\s*:',line,re.I)
        if unit_match:unit=unit_match.group(1)
        fan=re.search(r'\bFan\s*#?\s*(\d+)\s*(?:Status)?\s*:\s*(.+?)\s*$',line,re.I)
        if fan:result.append({'unit':unit,'fan':fan.group(1),'status':fan.group(2)})
    return result


def parse_stack_health(text: str) -> dict:
    fields={}
    for label,key in [('Switch Units Found','units'),('Stack Health Check','health'),('Stack Diagnosis','diagnosis')]:
        match=re.search(r'^\s*'+label+r'\s*=\s*(.*?)\s*$',text,re.I|re.M)
        if match:fields[key]=match.group(1)
    return fields


def parse_stack_members(text: str) -> list[dict]:
    result=[]
    for line in text.splitlines():
        # v5+ `show stack health`: 1 (Base) 5520-48T-PWR OK OK
        match=re.match(r'^\s*(\d+)\s*(\(Base\))?\s+(55\d\d-[\w-]+)\s+(OK|Down|Fault|NA|N/A)\s+(OK|Down|Fault|NA|N/A)\s*$',line,re.I)
        if match:
            result.append({'unit':match.group(1),'base':bool(match.group(2)),
                           'model':match.group(3),'cascade_up':match.group(4),
                           'cascade_down':match.group(5)})
    return result


def parse_stack_info(text: str) -> list[dict]:
    """Parse classic ERS show stack-info table; do not invent missing members."""
    rows=[]
    for line in text.splitlines():
        m=re.match(r'^\s*(\d+)\s+(55\d\d-[A-Za-z0-9-]+)\s+(.+?)\s+(v\d[0-9.]+)\s*$',line,re.I)
        if m:
            rows.append({'unit':m.group(1),'model':m.group(2),'details':m.group(3).strip(),
                         'software':m.group(4)})
    return rows


def build_nortel_report(host: str, outputs: dict, now=None, transport="SSH (22)") -> tuple[str,dict]:
    now=now or dt.datetime.now()
    global_poe=parse_poe_summary(outputs.get('show poe-main-status',''))
    ports=parse_poe_ports(outputs.get('show poe-port-status',''))
    measurements=parse_poe_measurements(outputs.get('show poe-power-measurement',''))
    fans=parse_fan_status(outputs.get('show system verbose',''))
    stack=parse_stack_health(outputs.get('show stack health',''))
    members=parse_stack_members(outputs.get('show stack health',''))
    stack_info=parse_stack_info(outputs.get('show stack-info',''))
    summary={'global_poe':global_poe,'poe_ports':ports,'poe_measurements':measurements,
             'fans':fans,'stack':stack,'members':members,'stack_info':stack_info,
             'unsupported':[cmd for cmd,v in outputs.items() if is_cli_error(v) or re.search(r'(?i)invalid command|unknown command|unrecognized command',v)]}
    text=["IT SWITCH TOOLS v5.0 — NORTEL ERS 5520 HEALTH REPORT",'Switch: '+host,
          'Date: '+now.isoformat(timespec='seconds'),'Read-only '+transport+' diagnostic report',
          'Note: Unsupported CLI commands vary by model and firmware.', '='*70]
    if global_poe:
        text.append('\nPoE GLOBAL STATUS')
        for key,value in global_poe.items():text.append(f'  {key}: {value}')
    if ports:text.extend(['\nPoE PORT STATUS']+[f"  {p['port']}: {p['admin']} / {p['status']}, class {p['class']}, limit {p['limit_w']}W" for p in ports])
    if measurements:text.extend(['\nMEASURED PoE WATTS']+[f"  {p['port']}: {p['watts']:.3f}W ({p['volts']:.1f}V, {p['milliamps']:.1f}mA)" for p in measurements])
    if fans:text.extend(['\nFAN STATUS']+[f"  Stack unit {p['unit']} / fan {p['fan']}: {p['status']}" for p in fans])
    if stack:text.append('\nSTACK HEALTH\n  '+' | '.join(f'{k}: {v}' for k,v in stack.items()))
    if members:text.extend(['\nSTACK MEMBERS']+[f"  Unit {p['unit']}{' (Base)' if p['base'] else ''}: {p['model']} cascade UP={p['cascade_up']} DOWN={p['cascade_down']}" for p in members])
    if stack_info:text.extend(['\nSTACK-INFORMATION TABLE']+[f"  Unit {p['unit']}: {p['model']} • software {p['software']} • {p['details']}" for p in stack_info])
    if summary['unsupported']:text.append('\nUNSUPPORTED COMMANDS: '+', '.join(summary['unsupported']))
    text.append('\n'+'='*70+'\nRAW COMMAND RESULTS\n'+'='*70)
    for command,output in outputs.items():
        text.extend(['\n>>> '+command,redact_sensitive(output)])
    return '\n'.join(text),summary
