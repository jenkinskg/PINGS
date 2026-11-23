"""Cisco IOS / IOS-XE configuration backup and restore through the switch's SSH CLI.

Transport destinations are an *existing* reachable TFTP server, or USB flash
physically attached to the Cisco switch. No router or switch configuration is
modified except the deliberate startup-config restore operation.

The general-purpose AuthorizedCiscoSession.command() remains read-only. Only
these explicitly selected and validated copy commands are dispatched here.
"""
from __future__ import annotations

from datetime import datetime
import ipaddress
from pathlib import Path
import re
import time
from typing import Callable

from switch_manager_v3 import safe_switch_name, scrub_terminal

VALID_USB = ('usbflash0:', 'usbflash1:', 'usbflash:', 'usb0:', 'usb1:')
SUCCESS = re.compile(r'(?i)(?:\b\d[\d,]*\s+bytes\s+copied\b|\bcopy\s+complete\b|\[OK(?:\s*-\s*[^\]\r\n]+)?\]|\bcopy\s+successful\b)')
FAILURE = re.compile(r'(?im)(?:^\s*%\s*(?:Error|Invalid|Permission|Failed|TFTP)|\berror\s+opening\b|\baccess\s+denied\b|\bno\s+such\s+(?:device|file)\b|\b(?:copy|transfer)\s+failed\b|\btimed?\s*out\b|\bconnection\s+refused\b|\bnot\s+found\b)')
PROMPT = re.compile(r'(?m)(?:^|\n)[^\r\n]{1,90}#\s*$')
FILE_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,124}\.cfg', re.I)
MAX_LOG = 150_000


def validate_ipv4(value: str) -> str:
    try:
        host = ipaddress.IPv4Address(value.strip())
    except ipaddress.AddressValueError as exc:
        raise ValueError('Enter the IPv4 address of the reachable TFTP server.') from exc
    if host.is_multicast or host.is_unspecified or host.is_loopback or host.is_reserved:
        raise ValueError('TFTP server must be a usable unicast IPv4 address.')
    return str(host)


def validate_filename(value: str) -> str:
    name = value.strip()
    if not FILE_RE.fullmatch(name) or name.startswith('.') or '..' in name:
        raise ValueError('Configuration filename must be a simple .cfg filename (letters, digits, dots, dashes, underscores).')
    return name


def preferred_filename(switch: str, ip: str, startup: bool = False) -> str:
    ip = str(ipaddress.IPv4Address(ip))
    base = safe_switch_name(switch)
    return f'{base}-{ip}{"-startup" if startup else ""}.cfg'


def switch_identity(session, host: str) -> tuple[str, str]:
    """A narrow read-only query. Never print complete switch running config."""
    value = session._send_readonly('show running-config | include ^hostname', timeout=12)
    match = re.search(r'(?im)^\s*hostname\s+(\S{1,80})\s*$', value)
    if match:
        return safe_switch_name(match.group(1)), value
    # Fallback to the privileged prompt when `include` is unavailable.
    m = re.search(r'(?m)^([A-Za-z0-9_.-]{1,70})#\s*$', value)
    return (safe_switch_name(m.group(1)) if m else 'Switch'), value


def assert_privileged(session):
    output = session._send_readonly('show privilege', timeout=10)
    if re.search(r'(?i)(?:Current privilege level is|privilege level:)\s*15\b', output):
        return
    raise PermissionError('Cisco privilege level 15 is required for configuration copy. Enter an Enable Secret in the Port ID tab if needed.')


def detect_usb(session, preference: str = 'Auto-detect') -> tuple[str, str]:
    candidates = VALID_USB if preference == 'Auto-detect' else (preference,)
    if any(name not in VALID_USB for name in candidates):
        raise ValueError('Select a supported Cisco USB filesystem name.')
    attempts=[]
    for fs in candidates:
        output = session._send_readonly('dir ' + fs, timeout=14)
        attempts.append(fs)
        if re.search(r'(?i)Directory of\s+' + re.escape(fs), output) and not FAILURE.search(output):
            return fs, output
    raise FileNotFoundError('No accessible Cisco USB flash filesystem found (' + ', '.join(attempts) + '). Insert a compatible USB drive in the SWITCH and verify "dir usbflash0:" on the CLI.')


def make_command(action: str, transport: str, filename: str, *, server: str = '', fs: str = '', source: str = 'running') -> str:
    """Build a constrained Cisco copy command.

    IOS versions differ in their support for full ``tftp://`` URLs. Use the
    portable ``tftp:`` form, then answer the remote-host/file prompts with
    separately validated values. USB copy commands remain unchanged.
    """
    validate_filename(filename)
    if action not in ('backup', 'restore'):
        raise ValueError('Action must be backup or restore.')
    if transport == 'TFTP':
        validate_ipv4(server)
        destination = 'tftp:'
    elif transport == 'USB':
        if fs not in VALID_USB:
            raise ValueError('Cisco USB flash must be detected before a copy is attempted.')
        destination = fs + filename
    else:
        raise ValueError('Choose USB or TFTP.')
    if action == 'backup':
        if source not in ('running', 'startup'):
            raise ValueError('Backup source must be running or startup.')
        return f'copy {source}-config {destination}'
    # Restore is deliberately startup-only, never an immediate running-config change.
    return f'copy {destination} startup-config'


def _response_for_prompt(tail: str, command: str, *, allow_overwrite: bool,
                         tftp_server: str = '', tftp_filename: str = '') -> str | None:
    """Answer only explicitly recognized IOS prompts using validated input.

    IOS prompts may arrive without a newline. Unknown prompts abort the copy;
    copying a file is never inferred successful merely from a returned prompt.
    """
    # Some IOS terminals send consecutive prompts without a line break.
    # Split when the next question starts immediately after the previous '?'.
    line = tail.splitlines()[-1].strip() if tail.splitlines() else tail.strip()
    line = re.split(r'(?<=\?)(?=[A-Za-z])', line)[-1].strip()
    if not line or not re.search(r'\?|\[confirm\]|\[yes/no\]|\(y/n\)', line, re.I):
        return None
    # Never approve destructive switch operations hidden behind a generic confirm.
    if re.search(r'(?i)\b(?:erase|format|delete|reload|reboot|factory.reset)\b', line):
        raise RuntimeError('Destructive switch confirmation requires manual review; copy stopped: ' + line[:100])
    tftp = 'tftp:' in command
    if re.search(r'(?i)(?:address or name of remote host|remote host|remote address|tftp server)', line):
        if not tftp or not tftp_server:
            raise RuntimeError('Unexpected remote-host prompt during Cisco configuration copy.')
        return validate_ipv4(tftp_server)
    if re.search(r'(?i)(?:source filename|source file name)', line):
        if not tftp or not command.startswith('copy tftp:'):
            raise RuntimeError('Unexpected source-filename prompt during Cisco configuration copy.')
        return validate_filename(tftp_filename)
    if re.search(r'(?i)(?:destination filename|destination file name)', line):
        if tftp and command.endswith(' tftp:'):
            return validate_filename(tftp_filename)
        # For restores the destination is *always* startup-config. Never
        # replace a different filesystem or running config via an IOS prompt.
        if command.endswith(' startup-config'):
            return ''
        # The USB destination is fully specified in the command.
        return ''
    if re.search(r'(?i)(?:overwrite|over.?write|replace|already\s+exists)', line):
        if not allow_overwrite:
            raise PermissionError('Destination already exists. Overwrite was not approved; copy stopped.')
        return 'yes' if re.search(r'(?i)\[yes/no\]|\(y/n\)', line) else ''
    if re.search(r'(?i)(?:proceed|confirm|continue|copy|startup-config)', line):
        # Confirmation must have been provided in the UI. A restore has a
        # separate explicit warning in the Config Backup tab.
        if not allow_overwrite:
            raise PermissionError('Switch requests confirmation; no permission to continue.')
        return 'yes' if re.search(r'(?i)\[yes/no\]|\(y/n\)', line) else ''
    raise RuntimeError('Unrecognized switch confirmation prompt; no automatic response sent: ' + line[:100])


def run_copy(session, command: str, *, tftp_server: str = '', tftp_filename: str = '',
             allow_overwrite: bool = False, timeout: float = 115,
             progress: Callable[[str], None] | None = None) -> str:
    """Run a validated Cisco config copy; verify a CLI success acknowledgement.

    For TFTP, use ``tftp:`` and answer IOS' interactive prompts explicitly.
    Only configuration source/destination templates are accepted.
    """
    usb = r'(?:usbflash[01]?:|usb[01]:)[A-Za-z0-9_.-]+\.cfg'
    valid_usb = (re.fullmatch(r'copy (?:running-config|startup-config) ' + usb, command) or
                 re.fullmatch(r'copy ' + usb + r' startup-config', command))
    valid_tftp = command in ('copy running-config tftp:', 'copy startup-config tftp:',
                             'copy tftp: startup-config')
    if not valid_usb and not valid_tftp:
        raise ValueError('Refusing a configuration copy command outside the safe template.')
    if valid_tftp:
        tftp_server = validate_ipv4(tftp_server)
        tftp_filename = validate_filename(tftp_filename)
    if not session.shell or getattr(session.shell, 'closed', False):
        raise ConnectionError('No active Cisco SSH shell.')
    session.shell.send(command + '\n')
    if progress:
        progress('Cisco copy command sent. Waiting for transfer confirmation...')
    start=time.monotonic(); chunks=[]; last_prompt=''; last_activity=start
    while time.monotonic() - start < timeout:
        if session.shell.recv_ready():
            raw=session.shell.recv(65536)
            if not raw:
                raise ConnectionError('SSH connection closed before Cisco confirmed the copy.')
            piece=raw.decode('utf-8','replace')
            chunks.append(piece)
            if sum(len(c) for c in chunks)>MAX_LOG:
                raise RuntimeError('Cisco command produced too much output; confirmation could not be verified.')
            last_activity=time.monotonic()
            transcript=scrub_terminal(''.join(chunks))
            tail=transcript.rstrip()
            if FAILURE.search(transcript) and PROMPT.search(tail):
                raise RuntimeError('Cisco reported a copy error: ' + transcript[-800:])
            if PROMPT.search(tail) and SUCCESS.search(transcript):
                return transcript
            if PROMPT.search(tail) and not SUCCESS.search(transcript):
                raise RuntimeError('Cisco returned to the prompt without confirming a successful copy: ' + transcript[-700:])
            # IOS prompts may not be terminated by a newline.
            if re.search(r'\?|\[confirm\]|\[yes/no\]|\(y/n\)', tail[-150:], re.I):
                try:
                    response = _response_for_prompt(tail, command, allow_overwrite=allow_overwrite,
                                                    tftp_server=tftp_server, tftp_filename=tftp_filename)
                except (PermissionError, RuntimeError, ValueError):
                    session.shell.send('\x03')  # abort an unexpected or unsafe prompt
                    raise
                if response is not None and tail != last_prompt:
                    session.shell.send(response + '\n')
                    last_prompt = tail
                    if progress and valid_tftp:
                        progress('Responded to Cisco TFTP prompt. Waiting for confirmed copy...')
        elif time.monotonic() - last_activity > 23:
            raise TimeoutError('No Cisco copy output for 23 seconds; transfer not confirmed. Check TFTP service/ACL or USB drive.')
        else:
            time.sleep(0.10)
    raise TimeoutError('Cisco did not confirm a successful copy within the timeout. Inspect the destination and the switch.')


def transfer(session, host: str, *, action: str, transport: str, server: str = '',
             usb_preference: str = 'Auto-detect', filename: str = '', backup_set: str = 'Both',
             allow_overwrite: bool = False, progress: Callable[[str], None] | None = None) -> dict:
    """Execute a selected Cisco configuration transfer and return a safe audit record."""
    host = str(ipaddress.IPv4Address(host))
    if action not in ('backup', 'restore') or transport not in ('USB', 'TFTP'):
        raise ValueError('Invalid transfer selection.')
    if transport == 'TFTP':
        server = validate_ipv4(server)
    if action == 'restore':
        filename = validate_filename(filename)
    if action == 'backup' and backup_set not in ('Both', 'Running only', 'Startup only'):
        raise ValueError('Invalid backup selection.')
    assert_privileged(session)
    sw_name, _ = switch_identity(session, host)
    fs = ''
    if transport == 'USB':
        fs, _ = detect_usb(session, usb_preference)
    sources = (['running', 'startup'] if backup_set == 'Both' else
               ['running' if backup_set == 'Running only' else 'startup']) if action == 'backup' else ['restore']
    entries=[]
    for source in sources:
        f = preferred_filename(sw_name, host, startup=(source == 'startup')) if action == 'backup' else filename
        destination = (fs + f if transport == 'USB' else 'tftp://' + server + '/' + f)
        command = make_command(action, transport, f, server=server, fs=fs, source=source)
        if progress:
            progress(f'{"Backing up" if action == "backup" else "Restoring"} {source} configuration: {destination}')
        try:
            output=run_copy(session, command, tftp_server=server if transport=='TFTP' else '',
                            tftp_filename=f if transport=='TFTP' else '',
                            allow_overwrite=allow_overwrite, progress=progress)
            entries.append({'source':source, 'filename':f,'destination':destination,'command':command,'status':'SUCCESS', 'output':output[-3000:]})
        except Exception as exc:
            entries.append({'source':source, 'filename':f,'destination':destination,'command':command,'status':'FAILED', 'output':str(exc)[:1100]})
            break  # don't attempt second backup if first encountered an error
    return {'time':datetime.now().astimezone().isoformat(timespec='seconds'), 'switch':sw_name,'ip':host,'action':action,
            'transport':transport,'usb_fs':fs,'server':server if transport=='TFTP' else '', 'entries':entries,
            'ok': bool(entries) and all(e['status']=='SUCCESS' for e in entries)}


def save_audit(report: dict, root: Path) -> Path:
    """Records switch-copy outcomes, never configuration plaintext or credentials."""
    folder = Path(root) / ('Config_Transfer_' + datetime.now().strftime('%Y-%m-%d_%H-%M-%S_%f'))
    folder.mkdir(parents=True, exist_ok=False)
    name=safe_switch_name(report['switch']) + '-' + str(ipaddress.IPv4Address(report['ip'])) + '.txt'
    lines=['IT SWITCH TOOLS v7.0.3 — CONFIGURATION TRANSFER LOG',
           'Timestamp: ' + report['time'],'Switch: ' + report['switch'], 'IP: ' + report['ip'],
           'Action: ' + report['action'], 'Transport: ' + report['transport'],
           'USB filesystem: ' + report['usb_fs'], 'TFTP server: ' + report['server'],
           'Overall: ' + ('SUCCESS' if report['ok'] else 'FAILED / PARTIAL'),
           'NOTE: Configuration files contain secrets; protect the USB drive / TFTP server.', '']
    for e in report['entries']:
        lines += ['Source: '+e['source'], 'Destination: '+e['destination'], 'Status: '+e['status'],
                  'Command: '+e['command'], 'Cisco response / error:', e['output'], '']
    file=folder/name
    file.write_text('\n'.join(lines)+'\n', encoding='utf-8')
    return file


def save_error_audit(ip: str, error: str, root: Path) -> Path:
    """A failed SSH/setup attempt gets the established ERROR-IP.txt naming."""
    ip = str(ipaddress.IPv4Address(ip))
    folder = Path(root) / ('Config_Transfer_' + datetime.now().strftime('%Y-%m-%d_%H-%M-%S_%f'))
    folder.mkdir(parents=True, exist_ok=False)
    target=folder/f'ERROR-{ip}.txt'
    target.write_text('IT SWITCH TOOLS v7.0.3 — CONFIGURATION TRANSFER FAILURE\n'
                      'Time: '+datetime.now().astimezone().isoformat(timespec='seconds')+'\n'
                      'Switch IP: '+ip+'\nResult: NOT CONFIRMED / FAILED\n'
                      'Error: '+str(error)[:1500]+'\n',encoding='utf-8')
    return target
