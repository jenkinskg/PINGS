"""Editable safe Cisco CAPTURE command list. No licensing or server connection."""
from __future__ import annotations
from pathlib import Path
import re

DEFAULT_COMMANDS = (
    'term len 0',
    'show mac address-table dynamic',
    'show mac address-table',
    'show etherchannel summary',
    'show etherchannel port-channel',
    'show interfaces port-channel',
    'show interfaces status',
    'show power inline',
    'sh ip int bri',
    'sho run',
    'show environment all',
    'sho env',
    'sho log last 9000',
    'sho log',
    'show interfaces counters errors',
    'show interfaces counters',
    'show interfaces',
    'show interfaces transceiver detail',
    'show interfaces transceiver',
    'show switch',
    'show switch stack-ports summary',
    'term len 24',
)

# Deliberately disallow semicolons, pipes, redirections and shell separators.
# Cisco show commands and IOS CLI aliases sh / sho are read-only.
_SHOW = re.compile(r'(?i)^(?:show|sh|sho)\s+[A-Za-z0-9][A-Za-z0-9_.:/-]*(?:\s+[A-Za-z0-9_.:/-]+)*$')
_PAGING = {'term len 0', 'term len 24', 'terminal length 0', 'terminal length 24'}


def is_safe_capture_command(command: str) -> bool:
    if not isinstance(command,str) or len(command)>160 or not command.isascii():
        return False
    command=command.strip()
    if not command or any(c in command for c in ('\r','\n','\x00','\x1b')):
        return False
    return command.lower() in _PAGING or bool(_SHOW.fullmatch(command))


def ensure_command_file(app_dir: Path) -> Path:
    app_dir=Path(app_dir)
    app_dir.mkdir(parents=True,exist_ok=True)
    path=app_dir/'capture_commands.txt'
    if not path.exists():
        lines=['# IT Switch Tools v5.0.1 NO LICENSE — CAPTURE commands',
               '# One safe, read-only Cisco SHOW command per line.',
               '# Blank lines and # comments are skipped.',
               '# term len 0 and term len 24 change session paging only.',
               '# Use Edit CAPTURE Commands in Switch Utils; save before next CAPTURE.',
               *DEFAULT_COMMANDS]
        try:
            # Exclusive create prevents overwriting edits from a simultaneous launch.
            with path.open('x',encoding='utf-8') as handle:
                handle.write('\n'.join(lines)+'\n')
        except FileExistsError:
            pass
    return path


def load_capture_commands(app_dir: Path) -> list[str]:
    path=ensure_command_file(app_dir)
    raw=path.read_text(encoding='utf-8-sig')
    if len(raw)>32768:
        raise ValueError('CAPTURE command file exceeds 32 KiB; shorten it: '+str(path))
    commands=[]
    for lineno,line in enumerate(raw.splitlines(),1):
        text=line.strip()
        if not text or text.startswith('#'):
            continue
        if not is_safe_capture_command(text):
            raise ValueError(f'Unsafe/invalid read-only CAPTURE command on line {lineno}: {text[:100]!r}. No commands sent. File: {path}')
        commands.append(text)
    if not commands:
        raise ValueError('The CAPTURE command file has no commands; edit '+str(path))
    if len(commands)>100:
        raise ValueError('CAPTURE supports a maximum of 100 read-only commands')
    return commands
