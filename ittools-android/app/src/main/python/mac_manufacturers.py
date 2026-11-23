"""Offline best-effort MAC prefix vendor recognition, with optional IEEE OUI CSV."""
import csv
import os
import re
from functools import lru_cache
from pathlib import Path

# Widely documented example OUIs; additional prefixes loaded from official IEEE oui.csv.
BUILTIN = {
    '00000C': 'Cisco Systems',
    '005056': 'VMware', '000C29': 'VMware', '000569': 'VMware',
    '080027': 'Oracle VirtualBox', '00155D': 'Microsoft',
    '001C42': 'Parallels', '00163E': 'Xen virtual interface',
    'B827EB': 'Raspberry Pi Foundation', 'DCA632': 'Raspberry Pi Trading',
    'E45F01': 'Raspberry Pi Trading', '001A11': 'Google',
    # Additional verified MA-L registrations selected from an Oct 2026
    # mixed-vendor network sample.  These are OUI owners, not model detection.
    '50EBF6': 'ASUSTek COMPUTER INC.',
    '74FECE': 'TP-Link Systems Inc',
    '3C4A92': 'Hewlett Packard',
    '68B599': 'Hewlett Packard',
    'DCB7AC': 'Hewlett Packard Enterprise',
    'B01F8C': 'Hewlett Packard Enterprise',
    '6828CF': 'Hewlett Packard Enterprise',
    '8C8580': 'Smart Innovation LLC',
    '2CCF67': 'Raspberry Pi (Trading) Ltd',
    '4435D3': 'GD Midea Air-Conditioning Equipment Co.,Ltd.',
    'B01921': 'TP-Link Systems Inc',
    'B88C29': 'GD Midea Air-Conditioning Equipment Co.,Ltd.',
    '6083E7': 'TP-Link Systems Inc',
    '5CE753': 'Shenzhen Intellirocks Tech. Co. Ltd.',
    '68FF7B': 'TP-LINK TECHNOLOGIES CO.,LTD.',
    '3C846A': 'TP-LINK TECHNOLOGIES CO.,LTD.',
    '5C628B': 'TP-Link Systems Inc',
    'DC6279': 'TP-Link Systems Inc',
    '88DEA9': 'Roku, Inc.',
    '5CF6DC': 'Samsung Electronics Co.,Ltd',
}

def normalize(mac):
    value = re.sub(r'[^0-9A-Fa-f]', '', str(mac))
    return value.upper() if len(value) == 12 and re.fullmatch('[0-9A-Fa-f]{12}', value) else ''

def _load_ieee_csv(data, path, valid_prefix_lengths):
    """Load IEEE-style CSV with Assignment and Organization Name columns."""
    try:
        with path.open(encoding='utf-8-sig', newline='') as fp:
            for row in csv.DictReader(fp):
                prefix = re.sub(r'[^0-9A-Fa-f]', '', row.get('Assignment', '')).upper()
                name = (row.get('Organization Name') or '').strip()
                if len(prefix) in valid_prefix_lengths and name and name.casefold() != 'private':
                    data[prefix] = name
    except (OSError, UnicodeError, csv.Error):
        # Keep functioning with built-in known prefixes if a CSV is damaged.
        pass

@lru_cache(maxsize=1)
def lookup_table():
    module_dir = Path(__file__).resolve().parent
    exe_dir = Path(os.path.abspath(os.sys.executable)).parent
    data = {}
    # Supplied with the source and embedded in the standalone Windows EXE.
    _load_ieee_csv(data, module_dir / 'ieee_prefixes.csv', (6, 7, 9))
    # Preserve known legacy device display names and sample matches.
    data.update(BUILTIN)
    # Optionally override with newer official IEEE CSVs copied next to EXE.
    # Read module directory first, then EXE directory so external files win.
    for directory in dict.fromkeys((module_dir, exe_dir)):
        for filename, valid in (('oui.csv', (6,)), ('mam.csv', (7,)),
                                ('oui36.csv', (9,))):
            file = directory / filename
            if file.is_file():
                _load_ieee_csv(data, file, valid)
    return data

def manufacturer(mac):
    normalized = normalize(mac)
    if not normalized:
        return 'Unknown'
    first_octet = int(normalized[:2], 16)
    if first_octet & 1:
        return 'Multicast / not device OUI'
    if first_octet & 2:
        return 'Locally administered / randomized'
    table = lookup_table()
    # Prefer the more specific 36-bit / 28-bit IEEE registration over MA-L.
    for length in (9, 7, 6):
        match = table.get(normalized[:length])
        if match:
            return match
    return 'Unknown'
