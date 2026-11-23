"""Load scanner targets from Batch CAPTURE lists or Device List inventories."""
from pathlib import Path
from batch_capture import load_ip_list
from device_inventory_v710 import read_devices


def load_scanner_ips(filename):
    path = Path(filename)
    # Device List reader supports Name,IP,MAC and AirWave's four-column export.
    # For simple lists, use the same parser as Batch CAPTURE.
    try:
        devices, warnings = read_devices(path)
    except (OSError, ValueError):
        devices = {}
    if devices:
        addresses = sorted({record['device_ip'] for record in devices.values()
                            if record.get('device_ip')})
        if addresses:
            return addresses
    return load_ip_list(path)


def load_scanner_names(filename):
    """Return unambiguous IPv4 -> device-name mapping from Device List file."""
    try:
        devices, _warnings = read_devices(filename)
    except (OSError, ValueError, UnicodeError):
        return {}
    names = {}
    conflicts = set()
    for record in devices.values():
        ip = record.get('device_ip', '')
        name = record.get('device_name', '').strip()
        if ip and name:
            if ip in names and names[ip] != name:
                conflicts.add(ip)
            else:
                names[ip] = name
    for ip in conflicts:
        names.pop(ip, None)
    return names
