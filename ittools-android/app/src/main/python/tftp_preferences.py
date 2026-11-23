"""Persist only the validated last-used TFTP server for the current Windows user.

No switch credentials, passwords, or device configuration content are saved here.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import ipaddress

PREF_NAME = 'config_backup_preferences.json'

def _server_value(value):
    value = str(value or '').strip()
    if not value:
        return ''
    try:
        address = ipaddress.IPv4Address(value)
    except (ipaddress.AddressValueError, ValueError, TypeError):
        raise ValueError('TFTP server must be an IPv4 address')
    if address.is_unspecified or address.is_multicast or address.is_reserved or address.is_loopback or address == ipaddress.IPv4Address('255.255.255.255'):
        raise ValueError('TFTP server must be a usable IPv4 unicast address')
    return str(address)

def load_tftp_server(app_dir):
    path=Path(app_dir)/PREF_NAME
    try:
        data=json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(data,dict):return ''
        return _server_value(data.get('tftp_server'))
    except (OSError,ValueError,TypeError):
        return ''

def save_tftp_server(app_dir,value):
    # Invalid partial addresses from typing must never replace the last good address.
    ip=_server_value(value)
    folder=Path(app_dir)
    folder.mkdir(parents=True,exist_ok=True)
    dest=folder/PREF_NAME
    fd,tmp=tempfile.mkstemp(dir=str(folder),prefix='.tftp_prefs_',suffix='.tmp')
    try:
        with os.fdopen(fd,'w',encoding='utf-8') as stream:
            json.dump({'schema_version':1,'tftp_server':ip},stream,indent=2)
            stream.write('\n')
        os.replace(tmp,dest)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    return ip
