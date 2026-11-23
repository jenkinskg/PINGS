"""Validated switch management TCP ports and limited Cisco Telnet shell adapter.

SSH is preferred. Telnet sends ALL credentials and commands without encryption;
only use on explicitly authorized, isolated switch management networks.
"""
from __future__ import annotations
import re
import select
import socket
import time

DEFAULT_PORT = {'SSH': 22, 'Telnet': 23}


def checked_transport(protocol: str, port) -> tuple[str, int]:
    if protocol not in DEFAULT_PORT:
        raise ValueError('Select SSH or Telnet as the management protocol.')
    raw = str(port).strip()
    if not re.fullmatch(r'[0-9]{1,5}', raw):
        raise ValueError('TCP port must be a whole number from 1 to 65535.')
    number = int(raw)
    if not 1 <= number <= 65535:
        raise ValueError('TCP port must be between 1 and 65535.')
    return protocol, number


class CiscoTelnetShell:
    """Small Telnet transport compatible with the interactive Cisco SSH shell API.

    Uses the existing RFC854 decoder from the Nortel Telnet tool (not telnetlib).
    Unknown device prompts are rejected: no commands are sent to an unverified CLI.
    """
    def __init__(self, host, port, username, password, enable_secret=''):
        from nortel_telnet import TelnetDecoder, SensitiveTelnetText
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.sock = None
        self.decoder = TelnetDecoder()
        self.safe_filter = SensitiveTelnetText(password, enable_secret)
        self.closed = True
        self.timeout = 1

    def __enter__(self):
        try:
            self.sock = socket.create_connection((self.host, self.port), timeout=15)
            self.sock.settimeout(self.timeout)
            self.closed = False
            self._login()
            return self
        except Exception:
            self.close()
            raise

    def invoke_shell(self, **_kwargs):
        return self

    def settimeout(self, value):
        self.timeout = value
        if self.sock:
            self.sock.settimeout(value)

    def recv_ready(self):
        if not self.sock or self.closed:
            return False
        return bool(select.select([self.sock], [], [], 0)[0])

    def recv(self, size):
        if not self.sock or self.closed:
            return b''
        try:
            data = self.sock.recv(size)
        except socket.timeout:
            return b''
        if not data:
            self.close()
            return b''
        clear, replies = self.decoder.feed(data)
        if replies:
            self.sock.sendall(replies)
        # Never return echoed passwords to the GUI or report consumers.
        safe = self.safe_filter.feed(clear.decode('latin-1', 'replace'))
        return safe.encode('utf-8', 'replace')

    def send(self, text):
        if not self.sock or self.closed:
            raise ConnectionError('Telnet session is closed.')
        if isinstance(text, str):
            data = text.replace('\r\n', '\n').replace('\n', '\r\n').encode('utf-8')
        else:
            data = text
        self.sock.sendall(data)
        return len(data)

    def _read_prompt(self, timeout=10.0):
        data = ''
        end = time.monotonic() + timeout
        last = None
        while time.monotonic() < end:
            if not self.recv_ready():
                if data and last is not None and time.monotonic() - last > 1.0:
                    break
                time.sleep(0.08)
                continue
            chunk = self.recv(65536)
            if chunk:
                data = (data + chunk.decode('utf-8', 'replace'))[-6000:]
                last = time.monotonic()
                if re.search(r'(?i)(?:username|login|password)\s*:\s*$', data):
                    break
                if re.search(r'(?m)(?:^|\n)[^\n\r]{1,100}[>#]\s*$', data):
                    break
            elif self.closed:
                break
        return data

    def _login(self):
        seen_user = seen_password = False
        received = self._read_prompt()
        for _ in range(5):
            if re.search(r'(?im)(?:authentication failed|login incorrect|invalid password|access denied)', received):
                raise PermissionError('Telnet login rejected by switch.')
            if re.search(r'(?m)(?:^|\n)[^\n\r]{1,100}[>#]\s*$', received):
                if not (seen_user or seen_password):
                    raise PermissionError('Telnet device presented a CLI without authentication. Refusing unsafe automatic access.')
                return
            if re.search(r'(?i)(?:username|login)\s*:\s*$', received) and not seen_user:
                self.send(self.username + '\n')
                seen_user = True
            elif re.search(r'(?i)password\s*:\s*$', received) and not seen_password:
                self.send(self.password + '\n')
                seen_password = True
            else:
                raise ConnectionError('Unrecognized Telnet login/banner. Cisco IOS username/password prompt required.')
            received = self._read_prompt()
        raise TimeoutError('Telnet login did not reach a Cisco CLI prompt.')

    def close(self):
        self.closed = True
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def __exit__(self, *_args):
        self.close()
