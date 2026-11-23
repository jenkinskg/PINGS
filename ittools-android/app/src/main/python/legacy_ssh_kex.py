"""Explicit, host-scoped opt-in for obsolete SSH DH group1/SHA1 key exchange.

Safety invariants:
- Modern handshake always excludes group1, including on Paramiko versions offering it.
- We retry with group1 only after a specific KEX negotiation failure AND explicit
  approval (or a prior approval saved for that exact host).
- Enabling group1 does not bypass SSH host-key verification.
- This module never handles or stores switch passwords or edits a switch.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import re
from typing import Callable

LEGACY_KEX = 'diffie-hellman-group1-sha1'
APPROVAL_FILENAME = 'legacy_ssh_kex_approvals.json'


def is_kex_negotiation_failure(error: BaseException) -> bool:
    """Only offer legacy fallback for a KEX mismatch, NOT login/host-key errors."""
    message = str(error).lower()
    return any(fragment in message for fragment in (
        'no acceptable kex algorithm',
        'no acceptable key exchange algorithm',
        'no matching key exchange method',
        'no matching key exchange algorithm',
        'unable to agree on a key exchange algorithm',
    ))


def _host_key(host: str) -> str:
    if not isinstance(host, str):
        raise ValueError('Enter the switch IP address or hostname, not a URL.')
    value=host.strip().lower()
    # Nonstandard SSH services have independent opt-in records matching
    # Paramiko's [hostname]:port host-key identity.
    endpoint=re.fullmatch(r'\[([A-Za-z0-9_.-]{1,253})\]:(\d{1,5})',value)
    if endpoint and 1 <= int(endpoint.group(2)) <= 65535:
        return f'[{endpoint.group(1)}]:{int(endpoint.group(2))}'
    if re.fullmatch(r'[A-Za-z0-9_.-]{1,253}',value):
        return value
    raise ValueError('Enter the switch IP address or hostname, optionally with a valid SSH port.')


class LegacyKexApprovals:
    """Per-device opt-ins; JSON contains no passwords or device credentials."""
    def __init__(self, path: Path):
        self.path = Path(path)

    def _read(self) -> set[str]:
        try:
            data = json.loads(self.path.read_text(encoding='utf-8'))
        except (OSError, ValueError, TypeError):
            return set()
        hosts = data.get('approved_hosts', []) if isinstance(data, dict) else []
        if not isinstance(hosts, list):
            return set()
        approved=set()
        for host in hosts:
            if not isinstance(host,str):continue
            try:approved.add(_host_key(host))
            except ValueError:continue
        return approved

    def approved(self, host: str) -> bool:
        return _host_key(host) in self._read()

    def _save(self, hosts: set[str]):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix(self.path.suffix + '.tmp')
        try:
            temp.write_text(json.dumps({'schema_version': 1,
                                        'approved_hosts': sorted(hosts)}, indent=2) + '\n', encoding='utf-8')
            os.replace(temp, self.path)
        finally:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass

    def approve(self, host: str):
        hosts = self._read()
        hosts.add(_host_key(host))
        self._save(hosts)

    def revoke(self, host: str) -> bool:
        hosts = self._read()
        key = _host_key(host)
        existed = key in hosts
        hosts.discard(key)
        self._save(hosts)
        return existed


def approved_for_fallback(host: str, store: LegacyKexApprovals, confirm: Callable[[str, str], bool]) -> bool:
    if store.approved(host):
        return True
    # Confirmation must run in the GUI via its main-thread dispatcher.
    if not confirm(host, LEGACY_KEX):
        raise PermissionError(
            'Legacy SSH key exchange was declined. No password was sent with this legacy method. '
            'Ask the switch administrator to enable a stronger SSH key exchange.'
        )
    store.approve(host)
    return True


def _make_transport(sock, legacy: bool, **kwargs):
    import paramiko
    transport = paramiko.Transport(sock, **kwargs)
    security = transport.get_security_options()
    modern = tuple(k for k in security.kex if k != LEGACY_KEX)
    if legacy:
        # Paramiko 5 removed ALL SHA1-based KEX methods, including group1.
        # A per-host approval is not enough if the installed SSH engine lacks it.
        # The v5.0.4 Windows builder bundles Paramiko 4.0.0 in an isolated venv.
        if LEGACY_KEX not in tuple(security.kex):
            transport.close()
            raise ConnectionError(
                'The SSH library in this executable does not implement ' + LEGACY_KEX
                + '. Rebuild IT Switch Tools with the v5.0.4 builder (Paramiko 4.0.0). '
                  'This is a local SSH library compatibility problem, not a host-key approval problem.'
            )
        # Weak method goes last; modern methods are still preferred.
        try:
            security.kex = modern + (LEGACY_KEX,)
        except ValueError as exc:
            transport.close()
            raise ConnectionError(
                'The bundled SSH library refused approved legacy key exchange. '
                'Rebuild with IT Switch Tools v5.0.4 and send the full error if it remains.'
            ) from exc
    else:
        security.kex = modern
    return transport


def modern_transport_factory(sock, **kwargs):
    return _make_transport(sock, legacy=False, **kwargs)


def approved_legacy_transport_factory(sock, **kwargs):
    return _make_transport(sock, legacy=True, **kwargs)


def connect_with_opt_in(client_factory, host: str, connect_args: dict,
                        approvals: LegacyKexApprovals, confirm) -> tuple[object, bool]:
    """Return (connected Paramiko SSHClient, used_legacy_approval).

    Create a *new* client for retry after KEX fails, so stale/half-open
    transports and host-key handlers are never reused.
    """
    client = client_factory()
    try:
        client.connect(**connect_args, transport_factory=modern_transport_factory)
        return client, False
    except Exception as exc:
        client.close()
        if not is_kex_negotiation_failure(exc):
            raise
        approved_for_fallback(host, approvals, confirm)
    client = client_factory()
    try:
        client.connect(**connect_args, transport_factory=approved_legacy_transport_factory)
        return client, True
    except Exception as exc:
        client.close()
        if is_kex_negotiation_failure(exc):
            raise ConnectionError(
                'The switch did not negotiate SSH even with the explicitly approved '
                + LEGACY_KEX + '. Check the switch SSH configuration and supported algorithms.'
            ) from exc
        raise
