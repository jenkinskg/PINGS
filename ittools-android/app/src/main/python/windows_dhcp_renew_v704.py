"""Windows-only DHCP lease renewal used with an ALREADY ARMED packet capture.

Only touches the specifically selected, GUID-matched Windows interface alias.
No shell=True, route fallback, system-wide /release, or changes to static IPs.
Do not store ipconfig output on disk unless the user explicitly exports a report.
"""
from __future__ import annotations

import json
import os
import re
import subprocess


class DHCPRenewError(RuntimeError):
    pass


def validate_target(adapter, capture_iface):
    """Return (Windows alias, interface index) after strict NIC identity checks.

    `adapter` is sourced from the app's PowerShell Get-NetAdapter snapshot.
    `capture_iface` is the Npcap adapter selected in Port ID.
    """
    if not adapter or not isinstance(adapter, dict):
        raise DHCPRenewError('Selected Npcap adapter has no matching Windows interface. Refresh Adapters and select a matched adapter.')
    alias = str(adapter.get('name') or '').strip()
    if not alias or any(ord(ch) < 32 for ch in alias):
        raise DHCPRenewError('The Windows adapter name is missing or invalid.')
    index = adapter.get('index')
    if not isinstance(index, int) or not 1 <= index <= 65535:
        raise DHCPRenewError('Windows interface index is missing or invalid.')
    if not adapter.get('up'):
        raise DHCPRenewError('The selected Windows adapter is not UP.')
    if not adapter.get('ipv4'):
        raise DHCPRenewError('The selected Windows adapter has no IPv4 address to renew.')
    guid = str(adapter.get('guid') or '').strip('{}').lower()
    names = ' '.join(str(getattr(capture_iface, field, '') or '').lower() for field in
                     ('network_name', 'name', 'description'))
    # Do not release a different NIC due to an ambiguous interface match.
    if not guid or not re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', guid):
        raise DHCPRenewError('Cannot verify the selected adapter GUID. Refresh Adapters; the release/renew tool requires an exact GUID match.')
    if guid not in names:
        raise DHCPRenewError('Selected Npcap interface GUID does not match the Windows adapter. Refusing to release another interface.')
    return alias, index


def _run(args, timeout, runner):
    try:
        result = runner(args, capture_output=True, text=True, errors='replace',
                        timeout=timeout, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except subprocess.TimeoutExpired as exc:
        raise DHCPRenewError(f'Command timed out after {timeout}s: {args[0]}') from exc
    except OSError as exc:
        raise DHCPRenewError(f'Cannot run {args[0]}: {exc}') from exc
    return result


def verify_windows_dhcp(index, *, runner=subprocess.run):
    """Check DHCP setting; refuse if not positively confirmed Enabled."""
    if os.name != 'nt':
        raise DHCPRenewError('Lease release/renew is available on Windows only.')
    if not isinstance(index, int) or not 1 <= index <= 65535:
        raise DHCPRenewError('Invalid interface index.')
    script = (f"$ErrorActionPreference='Stop'; "
              f"$item=Get-NetIPInterface -InterfaceIndex {index} -AddressFamily IPv4 -ErrorAction Stop; "
              "@($item | Select-Object InterfaceIndex,Dhcp) | ConvertTo-Json -Compress")
    completed = _run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script], 18, runner)
    if completed.returncode:
        raise DHCPRenewError('Could not verify DHCP on this interface: '+(completed.stderr or completed.stdout)[-350:])
    try:
        parsed=json.loads(completed.stdout)
        if isinstance(parsed, list):
            if len(parsed)!=1:raise ValueError('Ambiguous interface result')
            parsed=parsed[0]
        if int(parsed['InterfaceIndex'])!=index:raise ValueError('Index mismatch')
        value=str(parsed['Dhcp']).strip().lower()
    except (TypeError, ValueError, KeyError, json.JSONDecodeError) as exc:
        raise DHCPRenewError('Could not confirm the selected adapter is DHCP-enabled. No address was released.') from exc
    if value not in ('enabled','1','true'):
        raise DHCPRenewError('DHCP is disabled on the selected IPv4 adapter. Static IP configuration was not changed.')


def lease_cycle(alias, index, mode, *, runner=subprocess.run, notify=lambda status:None):
    """Run interface-scoped ipconfig commands. Renewal attempted after release, even on a release failure.

    Mode renew = less disruptive renew-only; release_renew = can cause an outage.
    Caller must get explicit user confirmation BEFORE invoking release_renew and
    must have an active packet capture before invoking either.
    """
    if mode not in ('renew','release_renew'):
        raise ValueError('Unknown lease cycle mode')
    if not alias or any(ord(ch)<32 for ch in alias):raise ValueError('Invalid interface alias')
    verify_windows_dhcp(index,runner=runner)
    history=[]
    commands=(['release','renew'] if mode=='release_renew' else ['renew'])
    for phase in commands:
        notify(f'Running ipconfig /{phase} on Windows adapter "{alias}"...')
        cmd=['ipconfig.exe', f'/{phase}', alias]
        try:
            response=_run(cmd,120 if phase=='renew' else 40,runner)
            raw=(response.stdout or '')+('\n'+response.stderr if response.stderr else '')
            result={'step':phase,'returncode':response.returncode,'output':raw.strip()[:6000]}
        except DHCPRenewError as exc:
            result={'step':phase,'returncode':-1,'output':str(exc)}
        history.append(result)
        notify(f'ipconfig /{phase}: '+('completed' if result['returncode']==0 else 'FAILED')+
               ((' — '+result['output'][-180:].replace('\n',' ')) if result['returncode'] else ''))
    return history
