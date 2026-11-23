"""Sequential, unattended-as-possible Cisco CAPTURE reports from a local IP list.

No license server, no stored plaintext password, no modifying switch commands.
The GUI supplies authorized SSH connections with explicit SSH host key/KEX approval.
"""
from __future__ import annotations

from dataclasses import dataclass
import csv
import datetime as dt
import ipaddress
import json
from pathlib import Path
import re
import shutil
import threading
from typing import Callable, Mapping


@dataclass
class BatchResult:
    ip: str
    hostname: str
    status: str
    filename: str
    reason: str = ""


class BatchStopRequested(Exception):
    """Stop after the current switch has finished."""


def load_ip_list(filename: Path) -> list[str]:
    """Read the user's text file, one IPv4 address per line; skip blank/comment lines.

    Validate the whole input before contacting any device, and preserve ordering.
    """
    file = Path(filename)
    if not file.is_file():
        raise ValueError(f'IP list was not found: {file}')
    if file.stat().st_size > 128 * 1024:
        raise ValueError('IP list exceeds 128 KiB; split it into smaller batches.')
    try:
        raw = file.read_text(encoding='utf-8-sig')
    except UnicodeError as exc:
        raise ValueError('IP list must be a UTF-8 text file.') from exc
    seen: set[str] = set()
    targets: list[str] = []
    for line_number, raw_line in enumerate(raw.splitlines(), 1):
        value = raw_line.strip()
        if not value or value.startswith('#'):
            continue
        if any(c.isspace() for c in value):
            raise ValueError(f'Invalid IP on line {line_number}: one IPv4 address per line.')
        try:
            ip = ipaddress.IPv4Address(value)
        except ipaddress.AddressValueError as exc:
            raise ValueError(f'Invalid IPv4 address on line {line_number}: {value[:80]}') from exc
        # Avoid non-unicast targets; they aren't individual switch management IPs.
        if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_reserved or int(ip) == 0xffffffff:
            raise ValueError(f'Line {line_number} is not a valid remote switch IP: {ip}')
        canonical = str(ip)
        if canonical in seen:
            continue
        seen.add(canonical)
        targets.append(canonical)
        if len(targets) > 2000:
            raise ValueError('A batch is limited to 2,000 unique switch IPs.')
    if not targets:
        raise ValueError('No IP addresses found in the selected text file.')
    return targets


def _filesystem_token(value: str, fallback: str) -> str:
    safe = re.sub(r'[^A-Za-z0-9._-]+', '_', value.strip()).strip('._-')[:70]
    return safe or fallback


def find_switch_hostname(outputs: Mapping[str, str]) -> str:
    """Read IOS `hostname` statement, then operational show-version/prompt fallbacks.

    Hostname is derived from data received from the switch, never reverse DNS.
    """
    # Order matters: config takes priority over any prompt printed in command text.
    preferred = ('sho run', 'sh run', 'show running-config', 'show startup-config')
    ordered = [outputs.get(command, '') for command in preferred]
    ordered += [text for cmd, text in outputs.items() if cmd not in preferred]
    for body in ordered:
        match = re.search(r'(?im)^\s*hostname\s+([A-Za-z0-9][A-Za-z0-9_.-]{0,69})\s*$', body or '')
        if match:
            return _filesystem_token(match.group(1), 'UNKNOWN')
    for cmd, body in outputs.items():
        if not re.match(r'(?i)^show version$|^sh ver$|^sho ver$', cmd):
            continue
        uptime = re.search(r'(?im)^([A-Za-z0-9][A-Za-z0-9_.-]{0,69})\s+uptime\s+is\b',body or '')
        if uptime:
            return _filesystem_token(uptime.group(1), 'UNKNOWN')
    for body in ordered:
        # Prompt must appear as an entire line, not inside banners or config.
        matches = list(re.finditer(r'(?m)^([A-Za-z0-9][A-Za-z0-9_.-]{0,69})[>#]\s*$', body or ''))
        if matches:
            return _filesystem_token(matches[-1].group(1), 'UNKNOWN')
    return ''


def _is_real_output(command: str, text: str) -> bool:
    if not re.match(r'(?i)^(?:show|sh|sho)\s', command.strip()):
        return False
    output = (text or '').strip()
    if not output or 'ERROR executing command' in output:
        return False
    if re.search(r'(?im)^\s*%\s*(?:Invalid input|Incomplete command|Ambiguous command|Error|Unknown command)', output):
        return False
    if re.search(r'(?im)^\s*(?:syntax error|command not found|% authorization failed|% access denied)',output):
        return False
    if re.search(r'(?i)\[WARNING:\s*(?:command response timed out|output exceeded)',output):
        return False
    # A bare switch prompt/echo is not actual device data.
    without_prompt = re.sub(r'(?m)^\s*[A-Za-z0-9_.-]{1,70}[>#]\s*$', '', output)
    return bool(without_prompt.strip())


def classify_capture(outputs: Mapping[str, str]) -> tuple[bool, str]:
    """Unsupported individual commands are tolerated; missing/interrupted capture isn't."""
    if not outputs:
        return False, 'No command output was collected.'
    attempted = [k for k in outputs if re.match(r'(?i)^(show|sh|sho)\s', k.strip())]
    good = [k for k in attempted if _is_real_output(k, outputs[k])]
    errors = [cmd for cmd, text in outputs.items()
              if 'ERROR executing command' in (text or '') or
              re.search(r'(?i)\[WARNING:\s*(?:command response timed out|output exceeded)', text or '')]
    if errors:
        return False, f'Incomplete report: {len(errors)} command(s) failed or timed out; retained partial output.'
    if not good:
        return False, 'No usable Cisco SHOW responses. Switch may lack access or support for these commands.'
    return True, f'{len(good)} successful SHOW responses out of {len(attempted)} attempted.'


def _unique_path(directory: Path, filename: str) -> Path:
    path = directory / filename
    if not path.exists():
        return path
    stem = Path(filename).stem
    for index in range(2, 10000):
        alt = directory / f'{stem}-{index}.txt'
        if not alt.exists():
            return alt
    raise OSError('Too many duplicate filenames in the output folder.')


def _save_error(directory: Path, ip: str, name: str, reason: str,
                partial_report: Path | None = None) -> Path:
    prefix = f'ERROR-{name}-{ip}' if name else f'ERROR-{ip}'
    path = _unique_path(directory, _filesystem_token(prefix, 'ERROR')+'.txt')
    header = (f'IT SWITCH TOOLS — BATCH CAPTURE ERROR\n'
              f'Switch IP: {ip}\nSwitch name: {name or "not retrieved"}\n'
              f'Captured: {dt.datetime.now().isoformat(timespec="seconds")}\n'
              f'Error: {reason}\n'
              'Check SSH access, approvals, device privileges, and captured command failures.\n')
    if partial_report and Path(partial_report).is_file():
        # Store error marker FIRST and preserve every byte of the partial report.
        with path.open('w', encoding='utf-8') as destination:
            destination.write(header + '\n===== PARTIAL CLI REPORT =====\n')
            with Path(partial_report).open('r', encoding='utf-8', errors='replace') as source:
                shutil.copyfileobj(source, destination)
        Path(partial_report).unlink(missing_ok=True)
    else:
        path.write_text(header, encoding='utf-8')
    return path


def save_batch_summary(directory: Path, results: list[BatchResult], target_count: int,
                       stopped: bool = False) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    csv_path = directory / 'BATCH_SUMMARY.csv'
    with csv_path.open('w', newline='', encoding='utf-8-sig') as handle:
        writer = csv.writer(handle)
        writer.writerow(['IP', 'Switch name', 'Result', 'Report filename', 'Details'])
        for result in results:
            writer.writerow([result.ip,result.hostname,result.status,result.filename,result.reason])
    success = sum(1 for r in results if r.status=='OK')
    failed = sum(1 for r in results if r.status=='ERROR')
    summary = directory / 'BATCH_SUMMARY.txt'
    lines = [f'IT SWITCH TOOLS — BATCH CAPTURE SUMMARY',
             f'Created: {dt.datetime.now().isoformat(timespec="seconds")}',
             f'IP addresses in batch: {target_count}',
             f'Completed: {len(results)}', f'Success: {success}', f'Errors: {failed}',
             f'Stopped before finishing: {"YES" if stopped else "NO"}',
             '', 'Switch reports:']
    lines += [f'[{r.status}] {r.ip} | {r.hostname or "UNKNOWN"} | {r.filename} | {r.reason}' for r in results]
    device_index=directory/'BATCH_DEVICE_INDEX.csv'
    if device_index.is_file():
        try:
            with device_index.open(encoding='utf-8-sig',newline='') as indexed:
                devices=list(csv.DictReader(indexed))
            header=['DEVICE NAME / IP / MAC / PORT-CHANNEL INDEX — ALL CAPTURED SWITCHES',
                    'Names are MAC matches from the user-selected device list; IP evidence may come from that file.',
                    'DEVICE NAME | IP | MAC | PORT-CHANNEL | FIRST DISPLAY MEMBER | SWITCH IP | VLAN']
            for row in devices:
                header.append(' | '.join((row.get('Device Name',''),row.get('Device IP (Observed or Listed)',''),
                      row.get('MAC Address',''),row.get('Port-Channel',''),row.get('First Display Member',''),row.get('Switch IP',''),row.get('VLAN',''))))
            if not devices:header.append('(No matched device records)')
            lines=header+['','='*70,'']+lines
        except (OSError,csv.Error,UnicodeError):
            lines=['DEVICE INDEX UNAVAILABLE — see individual switch reports.','']+lines
    summary.write_text('\n'.join(lines)+'\n',encoding='utf-8')
    return summary, csv_path


def run_batch(targets: list[str], directory: Path,
              capture_one: Callable[[str, Callable[[int,int,str],None]], tuple[Path,dict[str,str]]],
              stop_event: threading.Event | None = None,
              progress: Callable[[str,int,int,str],None] | None = None,
              secrets: tuple[str, ...] = ()) -> list[BatchResult]:
    """Process switches sequentially, with persistent reports for all failures.

    capture_one can raise (SSH error), or return (original single-capture report, CLI outputs).
    The caller provides secure SSH sessions; this engine holds no credentials.
    """
    if not targets:
        raise ValueError('No target IPs.')
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    records: list[BatchResult] = []
    def notify(event: str, n: int, total: int, message: str):
        if progress:
            progress(event, n, total, message)
    stop_event = stop_event or threading.Event()
    for index, ip in enumerate(targets,1):
        if stop_event.is_set():
            break
        notify('start',index,len(targets),ip)
        partial_report = None
        name = ''
        try:
            def command_progress(i, n, command):
                notify('command',index,len(targets),f'{ip}  command {i}/{n}: {command}')
            partial_report, outputs = capture_one(ip, command_progress)
            name = find_switch_hostname(outputs)
            success, details = classify_capture(outputs)
            if success:
                # Never replace an existing report in a user-selected folder.
                target = _unique_path(directory, _filesystem_token(f'{name or "UNKNOWN"}-{ip}', 'UNKNOWN')+'.txt')
                shutil.move(str(partial_report),str(target))
                result=BatchResult(ip, name, 'OK', target.name, details)
                if '__batch_channel_rows_json__' in outputs:
                    try:
                        new_rows=json.loads(outputs['__batch_channel_rows_json__'])
                        if not isinstance(new_rows,list):raise ValueError('Inventory must be a list')
                        clean_rows=[dict(row,switch_name=name or 'UNKNOWN') for row in new_rows if isinstance(row,dict)]
                        from batch_channel_mapping_v707 import rows_to_csv
                        # Per-switch CSV plus append-only fleet CSV, both contain actual mapping rows.
                        # Never rewrite the whole fleet file after each switch.
                        from device_inventory_v710 import device_index_text, device_index_csv
                        # Named-device list is the FIRST section of each saved switch report.
                        existing=target.read_text(encoding='utf-8',errors='replace')
                        target.write_text(device_index_text(clean_rows,name or ip)+'\n'+existing,encoding='utf-8')
                        # Per-switch device index is also available as a standalone CSV.
                        target.with_name(target.stem+'-DEVICES.csv').write_text(device_index_csv(clean_rows),encoding='utf-8-sig')
                        device_fleet=directory/'BATCH_DEVICE_INDEX.csv'
                        device_csv=device_index_csv(clean_rows)
                        if device_fleet.exists():device_csv=device_csv.partition('\n')[2]
                        with device_fleet.open('a' if device_fleet.exists() else 'w',encoding='utf-8' if device_fleet.exists() else 'utf-8-sig',newline='') as index_out:
                            index_out.write(device_csv)
                        target.with_name(target.stem+'-MAC-IP-PORTS.csv').write_text(
                            rows_to_csv(clean_rows,grouped=True),encoding='utf-8-sig')
                        fleet=directory/'BATCH_MAC_IP_PORT_MAP.csv'
                        incoming=rows_to_csv(clean_rows,grouped=True)
                        if fleet.exists():
                            incoming=incoming.partition('\n')[2]  # drop duplicate header
                        if incoming:
                            with fleet.open('a' if fleet.exists() else 'w',encoding='utf-8' if fleet.exists() else 'utf-8-sig',newline='') as stream:
                                stream.write(incoming)
                    except (OSError, ValueError, TypeError) as exc:
                        # Report remains successful; explicitly notify user of optional CSV failure.
                        result.reason += '; IP/MAC CSV EXPORT FAILED: '+type(exc).__name__
            else:
                saved = _save_error(directory,ip,name,details,partial_report)
                result=BatchResult(ip,name,'ERROR',saved.name,details)
        except Exception as exc:
            # API exceptions must not leak the SSH password/enable secret into reports.
            details=f'{type(exc).__name__}: {str(exc)[:300]}'
            for secret in secrets:
                if secret and len(secret)>2:
                    details=details.replace(secret,'[REDACTED]')
            details=re.sub(r'[\x00-\x1f\x7f]',' ',details)
            saved = _save_error(directory,ip,name,details,partial_report)
            result=BatchResult(ip,name,'ERROR',saved.name,details)
        records.append(result)
        save_batch_summary(directory, records, len(targets), stopped=stop_event.is_set())
        notify('result',index,len(targets),f'{result.status}: {ip} → {result.filename} — {result.reason}')
    save_batch_summary(directory, records, len(targets), stopped=stop_event.is_set())
    notify('done',len(records),len(targets),f'Completed {len(records)}/{len(targets)}; {sum(r.status=="OK" for r in records)} OK, {sum(r.status=="ERROR" for r in records)} ERROR.')
    return records
