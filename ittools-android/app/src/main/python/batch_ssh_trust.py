"""Opt-in, fully logged background approvals for batch-only SSH trust decisions.

Default policy DENIES unknown SSH fingerprints and obsolete key exchange.
Only a deliberate per-run user opt-in permits first-time trust-on-first-use.
Auto-trust NEVER bypasses known key mismatch / changed-key protection.
"""
from __future__ import annotations
import csv
import datetime as dt
from pathlib import Path
import re
from typing import Callable

class UnattendedTrustPolicy:
    def __init__(self, reports_dir: Path, trust_new_keys: bool = False,
                 allow_legacy_kex: bool = False, report: Callable[[str],None] | None = None):
        self.reports_dir=Path(reports_dir)
        self.trust_new_keys=bool(trust_new_keys)
        self.allow_legacy_kex=bool(allow_legacy_kex)
        self.report=report
        self.audit_file=self.reports_dir/'SSH_AUTO_APPROVALS.csv'

    def _record(self, kind: str, host: str, detail: str) -> None:
        # Fail closed if an approval cannot be audited. Never writes credentials.
        if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,253}',host):
            raise ValueError('Invalid host for SSH audit')
        value=str(detail).replace('\r',' ').replace('\n',' | ')[:250]
        self.reports_dir.mkdir(parents=True,exist_ok=True)
        exists=self.audit_file.is_file()
        with self.audit_file.open('a',newline='',encoding='utf-8-sig' if not exists else 'utf-8') as f:
            writer=csv.writer(f)
            if not exists:writer.writerow(('Timestamp UTC','Approval type','Switch','SSH algorithm / fingerprint'))
            writer.writerow((dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'),kind,host,value))
        if self.report:
            self.report(f'SSH SECURITY: {kind}: {host} — {value}')

    def approve_new_host(self,host: str,fingerprint: str) -> bool:
        if not self.trust_new_keys:return False
        if not re.search(r'(?m)(?<!\w)SHA256:[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/])',str(fingerprint)):
            raise ValueError('No valid SHA256 SSH host fingerprint; automatic approval refused.')
        self._record('FIRST-SEEN HOST KEY (UNVERIFIED)',host,fingerprint)
        return True

    def approve_legacy(self,host: str,algorithm: str) -> bool:
        if not self.allow_legacy_kex:return False
        if algorithm != 'diffie-hellman-group1-sha1':
            raise ValueError('Unexpected legacy SSH algorithm')
        self._record('WEAK SSH KEX GROUP1 (UNVERIFIED)',host,algorithm)
        return True
