"""Secret scanning core for AWS Secret Sentinel.

Pure-python, no AWS calls: takes file bytes, returns redacted findings.
Values are never stored or returned in full - every match is redacted
and fingerprinted (sha256, first 8 hex chars) so a human can correlate
a finding with the real secret without the secret leaving the file.
"""
import hashlib
import re
from datetime import datetime, timezone

RULES = [
    ('aws-access-key-id', re.compile(rb'AKIA[0-9A-Z]{16}')),
    ('github-token', re.compile(rb'gh[pousr]_[A-Za-z0-9]{20,}')),
    ('private-key-block', re.compile(rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')),
    ('generic-secret-assignment', re.compile(
        rb'(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*["\']?([A-Za-z0-9/_+\-]{16,})')),
]

# never scan more than this per object - keeps Lambda memory bounded
MAX_BYTES = 5 * 1024 * 1024


def _redact(match: bytes) -> str:
    if len(match) <= 8:
        return '***'
    fp = hashlib.sha256(match).hexdigest()[:8]
    return match[:4].decode('latin1') + '...' + match[-4:].decode('latin1') + ' (sha256:' + fp + ')'


def scan_bytes(data: bytes) -> list:
    """Scan raw bytes; return one dict per finding (redacted)."""
    data = data[:MAX_BYTES]
    now = datetime.now(timezone.utc).isoformat(timespec='seconds')
    findings = []
    for lineno, line in enumerate(data.split(b'\n'), 1):
        for rule, rx in RULES:
            for m in rx.finditer(line):
                value = m.group(2) if rule == 'generic-secret-assignment' else m.group(0)
                findings.append({
                    'rule': rule,
                    'line': lineno,
                    'match_redacted': _redact(value),
                    'scanned_at': now,
                })
    return findings
