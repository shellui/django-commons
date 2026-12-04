"""The CI gitleaks step rejects an archive whose SHA-256 is not the committed digest."""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github' / 'workflows' / 'ci.yml'
SCRIPT = ROOT / 'scripts' / 'check_gitleaks_archive.sh'


def test_gitleaks_step_fails_when_archive_hash_does_not_match(tmp_path):
    step = WORKFLOW.read_text().split('Secret scan (gitleaks)', 1)[1].split('build:', 1)[0]
    digest = re.search(r'^\s*expected=([0-9a-f]{64})\s*$', step, re.M)
    assert digest
    assert step.index('check_gitleaks_archive.sh') < step.index('tar ')
    archive = tmp_path / 'gitleaks.tar.gz'
    archive.write_bytes(b'not-the-gitleaks-archive')
    rejected = subprocess.run(
        ['bash', str(SCRIPT), str(archive), digest.group(1)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert rejected.returncode != 0
    assert 'does not match' in rejected.stderr

    good = tmp_path / 'good.tar.gz'
    payload = b'archive-bytes'
    good.write_bytes(payload)
    accepted = subprocess.run(
        ['bash', str(SCRIPT), str(good), hashlib.sha256(payload).hexdigest()],
        check=False,
        capture_output=True,
        text=True,
    )
    assert accepted.returncode == 0
