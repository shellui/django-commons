#!/bin/sh
# Check a gitleaks release archive against the SHA-256 committed in CI.
# Usage: scripts/check_gitleaks_archive.sh ARCHIVE EXPECTED_SHA256
set -eu
archive=${1:?archive}
expected=${2:?expected}
case "$expected" in
  *[!0-9a-f]*)
    echo "gitleaks digest must be 64 hex characters" >&2
    exit 1
    ;;
esac
if [ "${#expected}" -ne 64 ]; then
  echo "gitleaks digest must be 64 hex characters" >&2
  exit 1
fi
actual=$(sha256sum "$archive" | awk '{print $1}')
if [ "$actual" != "$expected" ]; then
  echo "gitleaks archive hash does not match" >&2
  exit 1
fi
