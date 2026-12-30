#!/usr/bin/env bash
# Look for known vulnerabilities in one list of the packages that pdm.lock pins.
#
# Usage: scripts/audit-dependencies.sh prod|dev|other-systems LIST_FILE [PIP_AUDIT_OPTION...]
# prod holds what a user installs, with the optional AWS client. dev adds the development tools. pip-audit skips a
# package that is locked for another system than the one it runs on, so other-systems holds those packages.
# LIST_FILE is where the script writes the audited list. The exit code is pip-audit's.
set -euo pipefail

name="${1:?prod, dev or other-systems}"
list="${2:?file to write the list to}"
shift 2

accepted=()
case "$name" in
  prod) pdm export --prod -G aws --no-hashes > "$list" ;;
  dev) pdm export -G dev --no-hashes > "$list" ;;
  other-systems)
    # Each package whose condition is false here, without the condition.
    pdm export -G dev -G aws --no-hashes | python -c '
import sys
from packaging.requirements import Requirement
for line in sys.stdin:
    if "==" in line and not line.startswith("#"):
        package = Requirement(line.strip())
        if package.marker is not None and not package.marker.evaluate():
            print(f"{package.name}{package.specifier}")
' > "$list"
    # The known vulnerabilities of cryptography 48.0.1, which only Intel Macs get. They are in PKCS#7 decryption and
    # in certificate chain checks, and the CLI calls neither. A new one is not accepted here, so it fails the audit.
    # Remove these when Intel Macs get a later version or are no longer supported.
    accepted=(--ignore-vuln PYSEC-2026-3552 --ignore-vuln PYSEC-2026-3553 --ignore-vuln PYSEC-2026-3554)
    ;;
  *) echo "unknown list: $name" >&2; exit 2 ;;
esac
grep -q '^[A-Za-z0-9].*==' "$list" || { echo "the $name list holds no package" >&2; exit 2; }

# The locked lines are audited as they are, which is what an installation gets.
exec pip-audit --strict --disable-pip --no-deps ${accepted[@]+"${accepted[@]}"} "$@" -r "$list"
