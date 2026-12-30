#!/usr/bin/env bash
# Install one built wheel into a fresh environment and prove `iltero doctor`
# gives the expected answer. This is the check that a published wheel works.
#
# Usage: RUNNER_TEMP=DIR scripts/install-smoke.sh DIST_DIR WHEEL_TAG EXPECT_READY(true|false)
# RUNNER_TEMP (set by GitHub Actions) is a scratch directory outside the checkout.
set -euo pipefail

dist="${1:?dist directory}"
tag="${2:?wheel tag fragment, e.g. manylinux_2_17_x86_64 or none-any}"
expect_ready="${3:?true|false}"
: "${RUNNER_TEMP:?scratch directory}"

dist=$(cd "$dist" && pwd)
# Found before the script changes directory: CI calls it by a relative path.
checkout=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
venv="$RUNNER_TEMP/smoke-venv"
rm -rf "$venv"
python -m venv "$venv"
if [[ -x "$venv/bin/python" ]]; then bin="$venv/bin"; exe=""; else bin="$venv/Scripts"; exe=".exe"; fi
py="$bin/python$exe"

# The test tools (pip itself included) go in first, pinned by hash, as wheels only.
# A runtime package they share is then already present with its checked hash.
"$py" -m pip install --quiet --require-hashes --no-deps --only-binary :all: -r "$dist/requirements-smoke.txt"
"$py" -m pip install --quiet --require-hashes --only-binary :all: -r "$dist/requirements-prod.txt"
wheels=("$dist"/iltero_cli-*"$tag"*.whl)
[[ -f "${wheels[0]}" ]] || { echo "no wheel for $tag under $dist" >&2; exit 1; }
"$py" -m pip install --quiet --no-deps "${wheels[0]}"
"$py" -m pip check

# Run from a neutral directory through the installed entry point: from the
# checkout, the source tree would shadow the installed package.
cd "$RUNNER_TEMP"
"$bin/iltero$exe" --version
code=0
"$bin/iltero$exe" doctor --format json > "$RUNNER_TEMP/doctor.json" || code=$?
"$bin/iltero$exe" doctor || true

"$py" - "$RUNNER_TEMP/doctor.json" "$code" "$expect_ready" <<'PY'
import json
import sys

from iltero_schemas.opa import OPA_RELEASE_PIN

report = json.load(open(sys.argv[1]))
code = int(sys.argv[2])
expect_ready = sys.argv[3] == "true"
evaluator = report["evaluator"]
if expect_ready:
    assert report["ready"] and code == 0, (code, evaluator["problem"])
    assert evaluator["source"] == "vendored", evaluator
    assert evaluator["reported_version"] == OPA_RELEASE_PIN.version, evaluator
    assert evaluator["sha256"] == evaluator["pinned_sha256"] == OPA_RELEASE_PIN.binaries[evaluator["platform"]].sha256
    assert sys.prefix in evaluator["path"] or "site-packages" in evaluator["path"], evaluator["path"]
else:
    assert not report["ready"] and code == 4, (code, evaluator["problem"])
    assert "ILTERO_OPA_PATH" in (evaluator["problem"] or "")
print("smoke: ok")
PY

# With a vendored evaluator, run the evaluator-backed tests against the
# installed wheel on this platform: the sandbox, the allowlist, the bundle
# build and the conformance vectors. The checkout supplies only the tests;
# importlib mode keeps its source tree off sys.path so the wheel is what runs.
if [[ "$expect_ready" == "true" ]]; then
  "$py" -m pytest "$checkout/tests/smoke" --rootdir="$checkout" --import-mode=importlib \
    -q -o addopts= --timeout=600 -p no:cacheprovider
fi
