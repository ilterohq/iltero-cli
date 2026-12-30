#!/usr/bin/env bash
# Download the pinned Open Policy Agent release assets and verify each one
# against GitHub's release attestation and against the pin the shared
# contract publishes. Fails closed on either check. Never used at run time —
# only by the wheel build.
#
# Usage: OPA_TAG=vX.Y.Z scripts/fetch-opa.sh DEST_DIR
# Needs `gh` with a token and the project environment. OPA_TAG is a second
# copy of the pinned release tag, on purpose: a pin bump in the shared
# contract must be matched by a deliberate edit here, or the build stops.
set -euo pipefail

dest="${1:?destination directory}"
mkdir -p "$dest"

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

# Apache-2.0 text as published with the pinned release; its digest is pinned
# here and re-checked by the wheel build hook and scripts/check_wheels.py.
license_url="https://raw.githubusercontent.com/open-policy-agent/opa/${OPA_TAG:?OPA_TAG must name the pinned release}/LICENSE"
license_sha256="c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08"

pin_lines=$(pdm run python - <<'PY'
from iltero_schemas.opa import OPA_RELEASE_PIN
for key, binary in sorted(OPA_RELEASE_PIN.binaries.items()):
    print(key, binary.asset, binary.sha256)
print("release_tag", OPA_RELEASE_PIN.release_tag, "")
PY
)

release_tag=$(awk '$1 == "release_tag" {print $2}' <<<"$pin_lines")
if [[ "$release_tag" != "$OPA_TAG" ]]; then
  echo "OPA_TAG ($OPA_TAG) differs from the pinned release ($release_tag)" >&2
  exit 1
fi

while read -r key asset expected; do
  [[ "$key" == "release_tag" ]] && continue
  target="$dest/$asset"
  if [[ ! -f "$target" ]]; then
    curl -sSfL --retry 3 -o "$target" \
      "https://github.com/open-policy-agent/opa/releases/download/${release_tag}/${asset}"
  fi
  gh release verify-asset "$release_tag" "$target" --repo open-policy-agent/opa >/dev/null
  actual=$(sha256 "$target")
  if [[ "$actual" != "$expected" ]]; then
    echo "$asset: sha256 $actual does not match the pin $expected" >&2
    exit 1
  fi
  echo "verified $asset ($key)"
done <<<"$pin_lines"

curl -sSfL --retry 3 -o "$dest/OPA-LICENSE" "$license_url"
actual=$(sha256 "$dest/OPA-LICENSE")
if [[ "$actual" != "$license_sha256" ]]; then
  echo "OPA licence text changed (sha256 $actual); review it and update the pinned digest" >&2
  exit 1
fi
printf '%s\n' "$license_sha256" > "$dest/OPA-LICENSE.sha256"
echo "verified OPA-LICENSE"
