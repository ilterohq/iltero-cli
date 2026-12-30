#!/usr/bin/env bash
# Build one wheel per supported platform, each vendoring the verified OPA
# binary for that platform through the build hook.
#
# Usage: scripts/build-platform-wheels.sh ASSETS_DIR DIST_DIR
set -euo pipefail

assets="${1:?assets directory from fetch-opa.sh}"
dist="${2:?dist directory}"

# wheel tag=pin platform key (a plain list: macOS ships bash 3.2)
platforms=(
  manylinux_2_17_x86_64.manylinux2014_x86_64=linux-x86_64
  manylinux_2_17_aarch64.manylinux2014_aarch64=linux-aarch64
  musllinux_1_2_x86_64=linux-x86_64
  musllinux_1_2_aarch64=linux-aarch64
  macosx_13_0_arm64=darwin-aarch64
  macosx_13_0_x86_64=darwin-x86_64
  win_amd64=windows-x86_64
)
license_sha256=$(cat "$assets/OPA-LICENSE.sha256")

pin_lines=$(pdm run python - <<'PY'
from iltero_schemas.opa import OPA_RELEASE_PIN
for key, binary in OPA_RELEASE_PIN.binaries.items():
    print(key, binary.asset, binary.sha256)
PY
)

for pair in "${platforms[@]}"; do
  tag="${pair%%=*}"
  key="${pair#*=}"
  line=$(awk -v k="$key" '$1 == k {print $2, $3}' <<<"$pin_lines")
  [[ -n "$line" ]] || { echo "no pin entry for $key" >&2; exit 1; }
  read -r asset expected <<<"$line"
  echo "building $tag from $asset"
  ILTERO_VENDOR_OPA="$assets/$asset" \
  ILTERO_VENDOR_OPA_SHA256="$expected" \
  ILTERO_VENDOR_OPA_LICENSE="$assets/OPA-LICENSE" \
  ILTERO_VENDOR_OPA_LICENSE_SHA256="$license_sha256" \
  ILTERO_WHEEL_TAG="$tag" \
    pdm build --no-sdist --no-clean --no-isolation -d "$dist"
done
