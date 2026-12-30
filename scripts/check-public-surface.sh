#!/usr/bin/env bash
# Pre-publication gate: this repository is public, so every tracked byte is
# published. The gate fails when a file that must stay internal is tracked,
# when tracked text carries a credential shape, a personal path, an account
# id or a reference to internal material, or when a built distribution would
# ship any of those.
#
# The rules written here are generic. The words that would themselves reveal
# internal material — names of private repositories, directories, documents
# and data — are the private patterns: one extended regular expression per
# line, read from $PUBLIC_SURFACE_PRIVATE_PATTERNS or from the gitignored file
# scripts/public-surface-private-patterns.txt, and applied to every tracked
# path, every tracked file's content and every distribution listing. In CI
# they come from a repository secret; a run in CI without them fails unless
# PUBLIC_SURFACE_PRIVATE_PATTERNS_OPTIONAL=1 (a fork's pull request, which
# cannot read secrets).
#
# Usage: scripts/check-public-surface.sh [dist-dir]
#   With a dist directory, the sdist and pure-Python wheel listings are checked too.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
failures=0

fail() {
  echo "gate: $*" >&2
  failures=$((failures + 1))
}

tracked() {
  git ls-files -z
}

# 0. Private patterns.
private_file="scripts/public-surface-private-patterns.txt"
private_patterns=()
if [[ -n "${PUBLIC_SURFACE_PRIVATE_PATTERNS:-}" ]]; then
  source_name="\$PUBLIC_SURFACE_PRIVATE_PATTERNS"
  private_text="$PUBLIC_SURFACE_PRIVATE_PATTERNS"
elif [[ -f "$private_file" ]]; then
  source_name="$private_file"
  private_text=$(cat "$private_file")
else
  source_name=""
  private_text=""
fi
while IFS= read -r line; do
  [[ -z "$line" || "$line" == \#* ]] && continue
  private_patterns+=("$line")
done <<<"$private_text"
if (( ${#private_patterns[@]} == 0 )); then
  if [[ -n "${GITHUB_ACTIONS:-}" && "${PUBLIC_SURFACE_PRIVATE_PATTERNS_OPTIONAL:-}" != 1 ]]; then
    fail "no private patterns: set the PUBLIC_SURFACE_PRIVATE_PATTERNS secret"
  else
    echo "gate: no private patterns loaded; generic rules only" >&2
  fi
else
  echo "gate: ${#private_patterns[@]} private pattern(s) from $source_name" >&2
fi

# 1. Every tracked path must be one the repository is allowed to publish, and
#    no tracked path may be the private pattern file, a credential file, a
#    private-pattern match, or a policy file outside the test fixtures. A
#    refused path is printed, because the change already shows it.
allowed_paths='^(iltero/(core|config|assurance|cloud|commands)/|iltero/(__init__|cli|version)\.py$|tests/|docs/|scripts/|\.github/|contract/routes\.json$|hatch_build\.py$|pyproject\.toml$|pdm\.lock$|README\.md$|CHANGELOG\.md$|CONTRIBUTING\.md$|CODE_OF_CONDUCT\.md$|SECURITY\.md$|LICENSE$|\.gitignore$|\.gitattributes$|\.gitleaksignore$|\.markdownlint-cli2\.jsonc$|\.pre-commit-config\.yaml$)'
credential_files='(^|/)(\.env[^/]*|[^/]*\.(pem|key|p12|pfx)|id_(rsa|ed25519|ecdsa)[^/]*)$'
# Instructions written for coding agents are internal to how the project is worked on, never published.
agent_files='(^|/)(CLAUDE|AGENTS)\.md$'
while IFS= read -r -d '' path; do
  if ! [[ "$path" =~ $allowed_paths ]]; then
    fail "tracked path is not on the allowlist: $path"
  fi
  if [[ "$path" == "$private_file" ]]; then
    fail "the private pattern file is tracked: $path"
  fi
  if [[ "$path" =~ $credential_files ]]; then
    fail "credential file is tracked: $path"
  fi
  if [[ "$path" =~ $agent_files ]]; then
    fail "agent instruction file is tracked: $path"
  fi
  for ((i = 0; i < ${#private_patterns[@]}; i++)); do
    if [[ "$path" =~ ${private_patterns[$i]} ]]; then fail "tracked path matches private pattern $((i + 1)): $path"; fi
  done
  # A policy file outside the test fixtures is a hand-maintained policy library.
  if [[ "$path" == *.rego && "$path" != tests/fixtures/* ]]; then
    fail "tracked Rego outside tests/fixtures/: $path"
  fi
done < <(tracked)

# 2. No tracked binary images or oversized files (the vendored evaluator is never tracked).
while IFS= read -r -d '' path; do
  [[ -f "$path" ]] || continue
  size=$(wc -c < "$path")
  if (( size > 1048576 )) && [[ "$path" != tests/fixtures/* ]]; then
    fail "tracked file larger than 1 MiB: $path"
  fi
  # Captured tool output is text; an executable image is never a fixture.
  magic=$(head -c 4 "$path" | od -An -tx1 | tr -d ' \n')
  case "$magic" in
    7f454c46|4d5a????|feedface|feedfacf|cffaedfe|cefaedfe) fail "tracked executable image: $path" ;;
  esac
done < <(tracked)

# 3. Forbidden content in tracked text: credential shapes, personal paths,
#    cloud account ids, a local service address, references to internal documents
#    (section signs), and the private patterns. A matched token listed in the
#    allowlist file is exempt from the generic rules only, and every
#    allowlisted token must occur in a tracked file under iltero/ or tests/ (a
#    documented constant), so the allowlist cannot carry anything on its own.
allowlist_file="scripts/public-surface-allowlist.txt"
generic_patterns=(
  '/Users/[^/[:space:]"'"'"']+'
  '/home/[^/[:space:]"'"'"']+'
  'C:\\Users\\[^\\[:space:]"'"'"']+'
  '\b[0-9]{12}\b'
  'arn:aws[a-z-]*:'
  'AKIA[0-9A-Z]{16}'
  'ASIA[0-9A-Z]{16}'
  'gh[pousr]_[A-Za-z0-9]{20,}'
  'ilt_[a-z][A-Za-z0-9_-]{8,}'
  '-----BEGIN [A-Z ]*PRIVATE KEY-----'
  'eyJ[A-Za-z0-9_-]{10,}\.eyJ'
  'localhost:[0-9]{4,5}'
  '§'
)
# The files that keep internal material out of the tree may name it.
private_exempt='^(\.gitignore|\.markdownlint-cli2\.jsonc|pyproject\.toml)$'
allowlisted() {  # $1 = matched token
  [[ -f "$allowlist_file" ]] && grep -qxF -- "$1" "$allowlist_file"
}
# Every match of a pattern in a file. A zip archive (a saved plan, for example) is also read member by member, so text
# inside it is checked; its member names are checked too. The section sign marks a reference to an internal document,
# a text convention, so it is sought only in text: compressed bytes and binary members can hold its two bytes by
# chance. Every other pattern is sought in all the archive's bytes and in every member, text or not. An archive the
# gate cannot test, or cannot read because unzip is missing, is refused, never passed unread.
# Each match is one line of three tab-separated fields: the line number, where in an archive it was found (empty for
# a plain file), and the matched text.
tab=$'\t'
matches() {  # $1 = path, $2 = pattern
  local text_only=no
  [[ "$2" == '§' ]] && text_only=yes
  if [[ "$(head -c 4 "$1" | od -An -tx1 | tr -d ' \n')" != 504b0304 ]]; then
    grep -noE -- "$2" "$1" 2>/dev/null | sed "s/^\([0-9]*\):/\1${tab}${tab}/" || true
    return
  fi
  if ! command -v unzip >/dev/null 2>&1; then
    printf '0\t%s\t\n' "unzip is not installed, so this zip archive cannot be checked"
    return
  fi
  local members
  if ! unzip -tq "$1" >/dev/null 2>&1 || ! members=$(unzip -Z1 "$1" 2>/dev/null); then
    printf '0\t%s\t\n' "unreadable zip archive"
    return
  fi
  if [[ "$text_only" == no ]]; then
    LC_ALL=C grep -aoE -- "$2" "$1" 2>/dev/null | sed "s/^/0${tab}archive bytes${tab}/" || true
  fi
  printf '%s\n' "$members" | grep -noE -- "$2" 2>/dev/null | sed "s/^\([0-9]*\):/0${tab}member name \1${tab}/" || true
  local content flags=-anoE
  [[ "$text_only" == yes ]] && flags=-InoE
  content=$(mktemp)
  # A member is named by its position in the archive's list, never by its name, which may hold a private word.
  local member position=0 hit
  while IFS= read -r member; do
    position=$((position + 1))
    [[ -z "$member" ]] && continue
    # unzip takes a member name as a wildcard pattern, so its wildcard characters are escaped.
    if ! unzip -p "$1" "$(printf '%s' "$member" | sed 's/[][*?\\]/\\&/g')" > "$content" 2>/dev/null; then
      printf '0\t%s\t\n' "member $position cannot be read"
      continue
    fi
    while IFS= read -r hit; do
      printf '%s\t%s\t%s\n' "${hit%%:*}" "member $position" "${hit#*:}"
    done < <(LC_ALL=C grep "$flags" -- "$2" "$content" 2>/dev/null || true)
  done <<< "$members"
  rm -f "$content"
}
# A failure names the file, the line and the rule. It never shows the matched text, because a match can be a
# credential. It names a private pattern only by its number. A refusal that is not a match, such as an archive the
# gate cannot read, has no matched text and is never exempt through the allowlist.
check_content() {  # $1 = path, $2 = pattern, $3 = exempt-through-allowlist (yes|no), $4 = the rule's name in a failure
  local hit line rest where token
  while IFS= read -r hit; do
    [[ -z "$hit" ]] && continue
    line="${hit%%"$tab"*}"
    rest="${hit#*"$tab"}"
    where="${rest%%"$tab"*}"
    token="${rest#*"$tab"}"
    if [[ "$3" == yes && -n "$token" ]] && allowlisted "$token"; then continue; fi
    fail "forbidden content in $1: line $line${where:+ ($where)}: $4"
  done < <(matches "$1" "$2")
}
while IFS= read -r -d '' path; do
  [[ -f "$path" ]] || continue
  [[ "$path" == scripts/check-public-surface.sh || "$path" == "$allowlist_file" ]] && continue
  case "$path" in *.png|*.jpg|*.gif|*.ico|*.woff*) continue ;; esac
  for pattern in "${generic_patterns[@]}"; do check_content "$path" "$pattern" yes "pattern $pattern"; done
  if ! [[ "$path" =~ $private_exempt ]]; then
    for ((i = 0; i < ${#private_patterns[@]}; i++)); do
      check_content "$path" "${private_patterns[$i]}" no "private pattern $((i + 1))"
    done
  fi
done < <(tracked)
if [[ -f "$allowlist_file" ]]; then
  while IFS= read -r token; do
    [[ -z "$token" || "$token" == \#* ]] && continue
    if ! git grep -qF -- "$token" -- iltero tests; then
      fail "allowlisted token is not a constant in iltero/ or tests/: ${token:0:80}"
    fi
  done < "$allowlist_file"
fi

# 4. Fixtures must be listed in the manifest with their source.
if [[ -d tests/fixtures ]]; then
  manifest="tests/fixtures/MANIFEST.json"
  [[ -f "$manifest" ]] || fail "tests/fixtures exists without $manifest"
  while IFS= read -r -d '' path; do
    [[ "$path" == "$manifest" ]] && continue
    if [[ -f "$manifest" ]] && ! grep -qF -- "\"${path#tests/fixtures/}\"" "$manifest"; then
      fail "fixture not listed in $manifest: $path"
    fi
  done < <(git ls-files -z tests/fixtures)
fi

# 5. What the CLI writes never carries a compliance-framework mapping: no
#    golden output file has a key that names one.
if [[ -d tests/golden ]]; then
  framework_keys='"(framework[a-z_]*|control_id|controls)"[[:space:]]*:'
  while IFS= read -r -d '' path; do
    if grep -qE -- "$framework_keys" "$path"; then fail "golden file carries a framework key: $path"; fi
  done < <(git ls-files -z tests/golden)
fi

# 6. No committed document links to a gitignored location or outside the tree.
while IFS= read -r -d '' path; do
  [[ "$path" == *.md ]] || continue
  while IFS= read -r target; do
    [[ -z "$target" ]] && continue
    case "$target" in http://*|https://*|mailto:*|\#*) continue ;; esac
    resolved=$(python3 -c 'import os, sys; print(os.path.normpath(os.path.join(sys.argv[1], sys.argv[2])))' "$(dirname "$path")" "${target%%#*}")
    if [[ "$resolved" == ../* ]] || git check-ignore -q "$resolved"; then
      fail "$path links to an internal location: $target"
    fi
  done < <(grep -oE '\]\([^)]+\)' "$path" | sed -E 's/^\]\(//; s/\)$//' || true)
done < <(tracked)

# 7. A built distribution must not carry anything the tree may not: a path
#    that is not on the allowlist, is gitignored, or matches a private pattern.
if [[ $# -ge 1 && -d "$1" ]]; then
  for archive in "$1"/*.tar.gz; do
    [[ -f "$archive" ]] || continue
    while IFS= read -r member; do
      rel="${member#*/}"
      [[ -z "$rel" || "$rel" == */ ]] && continue
      case "$rel" in PKG-INFO|iltero/_vendor/*) [[ "$rel" == PKG-INFO ]] && continue ;; esac
      if ! [[ "$rel" =~ $allowed_paths ]] || [[ "$rel" == tests/* || "$rel" == scripts/* ]]; then
        fail "$(basename "$archive") contains $rel"
        continue
      fi
      if git check-ignore -q "$rel"; then fail "$(basename "$archive") contains gitignored $rel"; fi
      for ((i = 0; i < ${#private_patterns[@]}; i++)); do
        if [[ "$rel" =~ ${private_patterns[$i]} ]]; then
          fail "$(basename "$archive") contains a match for private pattern $((i + 1)): $rel"
        fi
      done
    done < <(tar tzf "$archive")
  done
  for wheel in "$1"/*-none-any.whl; do
    [[ -f "$wheel" ]] || continue
    if unzip -l "$wheel" | grep -q _vendor; then fail "$wheel contains a vendored binary"; fi
  done
fi

if (( failures > 0 )); then
  echo "gate: $failures problem(s)" >&2
  exit 1
fi
echo "gate: ok"
