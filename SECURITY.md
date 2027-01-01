# Security Policy

## Reporting a vulnerability

Please do not report security vulnerabilities through public GitHub issues.
Email <security@iltero.com> with the affected version, the steps to reproduce
and the impact you see. We acknowledge reports within 48 hours, keep you
informed while we work on a fix, aim to resolve critical issues within 90
days, and credit you publicly if you wish.

## Supported versions

Only the latest final release receives security updates while the project is
pre-1.0.

## How the CLI is built to be safe

- **Offline unless linked.** Every command runs with no network, no token and no keyring, except `iltero run close`,
  `iltero image statement`, `iltero keys fetch`, `iltero scanners install`, `iltero storage fetch` and a check in a
  project linked to Iltero Platform. No option accepts a token. The CLI masks credentials in every log and error
  message.
- **Pinned, digest-checked programs.** The Open Policy Agent evaluator ships inside the platform wheel. The scanners
  that `iltero scanners install` downloads are pinned. The CLI checks each program against its SHA-256 digest
  and refuses one that does not match.
- **Few programs, limited.** The CLI starts only the evaluator, `git` and the pinned scanners (Trivy, Grype and
  Checkov). Each runs with a minimal environment, a time limit and output caps.
- **Private files.** State and cache live under the user's profile with owner-only permissions. Archive extraction is
  capped, and refuses links and path escapes.
- **Verifiable releases.** Releases carry build attestations. `gh attestation verify <wheel> --repo ilterohq/iltero-cli`
  checks a downloaded wheel.

`--debug` prints more diagnostics to stderr; they pass through the same
redaction as every other message, but review a debug log before sharing it.

## Security updates

Announced through GitHub Security Advisories and the release notes.
