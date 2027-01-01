# Installation

The Iltero CLI is a Python package. It runs on Linux, macOS and Windows with Python 3.11 or newer.

The CLI evaluates rules with the Open Policy Agent (OPA) evaluator. It uses one exact build of OPA, the pinned
evaluator. The CLI knows the SHA-256 digest (a value computed from the file's content) of that build and refuses to run
any file with a different digest.

## Install from PyPI

```bash
pip install iltero-cli
```

`pip install 'iltero-cli[aws]'` also installs the AWS client that `iac check --store`, `image check --store` and
`storage fetch` need.

The CLI depends on `iltero-schemas`, the package that defines the file formats Iltero's tools share. Each release of
the CLI requires one exact version of `iltero-schemas`, and `pip` installs that version with it.

In a project linked to Iltero Platform, the plan stages of `iac check` and `image check` can run pinned scanners
themselves. Install those scanners with [`iltero scanners install`](03-commands.md#iltero-scanners-install), earlier in
the same job.

Iltero is published as one wheel per platform and one pure-Python wheel. A platform wheel contains the pinned
evaluator, so nothing is downloaded at run time. `pip` selects the platform wheel automatically:

| Platform | Wheel tag |
| --- | --- |
| Linux with glibc, x86_64 or aarch64 | `manylinux_2_17` |
| Linux with musl (Alpine), x86_64 or aarch64 | `musllinux_1_2` |
| macOS 13 or newer, Apple silicon or Intel | `macosx_13_0` |
| Windows, x86_64 | `win_amd64` |

On an Intel Mac, `pip` installs version 48 of `cryptography`, the last one published as a ready-made file for Intel
Macs. It has known vulnerabilities in features the CLI does not use, so a dependency scanner may report it.

On any other platform, `pip` installs the pure-Python wheel, which has no evaluator.
[Supply your own evaluator](#supply-your-own-evaluator) on those platforms.

## Install a release candidate

A release candidate is published for testing before the final version. `pip install iltero-cli` installs the latest
final version and never a candidate. To install a candidate, name its exact version:

```bash
pip install iltero-cli==X.Y.ZrcN
```

The [releases page](https://github.com/ilterohq/iltero-cli/releases) marks each candidate as a pre-release. A
candidate's tag is `vX.Y.Z-rc.N`. Its version on PyPI and in its file names is `X.Y.ZrcN`.

## Install from source

Each GitHub release attaches its source archive. Download it from the release page, or with the GitHub CLI:

```bash
gh release download vX.Y.Z --repo ilterohq/iltero-cli --pattern 'iltero_cli-*.tar.gz'
```

[Verify the archive](#verify-a-release) with the same `gh attestation verify` command as a wheel, then install it:

```bash
pip install ./iltero_cli-X.Y.Z.tar.gz
```

`pip` installs the version of `iltero-schemas` that the release requires. A source install has no evaluator.
[Supply your own evaluator](#supply-your-own-evaluator) before you evaluate assertions.

## Verify the installation

```bash
iltero doctor
```

`doctor` reports whether the machine can evaluate assertions:

- whether the evaluator is present, matches the pinned digest, and reports the pinned version
- whether `git` is available
- the installed `iltero-schemas` package and its digest
- how well the platform protects the CLI's private files
- the scratch directory in use

| Exit code | Meaning |
| --- | --- |
| `0` | The machine is ready. |
| `4` | The machine is not ready. For example, the evaluator or `git` is missing. |
| `9` | The evaluator, or a file of `iltero-schemas`, fails its digest check. |

## Supply your own evaluator

Supply the evaluator yourself after a source install, on a platform without a platform wheel, or in a network that
keeps its own copy of OPA.

1. Run `iltero doctor --format json`. Note the pinned release (`evaluator.pinned_release`) and the digest your
   platform needs (`evaluator.pinned_sha256`).
2. Download that OPA release for your platform from the OPA project.
3. Rename the file to `opa` (`opa.exe` on Windows) and make it executable.
4. Set `ILTERO_OPA_PATH` to the file's absolute path.

The CLI checks the file's digest before every run.

| Problem | `doctor` exits | Other commands exit |
| --- | --- | --- |
| The path is relative or missing, or the file is not named `opa` (`opa.exe`) | `4` | `5` |
| The file's digest is not the pinned digest | `9` | `9` |

## Verify a release

The release workflow of this repository builds and signs every release wheel and the source archive. To confirm
that a file was built and signed by that workflow, run the GitHub CLI:

```bash
gh attestation verify ./iltero_cli-X.Y.Z-py3-none-manylinux_2_17_x86_64.whl --repo ilterohq/iltero-cli \
  --signer-workflow ilterohq/iltero-cli/.github/workflows/release.yml
```

Each GitHub release also attaches every wheel, the source archive and a software bill of materials (SBOM) in SPDX
format. The SBOM lists the Python packages and the bundled evaluator of an installation on Linux x86_64. It is not
signed for the Intel Mac wheel, which installs an older version of `cryptography`.

## Upgrade

```bash
pip install --upgrade iltero-cli
```

This command installs the latest final version. If a release candidate is installed, the command keeps it until a newer
final version is published. To move to a newer release candidate, [name its exact
version](#install-a-release-candidate).

The pinned evaluator changes only with a new CLI release. The release notes name each change of the pin.
