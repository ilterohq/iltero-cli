# Contributing to Iltero CLI

## Code of conduct

By participating you agree to [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Prerequisites

| Tool | Purpose |
| --- | --- |
| Python 3.11 or newer | The CLI supports Python 3.11 and later. |
| [PDM](https://pdm-project.org) | Installs the project and runs every check. |
| `git` | Clones the repository. The CLI also calls `git` at run time. |

## Set up

```bash
git clone https://github.com/YOUR-USERNAME/iltero-cli.git    # your fork
cd iltero-cli
git remote add upstream https://github.com/ilterohq/iltero-cli.git
pdm install -G dev --no-isolation
pdm run check
```

`-G dev` installs the test and lint tools. `--no-isolation` builds the project with the hash-pinned build tools from
the lock file, as CI does.

A source checkout has no OPA evaluator, so `pdm run iltero doctor` exits `4`. To run checks against a real evaluator,
set `ILTERO_OPA_PATH` to a copy of the pinned OPA release, as
[Installation](docs/01-installation.md#supply-your-own-evaluator) describes.

## Checks

`pdm run check` runs every check below, in order. CI runs the same commands.

| Command | What it checks |
| --- | --- |
| `pdm run lint` | Ruff lint over the code, tests and scripts. |
| `pdm run format` | Ruff confirms the code is formatted. It changes nothing. |
| `pdm run typecheck` | Mypy in strict mode, for Linux, Windows and macOS. |
| `pdm run test` | Pytest. No test uses the network, the keyring or your home directory. |
| `pdm run gate` | The public-surface gate, which fails on files or text that must not be published. |

CI runs the same checks, plus a Markdown lint, a dependency audit and a secret scan.

To run most checks before each commit, install `pre-commit` (for example with `pipx install pre-commit`) and run
`pre-commit install`.

## Making a change

1. Branch from `main`: `feature/…`, `fix/…`, `docs/…`, `refactor/…` or `test/…`.
2. Write the test with the code. Every rule in the code has a named test.
3. Update the documentation in the same change. A change to a command, an option, a configuration key, an environment
   variable or an exit code updates [`docs/03-commands.md`](docs/03-commands.md). A change to installation or to the
   first-run workflow updates the relevant page under [`docs/`](docs/README.md).
4. Run `pdm run check`. It must pass in full.
5. Sign off every commit and open a pull request against `main`.

Commit messages follow `<type>: <subject>`, with `feat`, `fix`, `docs`, `refactor`, `test` or `chore`, and say what
changed and why. A pull request states what was added, removed or fixed in a sentence or two.

## Developer Certificate of Origin

Contributions are accepted under the [DCO](https://developercertificate.org/). Sign off each commit with
`git commit -s`, which adds `Signed-off-by: Your Name <you@example.com>` from your git identity.

## What is not accepted

- Changes without tests or without their documentation.
- Code that runs `terraform`, or reads a credential outside the package that talks to Iltero Platform.
- Design notes, decision records or business material in the tree.
- Breaking changes without prior discussion in an issue.

## Getting help

- Questions: GitHub Discussions
- Bugs: GitHub Issues
- Security: see [SECURITY.md](SECURITY.md). Never open a public issue for a vulnerability.
