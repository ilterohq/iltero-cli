# Iltero CLI

Checks infrastructure changes against assertions and writes a record anyone can verify.

[![PyPI version](https://img.shields.io/pypi/v/iltero-cli)](https://pypi.org/project/iltero-cli/)
[![Python versions](https://img.shields.io/pypi/pyversions/iltero-cli)](https://pypi.org/project/iltero-cli/)
[![License](https://img.shields.io/pypi/l/iltero-cli)](https://github.com/ilterohq/iltero-cli/blob/main/LICENSE)

Iltero reads the files your pipeline's tools already write, such as a Terraform plan or a Checkov or Trivy report,
and checks them against your assertions. An assertion is a rule about infrastructure, written in YAML. Iltero then
writes a Change Assurance Record (CAR): what was checked, against which files, with which result. A CAR is
self-contained. Anyone can later confirm that its files are the ones that were checked, and evaluate its assertions
again from the record alone.

A CAR records technical and process assurance facts. It does not, by itself, establish certification or compliance
with a regulatory framework.

Iltero never runs Terraform. In a project linked to Iltero Platform, the plan stage can run the pinned Checkov and
Trivy on a Terraform plan, and the pinned Grype and Trivy on a container image. Install them with
`iltero scanners install`. Otherwise the only programs it starts are `git` and its pinned Open
Policy Agent (OPA) evaluator. In a project that is not linked, every command except `iltero scanners install` and
`iltero storage fetch` runs offline, with no account and no credentials.

## Install

```bash
pip install iltero-cli
iltero doctor
```

Iltero requires Python 3.11 or newer on Linux, macOS or Windows. See
[Installation](https://docs.iltero.com/cli/guides/install).

## Example

```bash
iltero init --assertions assertions --environment production --git-ref branch:main

terraform plan -out tfplan && terraform show -json tfplan > tfplan.json
iltero iac check --stage plan --plan tfplan.json --saved-plan tfplan --out assurance

terraform apply -json tfplan > apply.ndjson && terraform show -json > state.json
iltero iac check --stage post_deploy --plan tfplan.json --saved-plan tfplan \
  --apply-log apply.ndjson --state state.json --out assurance

iltero record build --out assurance
iltero record verify assurance/units/root/car-*/
```

## Documentation

- [Installation](https://docs.iltero.com/cli/guides/install)
- [Quick start](https://docs.iltero.com/cli/quick-start)
- [Commands](https://docs.iltero.com/cli/reference/command-index)

## Contributing and security

See [`CONTRIBUTING.md`](CONTRIBUTING.md). To report a vulnerability, see [`SECURITY.md`](SECURITY.md).

## License

Apache-2.0.
