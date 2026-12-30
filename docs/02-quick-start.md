# Quick start

This guide sets up one project, adds one assertion, and runs Iltero in a GitHub Actions workflow that plans and
applies Terraform. The result is a Change Assurance Record (CAR), which you check with `iltero record verify`.

## 1. Install

[Install the CLI](01-installation.md), then confirm that the machine is ready:

```bash
pip install iltero-cli
iltero doctor
```

`iltero doctor` exits `0` when the machine is ready.

## 2. Write the project configuration

At the root of your repository, or in the stack's folder when the repository holds several stacks, run:

```bash
iltero init --assertions assertions \
  --environment production --git-ref branch:main \
  --expect-post-verify
```

- `--assertions` names the directory that holds your assertions.
- `--environment` and `--git-ref` map the `main` branch to the `production` environment.
- `--expect-post-verify` keeps the post-verify stage, which reads the deployed resources back after the apply.
  Without it, `init` leaves that stage out.

`init` writes `.iltero/config.yml`. Commit the file.

## 3. Add an assertion

An assertion is a rule about infrastructure, written in YAML. Save the following as
`assertions/s3-public-access-blocked.yaml`:

```yaml
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED
  version: "1.0.0"
  title: An S3 bucket has its own public access block with all four settings turned on
  remediation: Add an aws_s3_bucket_public_access_block with all four settings set to true.
spec:
  change_type: iac_change
  stage: plan
  target:
    kind: resource
    resources:
      - tool: terraform
        provider: aws
        resource_types: [aws_s3_bucket]
  assert:
    exists:
      in: resource.related
      where:
        all:
          - path: item.relation
            equal: configures
          - path: item.type
            equal: aws_s3_bucket_public_access_block
          - path: item.via
            contains: bucket
          - path: item.tool_data.match
            in: [instance, inferred_instance]
          - path: item.resource.after.block_public_acls
            equal: true
          - path: item.resource.after.ignore_public_acls
            equal: true
          - path: item.resource.after.block_public_policy
            equal: true
          - path: item.resource.after.restrict_public_buckets
            equal: true
```

The assertion requires every S3 bucket in the plan to have a public access block with all four settings enabled.
The `item.via` and `item.tool_data.match` conditions check that the block belongs to the bucket. See
[Related resources](03-commands.md#related-resources).
`change_type: iac_change` says the assertion is about an infrastructure change. Every assertion sets `change_type`,
to `iac_change`, to `image_release` or to `null` for an assertion about any change. The `target` selects the
resources it checks. The optional `remediation` is one line of at most 300 characters that says what to do when a
resource fails the assertion.

The id says what the assertion checks, segment by segment: your organization's namespace (`ACME`), the kind of change
(`IAC`), the kind of target (`RESOURCE`), the provider and service (`AWS.S3`), and the check. The namespace `ILT` is
kept for the assertions that Iltero ships. See [Assertion ids](03-commands.md#assertion-ids).

Validate the file:

```bash
iltero assertions validate assertions
```

```text
1 assertion is valid.
```

Choose an assertion that matches a resource in your plan. An assertion that matches nothing checks nothing. When no
assertion matches a resource, the plan stage still passes, but its result says that the evidence has gaps.

The [`iltero-schemas` repository][starters] ships more assertions. [Writing an assertion][writing] describes the
language.

[starters]: https://github.com/ilterohq/iltero-schemas/tree/main/src/iltero_schemas/assertions
[writing]: https://docs.iltero.com/schemas/documents/common/assertion/assertion-language/overview

## 4. Add Iltero to the workflow

The following workflow deploys every push to `main`. Add your cloud credentials as you do today.

```yaml
name: deploy

on:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_wrapper: false

      - name: Install Iltero
        run: pip install iltero-cli

      - name: Find the environment
        id: env
        run: iltero environment detect --format github-actions

      - name: Plan
        run: |
          terraform init -input=false
          terraform plan -input=false -out tfplan
          terraform show -json tfplan > tfplan.json

      - name: Check the plan
        env:
          TARGET_ENV: ${{ steps.env.outputs.environment }}
        run: >
          iltero iac check --stage plan --plan tfplan.json --saved-plan tfplan
          --environment "$TARGET_ENV" --out assurance

      - name: Apply
        id: apply
        run: terraform apply -input=false -json tfplan > apply.ndjson

      - name: Capture the state
        if: always() && steps.apply.outcome != 'skipped'
        run: terraform show -json > state.json

      - name: Check the deployment
        if: always() && steps.apply.outcome != 'skipped'
        run: >
          iltero iac check --stage post_deploy --plan tfplan.json --saved-plan tfplan
          --apply-log apply.ndjson --state state.json --out assurance

      - name: Read the resources back
        if: always() && steps.apply.outcome != 'skipped'
        run: |
          terraform plan -input=false -refresh-only -lock-timeout=5m -out first
          terraform show -json first > first.json
          sleep 60
          terraform plan -input=false -refresh-only -lock-timeout=5m -out second
          terraform show -json second > second.json

      - name: Check for drift
        if: always() && steps.apply.outcome != 'skipped'
        run: >
          iltero iac check --stage post_verify
          --refresh-plan first.json --refresh-plan second.json --out assurance

      - name: Build and verify the record
        if: always() && steps.apply.outcome != 'skipped'
        run: |
          iltero record build --out assurance
          iltero record verify assurance/units/root/car-*/

      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: assurance
          path: assurance/
```

| Step | Purpose |
| --- | --- |
| `setup-terraform` | Installs Terraform. `terraform_wrapper: false` keeps Terraform's output unmodified, which Iltero requires. |
| Install Iltero | Installs the CLI and its evaluator. |
| Find the environment | Matches the branch against the configuration and saves the environment name for later steps. |
| Plan | Saves the plan as `tfplan` and as JSON in `tfplan.json`. |
| Check the plan | Checks the plan against the assertions and starts the record. A failed assertion fails the step, so the apply does not run. |
| Apply | Applies the saved plan and keeps Terraform's JSON log in `apply.ndjson`. |
| Capture the state | Writes the state after the apply. It runs even when the apply failed. When Terraform could not read or save the state, give `--state-unreadable` instead of `--state`. See [State not read](03-commands.md#state-not-read). |
| Check the deployment | Confirms that the applied plan is the checked plan and adds the apply's outcome to the record. |
| Read the resources back | Reads the deployed resources twice, 60 seconds apart, without changing anything. |
| Check for drift | Fails when the second reading shows a resource changed or deleted since the apply, and adds the result to the record. Never keep or upload `first.json` and `second.json`. They hold every value of every resource, including secret values. |
| Build and verify the record | Packs the record and its files into one directory, then checks that directory. |
| `upload-artifact` | Keeps the `assurance` directory after the job ends. |

The steps after the apply run even when the apply failed. They do not run when the apply never started.

## 5. Read the result

`record build` prints how many files it wrote and where:

```text
Wrote 19 files to <workspace>/assurance/units/root/car-<uuid>, including MANIFEST.json.
```

`record verify` prints whether the record verified, then a list of claims about the record. On a run where all three
checks pass, the key lines are:

```text
  Evidence status     WHOLE — every required check was run and nothing is
                      missing from the evidence
  Completeness        ALL STAGES REPORTED — every stage in scope ran. This
                      says which stages ran, not whether their assertions
                      passed
  Verdict             CHECKS MET. 3 checks: 3 passed
  Scope               in scope: plan, post_deploy, post_verify; pre_deploy left
                      out: this stage runs only in a run the server opens, and
                      this is a local run
  Plan binding        SAME PLAN — the applied plan is the checked plan, by the
                      files the pipeline supplied; nothing observed the apply
                      independently
  Drift check         REPORTED BY THE PIPELINE — by the IaC tool's times,
                      two readings were taken at 2026-10-29T02:28:13Z and
                      2026-10-29T02:29:15Z, at least 60 seconds apart. The
                      latest found no difference in the 2 resources the
                      deployment left. Readings do not cover resources
                      outside the state, or values the tool does not read
                      back.
```

- **Evidence status** shows that nothing is missing from the evidence behind the verdict.
- **Completeness** shows that every stage in scope ran.
- **Verdict** shows that every check passed. The three checks are the bucket assertion and two built-in
  assertions. One checks that the applied plan is the checked plan. The other checks that no resource drifted.
- **Scope** shows that the pre-deploy stage is out of scope. A local run leaves it out.
- **Plan binding** shows that the plan Terraform applied is the plan Iltero checked.
- **Drift check** shows that the readings found no resource changed or deleted since the apply.

`record verify` exits `0` when the record is consistent with its files. The Verdict line, not the exit code, reports
whether the assertions passed. See [`iltero record verify`](03-commands.md#iltero-record-verify) for every line.
