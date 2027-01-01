# Commands

The `iltero` command checks infrastructure changes and writes a Change Assurance Record (CAR). A CAR states what was
checked, against which inputs, with which result. A project gets one record for each change it attempts, whether the
change deployed, failed or was stopped. A CAR records technical and process assurance facts. It does not, by itself,
establish certification or compliance with a regulatory framework.

Every command runs offline except:

- `iac runtime check`, `run close`, `image statement` and `keys fetch`, and `iac check` and `image check` in a project
  linked to Iltero Platform. These talk to Iltero Platform. In a build run that requires image scanners, `image check`
  also downloads the vulnerability databases.
- `scanners install`, which downloads the pinned scanners and never talks to Iltero Platform
- `storage fetch`, which reads your own storage with your own cloud credentials and never talks to Iltero Platform

No command uses the system keyring.

A project is linked to Iltero Platform when its configuration file has a `platform` section with `api_url`,
`organization_id` and `stack_id` (see [Configuration file](#configuration-file)). In a linked project, every `iac check`
and `image check` runs in a tracked run, unless it is given `--local`. `iac runtime check` always runs in a tracked run.
Every other run is a local run. `image scan` always runs offline, in a local run. In a linked project it needs
`--local`. See [In a tracked run](#in-a-tracked-run), [In a build run](#in-a-build-run) and [In an image deploy
run](#in-an-image-deploy-run). Without a `platform` section, nothing that needs Iltero Platform can run: `run close`,
`iac runtime check`, the pre-deploy stage of `iac check`, `--upload` and `--store` all exit `2`. The message tells you
to add a `platform` section with `api_url`, `organization_id` and `stack_id`, and to run `iltero init` first when there
is no configuration file. Such a project still checks its assertions and builds and verifies its records.

```text
iltero [GLOBAL OPTIONS] COMMAND [ARGS] [OPTIONS]
```

| Command | Purpose |
| --- | --- |
| [`iac check`](#iltero-iac-check) | Check one stage of a change against the assertions and write the record |
| [`iac runtime check`](#iltero-iac-runtime-check) | Check resources that are already deployed, from a scanner's report of them, and write a record for each unit |
| [`image check`](#iltero-image-check) | Check a container image a build pushed against the assertions and write the record |
| [`image scan`](#iltero-image-scan) | Record the vulnerability scans of an image another party built, in a local run |
| [`image statement`](#iltero-image-statement) | Write the files to attach to a built image: its records and the run's signed statement |
| [`image admission check`](#iltero-image-admission-check) | Decide whether to admit an image from the build's record attached to it |
| [`record build`](#iltero-record-build) | Pack a record and every file it cites into one directory |
| [`record verify`](#iltero-record-verify) | Check a record against its files and against itself |
| [`record report`](#iltero-record-report) | Verify a record and write a report on it, for a person or a code-scanning service |
| [`record replay`](#iltero-record-replay) | Evaluate a record's assertions again from the record and compare the results |
| [`record scope`](#iltero-record-scope) | Say by exit code whether a stage is in the scope of a unit's record |
| [`audit package`](#iltero-audit-package) | Check an audit package |
| [`audit runs`](#iltero-audit-runs) | Check run lists, and the run statements and records given beside them |
| [`storage fetch`](#iltero-storage-fetch) | Fetch records, and the files they cite, from your own storage |
| [`evidence collect`](#iltero-evidence-collect) | Keep a scanner report and what it says about a plan, without evaluating anything |
| [`identity extract`](#iltero-identity-extract) | List which cloud resource each Terraform resource is |
| [`assertions`](#iltero-assertions) | Validate, digest and compile assertion files |
| [`init`](#iltero-init) | Write the project configuration file |
| [`environment detect`](#iltero-environment-detect) | Resolve the target environment from a git ref |
| [`units list`](#iltero-units-list) | List the project's units in deploy order |
| [`state check`](#iltero-state-check) | Check that Terraform keeps a unit's state outside its working directory |
| [`config show`](#iltero-config-show) | Show whether the project is linked to Iltero Platform |
| [`doctor`](#iltero-doctor) | Report whether the machine can evaluate assertions |
| [`evaluator pin`](#iltero-evaluator-pin) | Print the evaluator release that the installed `iltero-schemas` pins |
| [`scanners install`](#iltero-scanners-install) | Download, check and install the pinned scanners that a stage runs itself |
| [`keys fetch`](#iltero-keys-fetch) | Download the public keys Iltero Platform signs with, as a signing keys file |
| [`run close`](#iltero-run-close) | Close a tracked run and list, per unit, what was required and never accepted |

## Global options

Global options go before the command name, for example `iltero --no-color doctor`.

| Option | Description | Default |
| --- | --- | --- |
| `--version` | Print the version and exit. | |
| `--debug` | Write debug logging to stderr. Also set by `ILTERO_DEBUG=1`. | off |
| `--no-color` | Print plain output, with no colour and no style such as bold, even when `FORCE_COLOR` is set. Also set by `ILTERO_NO_COLOR=1` or a non-empty `NO_COLOR`. | off |
| `--scratch-dir <path>` | The scratch directory the CLI works in. | `~/.iltero/scratch` |
| `--allow-scratch-in-working-tree` | Permit a scratch directory inside the working tree. | off |

When the terminal's encoding cannot show a character, the CLI prints `?` in its place, and `-` for an empty table
cell. Records, reports and `--format json` output are not affected. When the output is not a terminal, such as in a
CI log, tables are drawn up to 200 columns wide, so most digests and paths stay on one line. `COLUMNS` sets another
width. When standard output (stdout) closes before the CLI has written its result, the command stops with exit `7`,
or with the result's own code when that ranks higher. `environment detect` keeps its own codes. A closed stderr
does not change the exit code.

The CLI writes outside its scratch directory only under `--out`, and never deletes anything there. A command refuses an
`--out` that overlaps the scratch directory (exit `2`). It refuses to write under `--out` when a folder inside it is a
symbolic link, or a reparse point on Windows (exit `7`).

The CLI hides secrets and home folders in log lines, as it does in error messages, and keeps each message on one
line. An unexpected error prints only its type. Run the command again with `--debug` to see its details. Errors on
stderr start with `Error:`, warnings with `Warning:`, and notes with `Note:`. A note says something a person should
know that is not the command's result.

Commands that print a result take `--format text` (for a person, the default) or `--format json` (for a script or
CI system). A format a command does not offer is a usage error (exit `2`). JSON output writes each `#` as its escape
`\u0023`. The values do not change.

## `iltero iac check`

`iac check` evaluates one stage of an infrastructure change against your assertions and writes the record under `--out`.
An assertion is a rule, written in YAML, about what must be true of a change. The CLI checks each assertion once per
subject, such as one bucket.

Each assertion names the kind of change it is about in `spec.change_type`. `iac check` records an
infrastructure-as-code (IaC) change, so it leaves out an assertion about another kind of change. The starter
`ILT.IMAGE.*` assertions are of that kind, because they are about image releases.
[`image check`](#iltero-image-check) evaluates the ones about a build. A hand-written policy names its kind of change
in its assertion id, so `iac check` leaves out an `ACME.IMAGE.*` policy the same way. See
[Assertion ids](#assertion-ids). `iac check` also leaves out an assertion or a hand-written policy about any change
(`change_type: null`, or `COMMON` in the id) when an IaC change has no input for its stage and target.

In a local run, notes on stderr say what the run leaves out:

- "Note: This run does not evaluate IDS. The run has no input for them, or they are
  about another kind of change." This note names your own assertions left out, and each hand-written policy about an IaC
  change or about any change that the run has no input for. It names the first four and counts the rest.
- "Note: This run does not evaluate N assertions that Iltero ships. Each one is about another kind of change,
  or requires an input that this run does not have." This note gives only their number.

No note names a hand-written policy about another kind of change. A stage record lists every assertion the stage leaves
out in `excluded_assertions`, each with its version, the digest of its document and the reason `outside_the_activity`.
It does not list hand-written policies there.

Run `iac check` once for each stage of a change, with the same `--out` each time:

1. The **plan stage** runs after `terraform plan` and before the apply. It checks the plan.
2. The **pre-deploy stage** runs just before the apply, in a tracked run only. It checks the change against the
   approvals, and whether every commit the change ships was reviewed. See [Stages](#stages).
3. The **post-deploy stage** runs after `terraform apply`. It checks whether the applied plan is the plan the plan
   stage checked, and records what the apply did.
4. The **post-verify stage** runs after the post-deploy stage. It reads the deployed resources back twice and records
   any resource that no longer matches what the apply left. A project leaves it out until its pipeline takes these
   readings. See [Stages](#stages).

### Usage

```text
iltero iac check --stage plan --plan <path> --out <path> [options]
iltero iac check --stage pre_deploy --plan <path> [--saved-plan <path> --replan <path>] --out <path> [options]
iltero iac check --stage post_deploy --plan <path> --apply-log <path> --state <path> --out <path> [options]
iltero iac check --stage post_deploy --plan <path> --apply-log <path> --state-unreadable --out <path> [options]
iltero iac check --stage post_verify --refresh-plan <path> --refresh-plan <path> [--state <path>] --out <path> [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--stage <plan\|pre_deploy\|post_deploy\|post_verify>` | The stage to evaluate. | Required |
| `--out <path>` | The directory to write the record under. | Required |
| `--plan <path>` | Plan, pre-deploy and post-deploy. The plan as JSON, from `terraform show -json PLANFILE`. At pre-deploy, the plan rendered from the saved plan file the job will apply. The CLI checks that it is the plan the plan stage checked. At post-deploy, the applied plan. See [A later job applies the plan](#a-later-job-applies-the-plan). | Required at plan, pre-deploy and post-deploy |
| `--saved-plan <path>` | Plan, pre-deploy and post-deploy. The saved plan file, from `terraform plan -out PLANFILE`. At plan and post-deploy, the record names its digest and, as `change.plan.artifact_file_name`, its name without its directories. Give it at both of those stages or at neither. At pre-deploy, the CLI checks that it is the saved plan file the plan stage checked. The record keeps no copy of the file. | |
| `--replan <path>` | Pre-deploy only. A new plan the pipeline gives from the job that applies the change, made just before that job applies the saved plan file, as JSON from `terraform show -json PLANFILE`. The CLI compares it with `--plan` and records only the result. It never keeps, uploads or stores the file. See [A later job applies the plan](#a-later-job-applies-the-plan). | Required at pre-deploy when a later job applies the plan |
| `--apply-log <path>` | Post-deploy only. The standard output of `terraform apply -json PLANFILE`. | Required at post-deploy |
| `--state <path>` | Post-deploy and post-verify. The state after the apply, from `terraform show -json`. Post-verify reads the same file post-deploy read, to check again what the plan stage postponed. See [Postponed checks](#postponed-checks). | Required at post-deploy, unless `--state-unreadable` is given. Required at post-verify when the plan stage postponed checks |
| `--state-unreadable` | Post-deploy only, in place of `--state`. Terraform could not read the state after the apply, or could not save it. See [State not read](#state-not-read). | off |
| `--refresh-plan <path>` | Post-verify only. A reading of the deployed resources: a plan from `terraform plan -refresh-only -out PLANFILE`, as JSON from `terraform show -json PLANFILE`. Give it twice, in the order the readings were taken. | Required twice at post-verify |
| `--minimum-interval-seconds <n>` | Post-verify only. The least time between the two readings, from 1 to 86400. | `60` |
| `--fail-on-difference/--no-fail-on-difference` | Post-verify only, and not in a tracked run. With `--no-fail-on-difference`, a failed drift check does not fail the step. The record still shows the failure. | `--fail-on-difference` |
| `--unit <name>` | The part of your infrastructure this plan covers. See [Units](#units). | `root` |
| `--environment <name>` | The target environment. At every stage after the plan stage, the environment comes from the record, and this option must match it. Required in a linked project, except with `--local` (exit `2`). Also required when the current branch matches the rules of several environments (exit `2`). In a run without Iltero Platform, the name must be one of the environments the configuration declares, if it declares any (exit `2`). | From the configuration's rules for the current branch |
| `--config <path>` | The project configuration file. | `.iltero/config.yml`, found from the current directory |
| `--assertions <path>` | Not in a tracked run. An assertion file or directory. Repeatable. | `assertions.paths` |
| `--custom-policy <path>` | Not in a tracked run. A directory of hand-written Rego policy with its own `manifest.yaml`. Repeatable. A policy's assertion id must not be in the `ILT` namespace, or in one that starts with `ILT` (exit `5`). A policy may read only its own package and its input, and exits `5` otherwise. | `assertions.custom_policies` |
| `--scanner <checkov\|trivy>` | Plan stage only, in a local run. The scanner that wrote the report given by the next `--scanner-report`. Repeatable, once for each scanner. See [Scanner reports](#scanner-reports). | |
| `--scanner-report <path>` | Plan stage only, in a local run. A report of the scanner the matching `--scanner` names. The first report goes with the first `--scanner`, the second with the second, and so on. | |
| `--scanner-check-mapping <path>` | Plan stage only, in a local run. The project's own scanner check mapping, a file in the project folder. The record names it by its path there. A file outside the folder is refused (exit `5`). See [Scanner reports](#scanner-reports). | `assertions.scanner_check_mapping` |
| `--require-scanner <checkov\|trivy>` | Plan stage only, in a local run. A scanner whose report the run requires. Repeatable. Adds to the project's groups and never removes one. See [Scanner requirements](#scanner-requirements). | `assertions.iac_scanner_requirements` |
| `--local-exceptions <path>` | Plan stage only, in a local run. The project's own exceptions file. See [The project's own exceptions](#the-projects-own-exceptions). | `assertions.local_exceptions` |
| `--advisory` | Plan stage only, in a local run. A failed or undecided check does not fail the step, and the command exits `0`. A stage that did not run every required check, or that was required to evaluate no assertion, still fails. See [Exit codes](#exit-codes). | off |
| `--keep-scratch` | Keep this command's scratch files for inspection. | off |
| `--local` | In a linked project, plan stage only. Check a plan on this machine, or in a CI job a pull request started. See [Local check](#local-check). | off |
| `--upload` | In a tracked run, send the stage's results to Iltero Platform after the stage. At post-deploy and post-verify, the CLI first sends the resource identities document. It then sends the record, then the evaluation results. At the plan stage, when the stage read scanner reports, the CLI also sends the redacted plan, each kept report and the results it read from each, in the same request as the record. See [Scanner reports](#scanner-reports). Required at the plan stage of a tracked run (exit `2`). | off |
| `--store` | In a tracked run: after the stage, keep the record and every file it cites in the run's storage, with the pipeline's own cloud credentials. See [Storing the record and its files](#storing-the-record-and-its-files). | off |
| `--format <text\|json>` | `text` for a person. `json` prints one JSON object on stdout. See [Output](#output). | `text` |

The CLI refuses an option that does not apply to the chosen stage (exit `2`).

A record names some of the files it is given by their names alone, without their directories. These files are `--plan`,
`--saved-plan`, `--apply-log`, each `--scanner-report` and the project's scanner check mapping. The CLI refuses such a
file whose name a record cannot hold before anything runs (exit `2`). Such a name contains `/`, `\`, `:` or a
character that looks like a slash, or contains a control character. A name made only of dots and spaces, or longer
than 255 bytes in UTF-8, is refused too. The message says that a record cannot name the file. Rename the file.

### Plan stage

The plan stage hides sensitive values in the plan, runs every plan-stage assertion in the evaluator and writes the
record. The record names the commit, from the git repository that holds the configuration, and the environment. If
the CLI cannot find a commit or an environment, the run stops with exit `8` and writes nothing.

The record also names the repository the change comes from and its pull request. In GitHub Actions, the repository is
`GITHUB_REPOSITORY`. Elsewhere, it is the path of the checkout's `origin` remote, such as `owner/name`. The CLI never
keeps the remote's host, a user name or a credential. A remote that is a local folder is named by that folder, and a
`.git` folder by the folder that holds it. With no `origin` remote, the repository is `null`. A tracked run's record
must name its repository, so a tracked run with none stops with exit `8`. The path must be plain names joined by `/`.
A plain name holds only letters, digits, `.`, `_`, `~` and `-`. A path that holds anything else stops the run with
exit `8`. So does a remote that runs a transport helper, such as `codecommit::` or `ext::`. Set the `origin` remote to
the repository's address.

In GitHub Actions, the pull request comes from the event that started the job. An event about a pull request names it,
including a comment on one. A `workflow_run`, `check_run` or `check_suite` event names the one pull request it lists.
The pull request is `null` when the job was not started for one, such as by a push to a pull request's branch, and
always outside GitHub Actions. The run stops with exit `8` and writes nothing when GitHub Actions gives no readable
event file, when the event names a pull request without its number, or when it lists several pull requests.

When no evaluator is available, the CLI still writes the record, marks every evaluation as not evaluated and exits `6`.
With `--custom-policy` and no evaluator, the run stops with exit `2`.

Some assertions have no rule of their own (`spec.assert: null`). Only a scanner's results decide them, such as the
starter `ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY`. With no scanner report, each resource in its scope is not
evaluated, with the reason `no_scanner_report`. The stage can still pass, and its evidence then has gaps. When the run
requires a scanner that would decide the assertion, the stage exits `6` instead. See
[Checks only a scanner can decide](#checks-only-a-scanner-can-decide). With no resource in scope, the assertion does not
apply.

#### Digests

The record names each plan, each file it was given and the state by a digest, a value computed from the file's
content. It also names the version of the rule that computed it (`digest_version`).

- In a tracked run, the CLI keys each plan, state and given-file digest with a key the run gives. The form is
  `hmac-sha256:` followed by 64 hexadecimal digits, with `digest_version` `1`. The record does not hold the key.
- In a local run, the digest of a plan or a state is `sha256:` followed by 64 hexadecimal digits, with `digest_version`
  `redacted-1`. The CLI computes it over the file with its hidden values replaced, so two files that differ only in a
  hidden value have the same digest. A given file that the record keeps only redacted has a `null` digest.

For the fields that hold digests, see the record format in
[`iltero-schemas`](https://github.com/ilterohq/iltero-schemas).

The record never keeps the state, because it holds every value of every resource. A hidden value is a value the
policy hides, a value the state marks sensitive, or a string of 8 or more characters that equals a value the state
marks sensitive. The CLI replaces each one with a marker that keeps its type and whether it is present.

In a local run, the CLI refuses a state it cannot redact (exit `5`). It refuses a state that has any of the
following:

- a top-level key, or a key under `values`, that Terraform does not write
- a module or resource list of another shape than Terraform writes
- a resource with no `sensitive_values`
- a `sensitive_values` flag that is not a boolean, or an output whose `sensitive` is not `true` or `false`
- an object key shaped like a credential
- a redaction marker already in the state (a key reserved for redaction)
- more redacted paths, or deeper ones, than one redaction report can list
- nesting deeper than 256 levels
- a number outside the range a JSON number holds exactly

#### Resources in scope

The plan stage leaves out of scope a resource that creates nothing outside the IaC tool, with the reason
`makes_no_outside_object`. These are the `random_*` and `time_*` resources of the `hashicorp/random` and
`hashicorp/time` providers from the Terraform or OpenTofu registry. They also include a `null_resource` or
`terraform_data` resource that the configuration declares with no provisioner. Such a resource is left out unless an
assertion of the stage names its type in `resource_types`. Then it stays in scope, and that assertion checks it.
A resource whose provider source is not a full address of a host, a namespace and a type cannot be named. An old
Terraform writes such a source, a bare `aws`. The stage leaves such a resource out with the reason
`identity_unnameable`, and its evidence has gaps. The stage's coverage lists each resource it leaves out under
`subjects_in_scope.excluded`. `record report` lists each one with its reason,
for example "random_password.db, at position 3 in the plan, was left out of the evaluation: its type, from the
provider source the plan names, creates nothing outside the tool."

An assertion can select resources by their category, such as `s3_bucket`, from a provider's list of resource
categories. Only the AWS provider has such a list, reviewed for `hashicorp/aws` on the Terraform and OpenTofu
registries. For the other resources in scope, the stage's coverage lists one gap for each kind of gap and provider
source, with how many resources it counts:

- `provider_has_no_resource_categories`: the provider has no list of resource categories, such as `hashicorp/local`. No
  assertion that selects resources by category reaches them. A resource whose type an assertion of the stage names is no
  gap, because that assertion reaches it.
- `provider_source_not_reviewed`: the provider has a list, but the resources come from another source, such as a
  fork named `aws`. Assertions reach them, but the list may not describe them.

A resource the plan deletes or forgets is not counted. Such a gap does not change the verdict or the exit code, but
the evidence has gaps. A stage whose checks are met then has the outcome `checks_met_with_gaps`.

In an evaluation input, a resource whose type was reviewed and belongs to no category has the `category`
`uncategorized`. No assertion selects it by category. A type of a listed provider that nobody has reviewed has an
unknown `category`, with the reason `resource_type_not_reviewed`. An assertion that selects resources by category can
then come out `unknown`.

For Terraform, the input's `resource.tool_data` also holds two lists about arguments whose value is known only after the
deployment. Both are empty in an input made after the deployment:

- `arguments_left_out` names the arguments the code leaves out. It covers only `ingress` of an `aws_security_group` or
  `aws_default_security_group` that the plan creates or replaces, with the provider
  `registry.terraform.io/hashicorp/aws`.
- `arguments_that_refer_to_a_resource` names the arguments whose code refers to one other resource of the plan, and that
  resource. It does not prove the value the argument gets.

An argument that neither list names was not read. An empty list does not show that the code gives every argument, or
that it refers to no resource.

The record names the list of resource categories by its digest, in `change.plan.resource_categories_digest`. A CLI that
does not know that list, such as an older version, refuses the record (exit `5`). Run every stage with the same version
of the CLI. With `--upload`, Iltero Platform refuses a record that names another list than its own (exit `7`). Install
the CLI release that matches it, and start the run again.

The plan stage's coverage can also list a gap of kind `settings_matched_by_inference`. It counts the settings, such as a
bucket's public access block, that the CLI paired with a resource by an index or key. It counts one for each pair. This
gap does not change the verdict or the exit code, and the evidence does not have gaps because of it. See
[Related resources](#related-resources).

#### Values known after the deployment

A value the plan knows only after the deployment cannot be checked at the plan stage. An evaluation that reads one is
undecided, with the reason `known_after_deploy`. The project's `assertions.values_known_after_deployment` setting says
what the plan stage does with it:

- `block`: the evaluation stays undecided, and the stage exits `3`, unless `--advisory` applies.
- `postpone`: the plan stage postpones the check, and the post-verify stage checks it again over the state after the
  apply. See [Postponed checks](#postponed-checks). Without a configuration file, the setting is `postpone`.

With `postpone`, the plan stage's gate lets such a check through, and the check is decided after the deployment. A
project that wants the plan stage's gate to stop on it sets `block`.

The plan stage postpones a check only when all of these hold:

- the setting is `postpone`;
- the run's record expects the post-verify stage;
- the check is of a plan-stage assertion about a resource, with a rule of its own (not one only scanners decide), that
  reads only what the post-verify stage can give it about a resource.

Any other such check stays undecided. When the setting is `postpone` but the record does not expect the post-verify
stage, the CLI postpones nothing. It prints a warning when a check would have been postponed. A tracked run does not
read the setting and postpones nothing.

When the plan stage postpones checks, it prints a warning that names how many, and says to give post-verify `--state`.
A postponed check does not make the stage exit `3`. The stage lists each one in `postponed_checks` and counts them in
a coverage gap of kind `checked_after_deployment`. Its record says what it did in `values_known_after_deployment`:
`postpone` or `block`. The field is `null` at every other stage. Until a post-verify stage settles the postponed checks,
the record's evidence has gaps, with the reason `checks_postponed_until_after_the_deployment`.

#### Scanner reports

A scanner, such as Checkov or Trivy, reads the infrastructure code or the plan and reports which of its own checks
passed or failed for each resource. In a local run, including a local check, the pipeline runs the scanner,
and the plan stage only reads the report it wrote. In a tracked run, the plan stage can run the pinned scanners itself
instead. See [Scanner requirements](#scanner-requirements). Give each report with
`--scanner NAME --scanner-report FILE`, at most one report for each scanner:

```bash
iltero iac check --stage plan --plan tfplan.json --out ./assurance \
  --scanner checkov --scanner-report checkov.json
```

A scanner's result decides an assertion only when a scanner check mapping allows it. A scanner check mapping is a
document that says which checks of which scanner decide which assertion, at which stage. In a local run,
the stage always applies the mapping that Iltero ships, which covers the starter assertions. `--scanner-check-mapping
FILE`, or `assertions.scanner_check_mapping` in the configuration file, adds the project's own mapping, which covers
the project's own assertions. A starter assertion is decided only through the mapping Iltero ships, and a project's own
assertion only through the project's mapping. The project's mapping must not name an assertion in the `ILT`
namespace. The
[ScannerCheckMapping][scanner-check-mapping] format describes every field.

[scanner-check-mapping]: https://docs.iltero.com/schemas/documents/iac/scanner-reports-and-mappings/scanner-check-mapping

For each report, the stage does the following:

- It keeps only the parts of the report that the CLI reads, listed below, and drops the rest. It then hides sensitive
  values in what remains, and keeps that copy in the record, named by its digest. A value the plan marks as sensitive
  is hidden wherever the report quotes it. The stage reads the scanner's results from the kept copy, never from the
  original file.
- It matches each result to a resource of the plan, and keeps the results it read as `<tool>-observations.json` in
  the stage's folder.
- For each assertion that a mapping lets the scanner decide, it records the scanner's verdict on each resource in
  scope. This verdict sits beside the verdict of the assertion's own rule, and the two combine into one result. A
  failure from either one fails the resource. Otherwise, an unknown value from either one leaves it undecided. A pass
  from either one counts even when the other could not run.
- For an assertion that only scanners decide, the scanner's verdict is the result.
- When the scanner's version is not one the mapping allows, the result is not evaluated, with the reason
  `scanner_version_not_allowed`.
- When a mapped check failed in a result that names no resource, or names an address that is not in the plan, that
  failure may be about any resource in scope. So every resource in scope that no mapped check failed is unknown, with
  the reason `scanner_result_unresolved`. This rule comes before a suppression in the source and before the scanner's
  silence, so neither one explains the resource then.
- When the report holds a result the stage could not read, the scanner says it could not parse some files, or the
  scanner's summary counts results the report does not list, the missing result may be a failure. So every resource in
  scope that no mapped check failed is unknown, with the reason `scanner_report_incomplete`. This holds for every
  scanner. The stage never reads a missing result as the scanner's silence then. A mapped check that gave neither a pass
  nor a failure for a resource makes that resource unknown in the same way.

When the stage read a report in full and the report holds no result to decide a resource from, the scanner decides
nothing. Each entry of a scanner check mapping names the checks of one scanner that decide one assertion.

- **Trivy** names a resource only when a check fails. A result of a check is a pass, a failure or a skip. When the
  report holds no result of any check an entry names, for the input the entry reads, every resource of the entry is not
  evaluated, with the reason `no_result_of_the_mapped_checks`. The CLI says "The scanner report holds no result of the
  checks this assertion relies on, so it says nothing about this resource." When the run requires Trivy, alone or in a
  group, a report like this is a gap that cancels passes, unless another scanner of the group read the plan. See
  [Scanner requirements](#scanner-requirements). For an assertion that only scanners decide, see
  [Checks only a scanner can decide](#checks-only-a-scanner-can-decide).
  Without `--include-non-failures`, Trivy lists only failures, so its report of a plan with no failure holds no result
  of the mapped checks. Run Trivy with `--include-non-failures` so that its report holds a result of each check, and a
  required Trivy leaves no gap.
- When a **Trivy** report holds a result of the entry's checks, a resource it names no failure for is not evaluated,
  with the reason `tool_reports_only_failures`. The CLI says "The scanner names a resource only when a check fails, and
  it named no failure for this resource, so it did not decide it." A Trivy pass never decides a resource. This holds
  even for a pass that names the resource, which Trivy itself does not write but an edited report may hold. A Trivy
  failure still fails the resource.
- **Checkov** reports passes too. When the report, read in full, holds no result at all, every resource of the entry is
  not evaluated, with the reason `no_result_in_the_report`. The CLI says "The scanner report holds no result at all, so
  it decided none of this assertion's checks." When no other evaluator decides the resource, the stage then exits `6`.
  When the run requires Checkov, alone or in a group, a report like this is a gap that cancels passes, unless another
  scanner of the group read the plan. A Checkov report that no required group names cancels nothing. See [Scanner
  requirements](#scanner-requirements). When the report holds results about other resources, a resource it is silent
  about is unknown, with the reason `not_reported_by_tool`.

A report the stage could not read in full stays unknown, with the reason `scanner_report_incomplete`. That includes a
Checkov report whose summary counts more results than the report lists, which Checkov writes with `--quiet`. Every
resource the report names no failure for is then unknown, and a listed failure still fails. A quiet report whose checks
all passed lists no result, so it is incomplete, not a report with no result. Its skipped checks are not
`suppressed_in_source`. This reason is not a gap, even for a required Checkov, but no other evaluator's pass of the
resource stands. A required check left unknown makes the stage undecided (exit `3`), unless another check fails it or
leaves a gap. Run Checkov without `--quiet`. The record lists how many results the summary counts and the report leaves
out, as `results_not_listed`.

Checkov writes only a summary when it checked nothing. It does so for a plan with no resource, a file that is not
JSON, such as the binary plan file, an unknown `--check` id, and a `--check` or `--skip-check` filter that leaves no
check to run. The summary holds exactly `passed`, `failed`, `skipped`, `parsing_errors` and `resource_count`, each the
number `0`, and `checkov_version`. The stage reads it as a report with no result, and keeps the summary itself as the
kept copy. The stage
refuses a summary whose counts are not all the number `0`, with "the checkov report is a summary with no framework,
whose counts are not all the number 0" (exit `5`). It also refuses a summary in which a hidden-value placeholder stands
in place of a count, with "the report hides the summary's count of resources, where its reader expects a count" (exit
`5`).

The kept copy of a report holds only these parts:

| Scanner | What the kept copy holds |
| --- | --- |
| Checkov | For a summary-only report, the summary as given. Otherwise the kind of check (`check_type`), the Checkov version, and the summary's counts of files it could not parse and of passed, failed and skipped checks. For each result: the check's id, name and severity, the resource and its address, the outcome, the keys the check looked at, any skip comment, and the address of a connected resource. |
| Trivy | The Trivy version. For each result: its type, and for each misconfiguration its id, title, severity, status and resource. |

The stage drops everything else before it hides sensitive values, such as quoted source lines, file paths, Trivy's
secret findings and the causes Trivy renders. None of it reaches the record or the run's storage (`--store`).

The stage then applies the redaction policy to the kept copy. It hides every value the plan marks as sensitive, and
each path of `redaction.additional_paths`. It reads each path from the report's root, such as
`results.failed_checks[*].check_name`. When the report is a list, as Checkov writes when it ran several frameworks, it
reads the path from each item of the list. A path of `redaction.exempt_paths` is read the same way and keeps a value
visible. It never lets through a value the plan marks as sensitive.

The kept copy holds a redaction marker in place of each hidden value. The scanner's reader refuses a report that holds a
marker where it expects an object, a list or a count, such as a check result, the list of failed checks or Checkov's
counts of files it could not parse and of passed, failed and skipped checks (exit `5`). A marker in place of `null`
reads as `null`. The message names the file and what is hidden, for example "checkov.json: The checkov report cannot be
read: the report hides the outcome of a check result, where its reader expects an object". Change the policy's
additional paths so they do not hide such a value.

The record's entry for each report in `stages.plan.scanners.reports` counts the hidden values in `redacted_values`. For
each reason, it gives how many redaction markers the kept copy holds in place of a value. It is `{}` when the kept copy
hides nothing. When the stage keeps a report that hides values, it prints a warning that names the file and how many
values it hid, for example "The CLI hid 2 values of this checkov report, because the redaction policy hides them or
the plan marks them as sensitive. The kept copy holds a redaction marker in place of each one." A result with a hidden
value in a field the reader needs, such as its check id, the word that gives its outcome or its resource address,
cannot be read. The stage counts it in the report's `redacted_results` when redaction is the only reason, and in
`malformed_results` otherwise. Either way the report is incomplete, as described above.
A report whose scanner version is hidden names no version, and the stage refuses it (exit `5`).

The entry also counts the results the stage did not read, in three fields. Any count above `0` means the stage did not
read the report in full.

| Field | Counts |
| --- | --- |
| `malformed_results` | Results the stage could not read because a value is malformed. |
| `redacted_results` | Results whose only unreadable values are text the CLI hid. |
| `results_about_other_inputs` | Results about an input that no scanner check of the run reads. |

When an evaluator could not decide an assertion about a resource, and the resource's verdict does not show it, the
stage's coverage lists a gap of the kind `evaluator_did_not_decide`. That is the case when another evaluator decided the
verdict, or when the verdict is undecided because of another evaluator or with another status. A decided verdict stands.
The gap names the evaluator (`opa`, `none`, `checkov` or `trivy`), the reason, and how many evaluations it counts. An
evaluator error among them leaves a gap in the stage's evidence, with the reason `required_policy_evaluation_failed`.
For example, Trivy names a resource only when a check fails. So for an assertion mapped to Trivy that the assertion's
own rule passed, the stage lists `trivy` with the reason `tool_reports_only_failures`, or
`no_result_of_the_mapped_checks` when the report holds no result of the entry's checks. When the assertion's own rule
was not evaluated and a scanner gave the result, the evidence has gaps with the reason `own_condition_not_evaluated`.

The stage keeps a copy of each scanner check mapping it applied: `scanner-check-mapping.json` for the mapping Iltero
ships or the one the run provides, and `project-scanner-check-mapping.json` for the project's own. The record's
`stages.plan.scanners` lists the mappings under `scanner_check_mappings`, the project's first. Each names its `origin`:
`shipped`, `file` or `served`. The record also
lists the reports, and the groups of scanners the run requires under `scanner_requirements`, each as
`{any_of: [...], source: ...}`, sorted by their scanners. `source` is `project_file`, `command_line` or `server`.
`command_line` is the source of a group given with `--require-scanner` that the project file does not name as a group
of one. When the project file already has that group of one, the record names `project_file`.
`scanner_requirements_declared_in` names the project file the stage read, by `path` and `digest`, and is `null` when it
read none or the server opened the run. Its
`redacted_plan` is the `evidence_refs` path of the redacted plan the stage read the reports against. A later stage may
keep another plan beside it, such as the plan post-deploy applied. `stages.plan.scanners` is `null` when the stage was
given no report and requires no scanner. `record verify` checks each scanner verdict against these kept files.

In a local run, the stage reads and checks the project's scanner check mapping when it starts, before it
writes anything, even when it is given no report. A broken mapping stops the stage (exit `5`). A tracked run does not
read the project's mapping, and refuses the `--scanner-check-mapping` option (exit `2`).

When the stage is given a report or requires a scanner, it looks at the entries of the project's mapping that name a
scanner check at the plan stage. When such an entry names an assertion that no assertion of the run matches by id,
version and document, the stage prints a warning that names it: "Those entries decide nothing. Update them to name
your assertions as they are now." Those entries then decide nothing.

The stage refuses an unknown scanner (exit `2`), with a message that names the scanners it reads: "The plan stage
reads reports of checkov and trivy". It also refuses a `--scanner` without a `--scanner-report`, or the other way round,
and a scanner given twice (exit `2`). It refuses a report whose results name resources, none of which is a resource of
the plan, because the scanner then read another plan. The message ends "Give the report the scanner wrote for this
plan." (exit `5`). A report whose results name no resource is kept, such as a report with no result at all, or Trivy's
list of passed checks with `--include-non-failures`. It refuses a report that is not that scanner's output (exit `5`). A
Trivy result whose values are of the wrong type, such as a `CauseMetadata` that is not an object, is counted in the
report's `malformed_results`, and decides nothing. So is a Checkov result whose connected resource (`connected_node`) is
given but is not an object. The stage refuses a Checkov report that gives a framework no summary, or a summary that
lacks any of its counts: files it could not parse (`parsing_errors`), passed, failed and skipped checks (exit `5`). It
also refuses a summary that counts fewer results than the report lists (exit `5`). It refuses a Checkov report that
gives one check twice for one address, because it then covers more than one plan (exit `5`). When a Trivy report gives
one check twice for one address, the stage keeps the worse result: a failure first, then a result with no decision, such
as a suppressed one, then a pass. It refuses a scanner check mapping the contract does not accept, including one that
names an `ILT` assertion, with the message "FILE: This is not a scanner check mapping the CLI can apply" and the
problems found (exit `5`). Nothing is written then. Every other stage refuses `--scanner`, `--scanner-report`,
`--scanner-check-mapping`, `--require-scanner` and `--local-exceptions` with "The STAGE stage does not accept OPTION."
(exit `2`).

#### Scanner requirements

A project can require scanners, so that a missing report counts against the run. Each requirement is a group of
scanners, and the run requires one scanner of each group. A group of one requires that scanner. List the groups under
`assertions.iac_scanner_requirements` in the configuration file:

```yaml
assertions:
  iac_scanner_requirements:
    - any_of: [checkov, trivy]
```

The names are `checkov` and `trivy`. Each group names at least one scanner, and a scanner may be in several groups. Any
one scanner of a group meets it, and each group is decided on its own. When the CLI reads the file, it refuses an
unknown name, an empty group, the same group listed twice in any order, and a group that names a scanner twice (exit
`2`). `iltero init` writes `iac_scanner_requirements: []`, which requires no scanner.

`--require-scanner NAME` adds a group of one for each scanner it names. Give it once for each scanner. The option only
adds to what the project requires, and never removes a group. When the project already requires that scanner as a group
of one, the option adds nothing.

For example, with `any_of: [checkov, trivy]` in the project file, `--require-scanner trivy` adds the group `[trivy]`.
The run then requires a Trivy report, and one report of Checkov or Trivy.

An unknown name is refused with "--require-scanner NAME: The plan stage reads reports of checkov and trivy." (exit
`2`).

The stage decides each group for each check, that is, for each assertion about each resource. A scanner of the group
counts for an assertion only when a mapping names its checks for that assertion. A scanner that counts but gave no
report leaves the resource not evaluated, with the reason `scanner_not_run`. For an assertion that only scanners decide,
this reason takes the place of `no_scanner_report`. The group is met when one of the scanners that count read the plan.
It is a gap when each of them gave one of these reasons:

- `scanner_not_run`: the scanner gave no report.
- `scanner_version_not_allowed`: the report came from a version the mapping does not allow.
- `no_result_of_the_mapped_checks`: a Trivy report holds no result of the entry's checks.
- `no_result_in_the_report`: a Checkov report, read in full, holds no result at all.

No pass can fill this gap. It cancels every pass and every `not_applicable` of the resource, from the
assertion's own rule or from any scanner, so the stage exits `6`. A failure or an unknown value still stands, and so
does another evaluator's error. For an assertion that only scanners decide,
[Checks only a scanner can decide](#checks-only-a-scanner-can-decide) says when the stage exits `6`.

When no scanner of the group counts for an assertion, the group requires nothing of that check. A scanner that no group
names cancels nothing. Requiring Trivy means that a report holding results of the entry's checks was given. It never
means that Trivy passed each resource.

Before it evaluates, the stage checks each group against the run's assertions and the scanner check mappings it applies.
A group none of whose scanners has checks mapped to an assertion of the run requires nothing. The stage refuses it with
"The run requires SCANNERS, but that requirement names no scanner whose checks are mapped to any assertion of the run,
so it requires nothing." (exit `2`). SCANNERS reads, for example, "Checkov" or "one of Checkov and Trivy". A group that
can never give a pass to an assertion that only scanners decide gets a warning on stderr: "The run requires SCANNERS,
but that requirement can never give ASSERTION a pass at the plan stage: every scanner of the group that is mapped to it
names resources only when they fail." For example, a group of only Trivy gets this warning. The stage still runs. A
check that no scanner decides stays not evaluated, and the record shows the gap. A scanner of a group that no mapping
the stage applies names decides nothing at the plan stage. The stage then warns that a missing report of that scanner
leaves no gap, and says to map its checks or stop requiring it. The stage keeps its mapping copies whenever it requires
a scanner, even with no report.

In a tracked run, the run sets the scanner requirements. The project's groups are not used. `--require-scanner`,
`--scanner` and `--scanner-report` are refused (exit `2`).

When the run requires scanners, the plan stage itself runs every scanner that a group names, on the plan it
checks. It runs the pinned release of each scanner from the cache folder, where a setup step put it with
`iltero scanners install --change-type iac --stage plan` (see [`iltero scanners install`](#iltero-scanners-install)).
The stage never installs, repairs or removes a scanner. Before it writes anything, it checks each scanner's copy in the
cache against the pin. It checks the copy again just before the scanner starts:

- A required scanner that is not in the cache stops the stage (exit `4`). The message says to run
  `iltero scanners install --change-type iac --stage plan` earlier in the same job.
- A stage that reads scanner reports needs the pinned evaluator. When there is none, the stage stops before it keeps
  any file (exit `4`). The message says to install the platform wheel or set `ILTERO_OPA_PATH`.
- A copy that differs from the pin stops the stage (exit `9`). So does a cache folder that is a link, or a folder in
  the cache that another user can change.

Each scanner reads the bytes of the `--plan` file. Before the scanners start, the CLI reads the file again and checks it
against the digest the stage took when it read the plan. A file that changed since then stops the stage (exit `9`).

The pinned scanner gets no environment variable from the job and starts in a new, empty folder, so the project's own
scanner configuration files are not used. The CLI does not block the scanner's network access. On Windows,
`SYSTEMROOT` must be an absolute path with no `;`. When it is not, the stage stops (exit `4`).

A scanner that fails, runs longer than 15 minutes, writes a report larger than 32 MiB, or writes a report
that is not JSON stops the stage (exit `4`). So does a report the stage cannot read, a report that names another version
than the pinned one, or a report that says the scanner could not parse the plan. The record names each report a pinned
scanner wrote as run by the Iltero CLI (`iltero_cli`). For a report the pipeline gave, it names no run by the CLI. A run
that requires no scanner runs none and never reads the cache.

With `--upload`, the plan stage of a tracked run that read scanner reports sends more than the record. In the same
request, it sends the redacted plan, each kept report and the `<tool>-observations.json` results read from each. Before
it sends anything, the CLI checks each file against the record. When a file differs, the CLI sends nothing and exits
`9`. The CLI leaves out a file over Iltero Platform's size limit, and a file that would take the stage's files past
their total limit. It still sends the record, the other files and the stage's results. It then exits `7` and names each
file it left out. The CLI also checks Iltero Platform's answer for each file. An answer about a file that does not
match what the CLI sent exits `9`.

In a build run that requires scanners, `image check` runs them itself. See
[Vulnerability scans in a build run](#vulnerability-scans-in-a-build-run). In an image deploy run, `image check` starts
no scanner. It reads the scans of the accepted build. See
[Vulnerability scans in an image deploy run](#vulnerability-scans-in-an-image-deploy-run).

#### Checks only a scanner can decide

An assertion with `spec.assert: null` has no rule of its own, so only a scanner's result can decide it. When no scanner
decides it for a resource, that check is not evaluated. It never counts as passed.

The check does not stop the plan stage when the run requires no scanner that is sure to decide it. The stage's coverage
then counts the check in a gap of kind `scanner_result_not_required`, and the evidence has gaps with the reason
`checks_no_scanner_decided`. When everything else is met, the verdict is `met`, the outcome is `checks_met_with_gaps`
and the step passes (exit `0`). For such a record, `record report --exit-with-record` still exits `6`, because the
record did not re-check everything.

The check makes the stage incomplete (exit `6`) in each of these cases:

- The run requires a group in which every scanner has checks mapped to the assertion and reports passes, such as
  `any_of: [checkov]`. Trivy names a resource only when a check fails, so a group with Trivy is never sure to decide it.
- The run requires a group with a scanner whose checks are mapped to the assertion, and no scanner of the group gave a
  usable report. A usable report holds at least one result, and none that the stage could not read. A report that holds
  no result of the mapped checks does not meet the group either.
- A scanner gave a report that could not decide the check, with the reason `scanner_version_not_allowed`,
  `no_result_in_the_report` or `suppressed_in_source`.
- A scanner gave a report, but the scanner check mapping names another version or content of the assertion.

For example, the mapping Iltero ships lets only Checkov decide `ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY`. For a
policy in the plan, when every other check is met:

| Scanners the run requires | Report given | Plan stage |
| --- | --- | --- |
| None | None | Passes, and the evidence has gaps |
| `[checkov]` | None | Exits `6` |
| `[checkov, trivy]` | None | Exits `6` |
| `[checkov, trivy]` | A usable Trivy report | Passes, and the evidence has gaps |

To stop the stage when no scanner decided such a check, require Checkov as a group of one. A failure that a scanner
reports fails the check, whether or not the run requires that scanner.

#### Checks only a server can decide

Some assertions Iltero ships read a value that only Iltero Platform supplies, such as whether the environment is
production, or the commit it confirmed for the run. A local run has no such value, so it cannot decide these checks.
At the plan stage, they are:

| Assertion | What a local run does not have |
| --- | --- |
| `ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT` | The confirmed commit of the CI job |
| `ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_FOR_RUN` | The result of checking the build's signed attestation |
| `ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS` | Whether the environment is production |

Such a check stays `unknown` and never counts as passed. It does not stop the plan stage of a local run when at least
one other check passed. The stage's coverage then counts it in a gap of kind `value_only_a_server_supplies`, and the
evidence has gaps with the same reason. When everything else is met, the verdict is `met`, the outcome is
`checks_met_with_gaps` and the step passes (exit `0`). The output and the report's verdict line name the assertions.
`summary.json` lists each check with its subject. No later stage decides them.
For such a record, `record report --exit-with-record` still exits `6`, because the record did not re-check everything.

When no check fails and every required check ran, the stage is undecided (exit `3`, unless `--advisory` applies) in each
of these cases:

- No other check passed. A check that did not apply is not a pass.
- Another check could not be decided, and it was not postponed until after the deployment.
- The value that is missing is not the only obstacle. For example, the plan creates a database with the `db.t3.micro`
  instance class. The check of a production database refuses that class, so it would fail in production and not apply
  anywhere else. The same holds when the instance class is hidden, missing or known only after the deployment.
- The assertion is the project's own, or a copy of a shipped assertion under the project's own ID.

In a tracked run, Iltero Platform supplies these values. A check that still lacks a value there makes the stage
undecided. For example, `ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT` also requires the commit the build names, so a
tracked run cannot decide it for a build of a local folder.

#### The project's own exceptions

A scanner check can be turned off in the scanned code, for example by a skip comment. The stage then records that
result as not evaluated, with the reason `suppressed_in_source`. It gives this reason only when nothing else is left
open. The stage read the whole report, every other result about the resource is a pass or suppressed, and
every other mapped check that did not decide is suppressed too or, for Trivy, silent about the resource. No mapped check
may have failed in a result that names no resource of the plan. Otherwise the
other rules decide the result.

A project can keep a file of its own exceptions to explain such results. An exception says that an assertion is
excused for some resources in one environment, between two times. Give the file with `--local-exceptions FILE`, or
name it under `assertions.local_exceptions` in the configuration file.

The file must be inside the project folder. That is the folder that holds `.iltero/config.yml`, or else the current
directory. The stage resolves the path once, and reads the file it resolves to. The record names the file by its path in
that folder. A file outside it is refused with "The exceptions file is outside the project folder" (exit `5`). A path a
record cannot hold is refused with "A record cannot name the exceptions file by this path", followed by the problems
found and "Rename it." (exit `5`).

The file is a document with `apiVersion: iltero.com/v1` and `kind: LocalExceptions`, at most 256 KiB. A file named
`.json` must be JSON, with no key given twice, and a file named `.yaml` or `.yml` is read as YAML. The
[LocalExceptions][local-exceptions] format describes every field. The stage reads and checks the file before it writes
anything. A larger file, a file with another extension, or a file the contract does not accept is refused (exit `5`).
The message for the last two is "FILE: This is not an exceptions file the CLI can apply", followed by the problems
found. The contract refuses a file when:

- an exception names a resource by anything other than its address, scoped by its unit and nothing else, for example
  `{scheme: terraform_address, value: aws_s3_bucket.logs, scope: {unit: network}}`. A project with no units file has
  one unit, `root`.
- two exceptions have the same id
- two exceptions cover the same assertion, environment and resource at overlapping times
- an exception lasts more than 365 days from its `valid_from` to its `expires_at`. The problem reads "an exception in a
  project's own files lasts at most 365 days from when it starts"

The record keeps the file byte for byte, comments included. So the stage first runs the redaction policy over the
file twice: over the exceptions it holds, where the policy's rules for named fields apply, and over its whole text,
which covers comments. When the policy would hide any part of it, the stage refuses the file with "the redaction policy
would hide a value" and names where (exit `5`). Remove that value from the file, or allow it in the redaction policy.

For each suppressed result, the stage looks for the exception that explains it. The exception must be for the same
assertion, at any version. It must name the same resource: the resource's plan address in the same unit. It must be
for the run's environment, and in force at the stage's reference time, from `valid_from` up to and including
`expires_at`. The reference time is the moment the stage checks against. In a local run, it is the
runner's clock. A run that names no environment
uses no exception. At most one exception can match. The record names it beside the result, by its id and the digest of
the file. The result stays not evaluated: an exception explains a gap, it never fills it.

When no exception explains a result, but the file has one for the assertion and the resource, the stage prints a
warning once for each assertion and resource. The warning reads "The project's exceptions cover ASSERTION for
ADDRESS, but not in this run: REASON. The result stays not evaluated, with no exception named." The reason is one of
these:

| Reason | When |
| --- | --- |
| it is for another environment | No such exception is for the run's environment. |
| this run names no environment | The run has no environment. |
| it is not in force yet | Such an exception starts later, also when the time falls between two of them. |
| it has expired | Every such exception expired before the reference time. |

The list of checks that did not pass adds a line to each suppressed result. The line reads "The project's
exception ID explains this suppression. It is the project's own statement. The record holds no
approval of it from outside the project. The CLI used the runner's clock to decide that it is in force." or "No
exception of the project's own covers this suppression."

When the stage is given a report or requires a scanner, it keeps the file exactly as given, as
`local-exceptions.json`, `local-exceptions.yaml` or `local-exceptions.yml` in the stage's folder. The record's list of
files names the file it was read from. The record's `stages.plan.scanners.local_exceptions` names the file the stage
applied, as `file_path` (its path in the project folder), `digest` (the digest of the file's bytes) and `copy_path`
(where the record keeps its copy). It is `null` when the stage applied no file.

`record verify` reads the kept copy, and checks every suppressed result of that stage, whether or not the result names
an exception. It works out again which exception covers the result, if any. The exception the result names, or the
absence of one, must be exactly what the kept file gives. Otherwise verify reports one of these problems and exits
`9`:

- "the record does not keep an exceptions file with the digest the stage names"
- "is not a project's exceptions file the contract can read"
- "names an exception the kept exceptions file does not give this result"
- "names no exception, but the kept exceptions file gives this result one"

A record whose suppressed result names an exception from a file its stage did not apply cannot be read, and verify
exits `5`.

[local-exceptions]: https://docs.iltero.com/schemas/documents/common/assertion/local-exceptions

The plan stage stops with exit `2` when:

- no assertions are given, by option or configuration
- the project has assertions for a stage its configuration leaves out
- one assertion id is defined both as an assertion and as hand-written policy, or by two policy sources

Running the plan stage again into an `--out` whose record already has a later stage is refused (exit
`5`). A unit's plan cannot change once its plan stage is recorded (exit `5`). Write to a fresh `--out`. A record
already under `--out` that fails its integrity checks is refused (exit `9`).

### In a tracked run

A tracked run is a run that Iltero Platform records. In a project linked to Iltero Platform, every `iac check` runs in
a tracked run, unless it is given `--local`. Any other run is a local run. A project that is not linked runs only local
runs. The record of a local run cannot be uploaded. The record's `run.opened_by` is `server` in a tracked run and
`local` in a local run.

Each stage asks Iltero Platform for a run token for that stage. The request names the project's stack
(`platform.stack_id`), the environment given with `--environment`, and the unit given with `--unit`. In a stack with
several units, each stage of each unit asks for its own token. `iac check` prints one of two lines: "This stage opened
run X on the server." or "This stage joined run X on the server." No job hands a run id or a token to another job. The
run token stays inside the `iac check` process. A stage asked for after its run has ended is refused (exit `7`).

In a tracked run, `iac check` runs only in a CI job. Outside CI, it refuses to run (exit `2`), and the message names
`--local`. `--environment` is required (exit `2` without it). `iac check` refuses an environment name that breaks the
rule in [Configuration file](#configuration-file) (exit `2`) before it fetches an identity token.

The plan stage of a tracked run requires `--upload`. Without it, `iac check` stops with exit `2` before it sends the
job's identity token, so no run is opened. The message says to add `--upload`. The other stages do not require
`--upload`.

The request carries the job's identity token: the token the CI system signs to say which job is running. The CLI
gets it from the CI system itself. On GitHub Actions, give the job the `id-token: write` permission. On another CI
system, set `ILTERO_ID_TOKEN`. A job that can ask its CI system and also sets `ILTERO_ID_TOKEN` is refused (exit `2`).

`iac check` stops when Iltero Platform's answer is for another stack, environment or stage (exit `9`), or when the job
is not the job the answer names (exit `8`).

The CLI checks the options before it connects. `--assertions`, `--custom-policy`, `--scanner`, `--scanner-report`,
`--scanner-check-mapping`, `--require-scanner`, `--local-exceptions`, `--advisory` and
`--fail-on-difference/--no-fail-on-difference` are refused (exit `2`), and so is a job that cannot get an identity
token. The project's assertion settings are not used. That includes its scanner check mapping, its scanner requirements
and its exceptions file. When the project has a configuration file, a note on stderr says so.

The stage checks what Iltero Platform signed with the server's [signing keys file](#signing-keys-file). Set
`ILTERO_SIGNING_KEYS_FILE` to the file's path. When the variable is not set, the stage downloads the file before it asks
for the job's identity token, and keeps it in memory only. A note on stderr names the server, its operator and the
file's digest. A file you give is always used, and one the CLI refuses stops the stage. The stage stops when:

- the variable is set but empty, or the file is inside the git repository or inside `--out` (exit `2`)
- the file you give cannot be read or is refused, or the file lists no key that can verify a signature (exit `5`)
- the file has expired, at the plan or pre-deploy stage (exit `5`). The post-deploy and post-verify stages print a
  warning and go on.
- the download fails (exit `7`), or Iltero Platform's answer is not a signing keys file the CLI accepts (exit `4`)

At the post-deploy and post-verify stages, the message then says that the deployment has already run and that the
stage is not recorded, and what to do next. To avoid a download after the apply, run
[`keys fetch`](#iltero-keys-fetch) before the apply and set `ILTERO_SIGNING_KEYS_FILE`.

Every stage after the plan stage also reads and verifies the unit's record under `--out` before it connects. The
post-deploy stage does so only when a record is there. The stage refuses:

- no record at the pre-deploy or post-verify stage (exit `5`). The message says to run the plan stage first.
- a record that fails its checks (exit `9`)
- a record written by a local run (exit `9`). At the pre-deploy stage, such a record exits `5` instead.
- a record for another environment than `--environment` (exit `9`)
- a record of another unit than `--unit` (exit `9`)

Once Iltero Platform answers, the stage also refuses:

- a record that belongs to another run than the one the job is in (exit `9`). The message says to give a new folder with
  `--out`.
- a record of another commit than the one of the CI job (exit `9`)
- a record that disagrees with Iltero Platform's answer about whether the environment is production (exit `9`)

Before it evaluates, `iac check` verifies the signed assertion bundle of the run. It stops and writes nothing when the
bundle does not verify (exit `9`), or when this CLI is older than the oldest version the run allows (exit `4`). A
pre-release counts as older than its release. The signing keys file must list the key that signed the bundle, and must
not list it as revoked (exit `9` otherwise). When the run requires scanners, the plan stage verifies the run's scanner
check mapping the same way (exit `9`). It never falls back to the mapping Iltero ships. An answer the CLI cannot read is
a malformed answer (exit `4`).

A tracked run also refuses the following:

- A working tree that is not at the commit of the CI job (exit `8`).
- A CI job that names no repository, in a checkout with no `origin` remote (exit `8`).
- A non-empty `redaction.exempt_paths` (exit `2`).
- A project that leaves out a stage the run expects (exit `2`). The CLI writes nothing. It also refuses when the run
  expects `post_verify` and the IaC tool cannot read its resources back (exit `2`).

The run's enforcement mode, not `--advisory`, decides whether a failed or undecided check fails the step at the plan and
pre-deploy stages. See [Pre-deploy stage](#pre-deploy-stage).

When the run expects `pre_deploy` and the unit's record under `--out` has no pre-deploy stage, the post-deploy stage
still records the apply. It then prints an error saying that the record holds no evidence that the change was approved
before it was applied. The process exits `9`. With `--upload`, it still sends the record.

The record carries the run id. When the run ends, Iltero Platform signs a [run statement](#run-statement). Given that
statement, `record verify` can raise the record's trust level.

The pre-deploy stage also downloads the approvals, the earlier evaluations, the [commit review][commit-review]
(`commit_review`) and the details of the job that applies the change (see [Pre-deploy stage](#pre-deploy-stage)). The
commit review says whether every commit the change ships was reviewed. A reply for another run, stage, stack,
environment or change is refused (exit `9`). A fact that holds a value that looks like a secret stops the stage (exit
`5`), because the CLI would have to hide it. When the download fails, the stage stops (exit `7`) and never checks the
change without them. A fact the CLI cannot get is marked unknown, so an assertion that needs it comes out undecided.

[commit-review]: https://docs.iltero.com/schemas/documents/common/record/server-reply/commit-review

Every stage after the plan stage refuses a record of another run (exit `9`). In a project that is not linked, each
refuses a record of a tracked run (exit `9`).

With `--upload`, `iac check` sends, at post-deploy and post-verify, the unit's resource identities document first. It
then sends the unit's record, then the stage's evaluation results. When Iltero Platform refuses what was sent, the
stage exits `7`, or `9` when what was sent does not match the run, or `5` when it is too large. The message names the
reason. An answer to the record or a result that is not for what was sent exits `4`. The CLI does not send a record
that fails its integrity checks (exit `9`), or a record of another run than the one of this job, or a record whose
latest stage or unit is not this job's (exit `9`). It keeps each answer under `units/<unit>/<stage>/uploads/`, named
by its submission id. After a re-run of a job, `iac check` says how many results were sent again. The exit code is the
higher of the stage's and the upload's, in the order of the exit code table.

An attempt is one execution of a pipeline run. Running the job again starts a new attempt. When Iltero Platform keeps a
different record of the same unit and stage from the same attempt, the CLI goes on with the upload. It then prints an
error and exits `7`, in a first attempt and in a re-run. It does the same for a different resource identities document
at post-deploy. Find out what sent the other document before you rely on the run's records. When only an earlier attempt
sent a different one, the exit code does not change. A different evaluation result from the same attempt is a warning,
and does not change the exit code either.

#### A stage the run does not expect

A run can leave the pre-deploy or the post-verify stage out. The plan stage's record then lists that stage as out of
scope, with the reason `environment_policy`. `iac check --stage pre_deploy` or `--stage post_verify` then asks for a run
token as usual and learns that the run does not expect the stage. When the answer and the record agree, the stage exits
`0`. It checks nothing, adds nothing to the record, and stores and uploads nothing. It reads none of the stage's input
files, such as `--plan`, `--saved-plan` or `--apply-log`.

In an image deploy run, the run can leave out only the post-verify stage. The pre-deploy stage's record then lists it
as out of scope, with the reason `environment_policy`. `image check --stage post_verify` does the same as `iac check`,
with the same output, JSON object and refusals. It reads none of `--cluster-id`, `--workload-before-pods-listing`,
`--workload-after-pods-listing`, `--pods` or `--pod-owners`.

The stage still reads and verifies the unit's record before it connects, as every stage after the plan stage does. A
record that already holds a later stage is refused (exit `5`). In a project that is not linked, a post-verify stage
that the record leaves out is refused (exit `5`), and the message gives the record's reason.

The text output says that the run does not expect the stage, and that nothing was checked, added to the record, stored
or uploaded. With `--store`, a line reads "--store did nothing. The stage is out of scope and adds nothing to the
record." With `--upload`, a line reads "--upload did nothing. The stage is out of scope and adds nothing to the record."
When the CLI could not compare the job's own number with the job Iltero Platform verified, a warning on stderr says so.

With `--format json`, the stage prints one object. It has no `verdict`, `evidence_status` or `outcome`, because no
check ran.

| Key | Value |
| --- | --- |
| `stage` | The stage asked for: `pre_deploy` or `post_verify`. |
| `unit` | The unit. |
| `run` | `{id, opened_by}`: the run's id and who opened it, as the record names them. |
| `in_scope` | `false`. |
| `record` | The path of the unit's `car.json`. |
| `record_digest` | The digest of `car.json` as the CLI read it, such as `sha256:…`. |
| `expected_stages` | The stages the run expects, in the order they run. |
| `left_out_by` | `environment_policy`. |
| `server_time` | When Iltero Platform answered, by its own clock. |
| `ci_job` | `{provider, run_id, attempt, job_id}`: the CI job Iltero Platform verified. `provider` names the CI system that ran the job, such as `github_actions`. `attempt` or `job_id` is `null` when Iltero Platform names none. |
| `exit_code` | `0`. |
| `store`, `upload` | `null` when the option was not given. Otherwise `{"ran": false, "exit_code": null, "lines": [LINE], "warnings": [], "error": null}`, where `LINE` is the line the text output prints. |
| `signing_keys_file` | As in the JSON object of a stage that ran. See [Output](#output). |

#### Example

```yaml
permissions:
  id-token: write
steps:
  - run: iltero iac check --stage plan --plan plan.json --environment production --out out --upload
```

#### Exceptions Iltero Platform serves

An exception says that an assertion does not have to hold for some resources in one environment, between two times.
In a tracked run, the plan stage applies the exceptions that the run provides, and no others. The CLI never requests or
approves one. In an image deploy run, the pre-deploy stage applies the exceptions instead (see
[Exceptions in an image deploy run](#exceptions-in-an-image-deploy-run)).

For each failed check, the plan stage looks for the exception that covers it. The exception must be for the run's
environment and for the same assertion, at the same version and document. It must name the resource by its plan
address in the same unit. It must be in force at the stage's reference time, from `valid_from` up to and including
`expires_at`, and approved by then. A covered result stays `fail` in the record. The stage lists it in the record
under `stages.plan.served_exceptions.excepted_failures`, with its assertion, resource, evaluator (`engine`) and the
exception's id (`exception_id`).

A failed check is covered in full when an exception covers every evaluator's failure of it, and every other evaluator
passed it or found that it did not apply. When an exception covers every failed check in full, the stage's verdict is
`not_met` with the reason `every_failure_excepted`. The outcome is `checks_not_met_excepted`, and the step passes
(exit `0`). "Next:" says "Fix the failed checks before the exceptions that cover them expire." A failed check that no
exception covers in full fails the step (exit `1`). An exception never lowers another code: a check that could not be
decided still exits `3`, and a check that was not run still exits `6`.

When no exception covers a failed result, but one is about its assertion and resource, the stage prints a warning on
stderr. The warning reads "An exception the server sent is about ASSERTION for RESOURCE, but it does not apply in
this run: REASON. The failure stands." The reason is one of these:

| Reason | When |
| --- | --- |
| it is not in force yet | The exception starts after the reference time. |
| it has expired | The exception expired before the reference time. |
| it was approved for another version of the assertion | The exception names another version or document of the assertion. |
| it was approved after this stage started | The exception was approved after the reference time. |

The stage keeps a copy of the exceptions as `units/<unit>/plan/served-exceptions.json`, in canonical JSON. The copy is
not redacted. The record's `stages.plan.served_exceptions` names the copy by `digest` and `copy_path`, and lists
`excepted_failures`. It is `null` at every other stage and in a local run.

`record verify` checks the kept copy and the failures the record says it covers. See
[`iltero record verify`](#iltero-record-verify).

#### Storing the record and its files

With `--store`, `iac check` keeps the unit's record (`car.json`) and every file in the record's evidence list in the
run's storage. The storage is in your own cloud account. The CLI writes to it with
the pipeline's own cloud credentials, never with an Iltero credential. On AWS, it reads the standard AWS credential
chain. It ignores the `endpoint_url` setting of an AWS configuration file and the `AWS_ENDPOINT_URL` environment
variables.

`--store` needs the client of the storage's cloud. For AWS, install it with `pip install 'iltero-cli[aws]'`. Without
it, `--store` stops with exit `2` before the stage runs. Storage in a cloud the CLI cannot write to also stops with
exit `2`.

Each file is one object in the run's folder, stored with its media type at `<sha256 hex>/<path the record cites>`.
`<sha256 hex>` is the SHA-256 digest of the file's bytes, as 64 lowercase hexadecimal digits. The record is stored at
`<sha256 hex>/car.json`, under the digest of its own bytes. Two paths with the same bytes are two objects. A reader of
the record finds each file by the digest and path the record names. The CLI stores the record last, so a record in
storage means every file it cites was stored before it. To read the files back, use
[`storage fetch`](#iltero-storage-fetch).

Before it stores anything, the CLI checks what it reads under `--out`:

- Each cited file must have the digest and size the record names (exit `9`).
- `car.json` must hold the standard (canonical) encoding of its record (exit `9`).
- The record must be of this job's run (exit `9`).
- The record and the files it cites must hold at most 512 MiB together (exit `5`).

The store runs after the stage and before `--upload`. Both options may be given. When the run has no storage,
`--store` stores nothing and prints a warning, the files stay under `--out`, and
the exit code is unchanged. A store that fails exits `7`, and the message says when the storage may hold only some of
the files. Storing again is safe, because a file already there is kept. The exit code is the highest of the stage's, the
store's and the upload's, in the order of the exit code table.

When the store succeeds, `iac check` prints how many files were new and how many were already there. It also prints
the name of the record's object: the run's folder in the storage followed by `<sha256 hex>/car.json`, where
`<sha256 hex>` is the record's digest. The CLI does not compare the content of a file already there.

The record does not name where each file is stored or how long it is locked.

On AWS, the storage is a folder in an Amazon S3 bucket that uses S3 Object Lock. The bucket and its AWS KMS (Key
Management Service) key must be in the pipeline's own AWS account, the account the CI role is in. The CLI uploads each
file with an Object Lock in compliance mode, and encrypts it with the storage's KMS key when the storage names one. A file
already there is kept, and its lock is extended when needed. Any refusal from AWS exits `7`. So does a refused identity
request, such as one with expired credentials, and a bucket that does not exist.

The pipeline's AWS role needs these permissions:

| Permission | Resource | Used to |
| --- | --- | --- |
| `s3:PutObject` | Objects in the run's folder | Store each file |
| `s3:PutObjectRetention` | Objects in the run's folder | Lock each file, and extend the lock of a file already there |
| `s3:GetObjectRetention` | Objects in the run's folder | Read the lock of a file already there |
| `kms:GenerateDataKey` | The bucket's KMS key | Encrypt each file, whenever the bucket encrypts with a KMS key. That includes a bucket whose default encryption is SSE-KMS when the storage names no key. |

The CLI also calls `sts:GetCallerIdentity`, which needs no permission, to learn the pipeline's account. It learns the
bucket's region from S3's answer to `HeadBucket`, which names the region even when S3 refuses the request. So
`s3:ListBucket` is not needed.

### Local check

In a project that is not linked, `iac check` runs in a local run and never connects to the network. `--local` has
no effect there.

In a linked project, `--local` checks a plan on a developer's machine. It uses the project's own assertions, as in a
project that is not linked, and never connects. The record says the run was opened locally
(`run.opened_by: local`). It is a local record and cannot be uploaded. `iac check` prints "This is a local
check. Its record is a local record. No server holds it, and it cannot be uploaded."

`--local` also runs in a CI job that a pull request started, to preview the plan check before the merge. On GitHub
Actions, that is a job started by a `pull_request` or `pull_request_target` event. The preview needs no identity token
(`id-token: write`) and never connects. Its record is the same as any local check. `iac check` prints a notice that
this is a preview of the pull request, that it is a local check, and that its record is a local record that cannot be
uploaded.

A preview is not a merge gate. The pull request can change the assertions and the configuration it checks, so only the
check in a tracked run after the merge counts.

`--local` is refused (exit `2`):

- in a CI job that a pull request did not start, such as a deployment after a merge, even when it names the pull
  request it merged
- in a merge queue job (GitHub's `merge_group` event), which is not a pull request preview
- under a CI system the CLI cannot name, because it cannot tell what started the job
- with `--upload` or `--store`
- at the pre-deploy stage, which runs only in a tracked run
- at the post-deploy and post-verify stages, because `--local` checks a plan only

### Pre-deploy stage

The pre-deploy stage is the approval gate before the apply. It reads the unit's record and checks the change against
the approvals, the earlier evaluations, the commit review and the details of the job that applies the change, which
it downloads from Iltero Platform. It runs the pre-deploy assertions of the tracked run, such as the starter
`ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED`. The starter `ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED` holds when the
commit review's outcome is `reviewed`. When the review is unknown, the assertion is undecided with the reason
`not_supplied_by_the_server`. The starter `ILT.COMMON.CHANGE.APPROVAL.BOT_COMMITS_REVIEWED` applies to a change with
a commit by a bot, or by an account the git host does not link to a person. A bot is an app, or a machine user the
organization listed. The assertion holds when every commit was reviewed through a pull request, or when a person who
did not start the run and is not an author of the change approved the change or the run.

The starter `ILT.IAC.CHANGE.APPROVAL.ACCESS_CHANGE_APPROVED` applies in any environment to a change to IAM access, KMS
keys, security groups or network ACLs (access control lists). The starters
`ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED` and `ILT.IAC.CHANGE.APPROVAL.ACCESS_CHANGE_APPROVED`
count an approval only when Iltero Platform says the approver is not an author of the change. An author of the change is
anyone who wrote or committed one of its commits, or opened its pull request. When the commit review is unknown, or did
not judge every commit, Iltero Platform cannot say that an approver is not an author. No approval counts, and the
assertion fails. The CLI refuses an answer from Iltero Platform that holds an approval it marks as given by an author
when the run's settings do not count such approvals (exit `4`).

The starter `ILT.COMMON.CHANGE.SOURCE.ALLOWED_PIPELINE` holds when the job that applies the
change ran from a pipeline definition its environment allows. A pipeline definition is the CI workflow file the job's
steps came from. When it is unknown, the assertion is undecided with the reason `not_supplied_by_the_server`. The stage
refuses a reply that names another CI job than the one running the stage (exit `9`).

The stage runs only in a tracked run. A project that is not linked, and a `--local` check, cannot run it (exit `2`).
No local file can supply an approval.

The record (`car.json`) describes each unit's change under `change`. The record keeps the stage's inputs under
`approvals`, `commit_review`, `apply_job_details` and `apply_job_timing`. For the fields, see the record format in
[`iltero-schemas`](https://github.com/ilterohq/iltero-schemas). The [commit review][commit-review] format describes
every field of the review. A part Iltero Platform did not supply is kept as `{"__unknown": true, "reason":
"not_supplied_by_the_server"}`, and an assertion that reads it is undecided.

The stage always evaluates six built-in assertions about the job that applies the change. They read
`apply_job_details`, `apply_job_timing` and `replan_check`. No exception covers them.

| Assertion | Title |
| --- | --- |
| `ILT.IAC.CHANGE.TIMING.PLAN_AGE_WITHIN_LIMIT` | The apply job started within the plan age limit, counted from when the plan check was recorded |
| `ILT.IAC.CHANGE.APPROVAL.APPROVED_AFTER_PLAN_CHECK` | A person approved the apply job after the plan check was recorded, and no one approved it earlier |
| `ILT.IAC.CHANGE.CONTENT.PLAN_FILE_MATCHES` | The apply job sent the same saved plan file that was checked |
| `ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES` | The apply job reports that its saved plan file holds the plan that was checked |
| `ILT.IAC.CHANGE.CONTENT.CHECKED_PLAN_IS_RUN_PLAN` | The plan checked before the apply is the plan recorded for this run |
| `ILT.IAC.CHANGE.CONTENT.REPLAN_MATCHES` | The new plan the apply job reports has the same resource actions as the checked plan, though values are not compared |

The second, third, fourth and sixth assertions do not apply when the apply job's details say that one job both plans and
applies the change. When the details are unknown, the stage cannot tell. All six are then `unknown` with the reason
`not_supplied_by_the_server`, the stage's verdict is undecided, and the stage exits `3`.

The fourth assertion passes when the plan the apply job reported has the plan stage's plan digest, digest rule version
and IaC tool. It shows what the job reported, not which plan the job applies. When the details say that the job reported
no rendered plan, the assertion is `unknown` with the reason `rendered_plan_not_sent`. This CLI refuses that case
earlier (exit `2`), but a record written by another tool can carry it.

The sixth assertion passes when `change.replan_check` lists no difference between the re-plan and the checked plan
(see [A later job applies the plan](#a-later-job-applies-the-plan)). When a record says that no re-plan was compared
(`{"outcome": "not_compared"}`), the assertion is `unknown` with the reason `replan_not_compared`. This CLI refuses
that case earlier (exit `2`), but a record written by another tool can carry it.

Advisory mode never lowers the stage's code when a check the stage lists under `checks_enforced_in_advisory_mode` ends
other than `pass` or `not_applicable`. An undecided one counts too. So an advisory pre-deploy stage exits `3` too, or a
code that ranks higher. In a local run, the list is these six checks. In a tracked run, it also holds the checks the run
names, so it is never shorter. The post-deploy and post-verify stages always enforce, so the field is `null` there.
`record report --exit-with-record` applies the same rule, from the list the stage names.

The pre-deploy stage fixes the change for the run. After that, the CLI refuses a new plan for that unit (exit `5`).
Units can be planned, approved and applied one after another into the same `--out`. Run the pre-deploy stage once for
each unit, with `--unit`, after its plan stage.

When the project has a [units file](#units-file), the run's first stage records the file's path and digest in the
run's `run.json`, with its units in deploy order. Each unit is listed as `{name, directory, depends_on}`, where
`directory` is the unit's `working_directory` in its plain form, such as `units/app` for `./units/app`. The record
names the same file and units under
`units_file`. A later stage in the same `--out` refuses a changed units file (exit `5`).

Pre-deploy takes the commit, the environment and the checked plan from the record. It refuses the run, and leaves
the record unchanged, when:

| Condition | Exit |
| --- | --- |
| No plan-stage record exists for the unit | `5` |
| The record already has a pre-deploy or post-deploy stage, or does not expect a pre-deploy stage, such as a record of a local run. The message gives the record's reason. When the run leaves the stage out, the stage exits `0` instead (see [A stage the run does not expect](#a-stage-the-run-does-not-expect)). | `5` |
| A unit was planned, or planned again, after an earlier pre-deploy stage fixed the change | `5` |
| The project's stage settings changed since the plan stage | `5` |
| `--environment` differs from the record's environment | `5` |
| The redaction policy changed since the plan stage | `5` |
| The record is not one this version can read | `5` |
| The record fails its integrity checks, such as a `change.digest` that does not match its change type, unit, environment and plan | `9` |
| A file the record cites, or a count, verdict or status in the record, changed since the plan stage wrote it | `9` |
| The `--saved-plan` file is missing, cannot be read, or is a link. The CLI refuses it before it sends any request. | `5` |
| `--saved-plan` is not the saved plan file the plan stage checked. The CLI checks it before it sends any request. This check catches a mistake, such as a plan file from another run. The message reads "--saved-plan: This file (DIGEST) is not the saved plan file the plan stage checked (DIGEST). Give the pre-deploy stage the saved plan file the plan stage was given." | `9` |
| `--plan` holds another plan than the plan stage checked. The CLI checks it as soon as the run token arrives, before it fetches the reply or the bundle. The message reads "--plan: This plan's content differs from the plan the plan stage checked. Render it from the saved plan file the plan stage was given." | `9` |
| `--plan` was read by another IaC tool or digest rule than the plan stage's plan. The message reads "--plan: This plan was read as TOOL with digest rule VERSION, but the plan stage read its plan as TOOL with digest rule VERSION. Use the same IaC tool and digest rule as the plan stage." | `9` |
| `--plan` is not given. The CLI refuses it before it sends any request. The message reads "The pre-deploy stage requires --plan. Give the plan the IaC tool renders from the saved plan file the job will apply. For example, run `terraform show -json PLANFILE`." | `2` |
| A later job applies the plan, and `--replan` is not given. The message says to add `--replan` with the new plan, as JSON. | `2` |
| The `--replan` file cannot be read as a plan, or names no time or no version of the IaC tool that wrote it | `5` |
| The re-plan is not newer than the plan the plan stage checked, by the time the IaC tool wrote into each. The CLI reads the checked plan's time from the copy the plan stage kept. The message reads "--replan: This plan is not newer than the plan the plan stage checked. Plan the change again in the apply job and give that plan." | `5` |
| The re-plan was made after the pre-deploy stage started, by the runner's clock. The message names both times and asks you to check that the runner's clock is right. | `5` |
| The record keeps no copy of the plan the plan stage checked to compare the re-plan's time with, or the kept copy is not the file the record names | `9` |
| A later job applies the plan, and the plan stage was given no `--saved-plan`. The message says to run the plan stage again with `--saved-plan`. | `5` |
| The details of the apply job do not match this run | `9` |
| In a tracked run, the CLI cannot list the resources `--plan` names, such as a plan that names more than 100,000 distinct current and previous resource addresses, or the request that sends their digests would be larger than 16 MiB. The CLI refuses before it fetches the reply. | `5` |

#### A later job applies the plan

Every pre-deploy stage needs `--plan`. When Iltero Platform says that a later job applies the plan, or cannot tell
which job applies it, that job gives the pre-deploy stage all the files it applies from:

- `--saved-plan`, the saved plan file the job will apply. The CLI compares its SHA-256 digest with that of the saved
  plan file the plan stage checked, and refuses another file (exit `9`). The assertion
  `ILT.IAC.CHANGE.CONTENT.PLAN_FILE_MATCHES` checks the same. When the job gives no
  `--saved-plan`, that assertion does not pass.
- `--plan`, the plan the IaC tool renders from that saved plan file, such as with
  `terraform show -json PLANFILE`. The CLI checks that it is the plan the plan stage checked, read by the same IaC
  tool and digest rule. This check catches a mistake, such as a plan rendered from another file. The assertion
  `ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES` checks the same.
- `--replan`, a new plan the pipeline gives from the apply job, made just before the job applies the saved plan
  file, such as with `terraform plan -out REPLANFILE` and `terraform show -json REPLANFILE`. The CLI compares it with
  `--plan` by the resources each plan acts on. For each resource it compares the actions, and whether the plan
  imports or moves it. It does not compare attribute values. The re-plan must be newer than the checked plan, and no
  later than the start of the pre-deploy stage.

The CLI records the result of the comparison in `change.replan_check`, and each input of the stage carries the same
value. It names the IaC tool and its version, the time the tool wrote into the re-plan (`replanned_at`), how many
resources each plan acts on, and each difference with its kind: `added`, `removed` or `actions_changed`. Each
difference names the resource's address as the record's redaction policy leaves it. `differences_count` is the number
of differences. The assertion `ILT.IAC.CHANGE.CONTENT.REPLAN_MATCHES` passes when it is
`0`. The record never keeps the re-plan itself, and the CLI never uploads or stores it. The field is `null` when no
re-plan was compared.

The comparison is what the pipeline reports. The record keeps no copy and no digest of the re-plan. So the record
cannot show that the re-plan was made in the apply job, after the approval, against the current state, or from the
same configuration and variables. `record verify` checks again only the checked plan's side of the comparison, from
the copy of the plan that the plan stage kept. A difference whose address the redaction policy hides is named by a
redaction marker in place of the address.

The CLI reads all three files before it sends any request, once it knows the stage is in scope. A stage the run
does not expect reads none of them. It checks `--saved-plan` before it sends any request, and
`--plan` as soon as the run token arrives, before it fetches the reply or the bundle. A later job can show that it
applies the checked plan only when the plan stage was given `--saved-plan`.

In a tracked run, the pre-deploy stage also sends Iltero Platform a digest of each resource address that `--plan`
names, keyed with the run's key as in [Digests](#digests). It never sends the addresses themselves.

In a run that plans and applies in one job, `--saved-plan` and `--replan` are optional. A pipeline can give them in
every run. In such a run, the CLI still reads `--replan`, then sets it aside. It compares nothing,
`change.replan_check` is `null`, and the re-plan assertion does not apply.

When Iltero Platform cannot supply the details of the apply job, `--replan` is optional. A re-plan given then is
compared and recorded, and the re-plan assertion is `unknown` with the reason `not_supplied_by_the_server`.

Write the re-plan into a temporary folder, apart from the saved plan file. Apply the saved plan file the plan stage
checked, never the re-plan.

```bash
replan_dir="$(mktemp -d)"
terraform show -json tfplan > tfplan.json
terraform plan -out "$replan_dir/replan" && terraform show -json "$replan_dir/replan" > "$replan_dir/replan.json"
iltero iac check --stage pre_deploy --saved-plan tfplan --plan tfplan.json --replan "$replan_dir/replan.json" \
  --out ./assurance
terraform apply -json tfplan > apply.ndjson
```

A re-run attempt of a pipeline that plans and applies in one job needs `--saved-plan` and `--replan` at the pre-deploy
stage, and a plan stage that was given `--saved-plan`. Otherwise, start a new pipeline run.

### Post-deploy stage

The post-deploy stage reads the applied plan, the apply log and the state. It always evaluates the built-in
assertion `ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES`, which holds when the applied plan is the
checked plan. If another plan was applied, the assertion fails. Post-deploy assertions in the project run too.

In a local run whose plan stage was given no `--saved-plan`, the assertion compares the two plans without
their hidden values. The CLI hides:

- the values the IaC tool marks as sensitive, and the paths that `redaction.additional_paths` names
- provider settings, such as a region or a role written in the configuration
- fixed values the plan repeats from the configuration, such as constants, variable defaults and the values given to
  variables
- the text of each problem a Terraform check reports
- provisioner settings
- the settings of a resource that is configured but has no instance in the plan
- values that look like credentials, and the values of a resource setting named like `password`. The names you choose
  for modules, variables, outputs and arguments stay visible
- any text that contains a sensitive value of 8 or more characters

Two AWS settings are named like a credential but stay visible when they hold one of a few public words. These are
`http_tokens` under the `metadata_options` of an instance, a spot instance request, a launch template or a launch
configuration, with `optional` or `required`, and the `authorization` of an `aws_api_gateway_method`, with a word such
as `AWS_IAM`. Any other value in them is hidden. A public word is hidden too when Terraform marks it sensitive, or when
`redaction.additional_paths` names the setting.

An applied plan that differs from the checked plan only in a hidden value therefore passes. Give `--saved-plan` at the
plan and post-deploy stages to compare those values too. The assertion then also compares the digests of the two saved
plan files.

In the messages kept from the apply log, the CLI also hides any text that contains a value of 8 or more characters
that the state marks as sensitive, such as a password generated during the apply.

Post-deploy takes the commit, the environment and the checked plan from the record. It does not accept `--advisory`.
The CLI never stores the state, because it holds every value of every resource. The record keeps the resource
identities, and names the state by its [state digest](#digests).

Before it evaluates anything, post-deploy refuses the run, and leaves the record unchanged, when:

| Condition | Exit |
| --- | --- |
| No plan-stage record exists for the unit (an unbound apply) | `8` |
| The files do not come from the same apply | `5` |
| In a local run, the state is one the CLI cannot redact (see [Digests](#digests)) | `5` |
| The apply log shows changes but not when the apply started, or the plan stage ran after the apply started | `5` |
| The apply started before the re-plan that the pre-deploy stage recorded was made. Give the apply log of the apply that followed the re-plan. | `5` |
| The apply log holds both the counts of a finished apply and an error | `5` |
| The apply log reports an operation after an error | `5` |
| The deployment names an address the redaction policy hides | `5` |
| The files come from a different infrastructure-as-code tool than the checked plan | `5` |
| The record already has a post-deploy stage, or does not expect one | `5` |
| `--saved-plan` was given at one stage only, or the redaction policy changed between stages | `5` |
| The project's stage settings changed since the plan stage | `5` |
| `--environment` differs from the record's environment | `5` |
| The record is not one this version can read | `5` |
| The record fails its integrity checks, such as a `change.digest` that does not match its change type, unit, environment and plan, or a pre-deploy stage that counted or approved another change | `9` |
| A file the record cites, or a count, verdict or status in the record, changed since the plan stage wrote it | `9` |

Post-deploy checks the redaction policy first. A run under another policy than the plan stage's is refused before
the files are compared, and leaves no note. For refusals that matter as evidence, the CLI writes a note under
`units/<unit>/refused-attempts/`. A later successful post-deploy run lists earlier refusal notes for the same record
A refusal note, and the note of an unbound apply, name each file given to post-deploy by its name. A state the CLI
cannot redact leaves a note whose `check.id` is `state_not_named`.

Each stage exits on its own result. A failure at an earlier stage stays in the record but does not fail post-deploy.
The record's top-level verdict combines every stage.

When the apply log reports an error, post-deploy prints a warning. The warning says that the apply failed, and gives the
number of errors in the log. When the log was cut short, the warning says that the log does not show whether the apply
finished. Neither warning changes the exit code. `record verify` and `record report` say the same about the apply.

Terraform ends an apply log with its counts of the changes when the apply finished, and with its errors when the apply
stopped. A log that ends with neither was cut short, for example when the job was cancelled. Its record keeps the
unknown marker in place of the counts.

An apply log can lose messages. It loses them when lines are damaged, when it was cut short, or when it saw an
operation start and never saw it end. In such a log, a change the log never saw start may still have run, so the CLI
never records it as not attempted. The CLI then settles the change from the
state: applied or failed, or unknown when the state cannot tell. It refuses a replacement that the state cannot settle
(exit `5`). A deposed object is an old copy that a replacement set aside. When it is gone from the state, the CLI
records its delete as applied. When it is still there and the log never saw its delete start, the outcome is unknown.

#### State not read

Give `--state-unreadable` in place of `--state` in two cases:

- Terraform could not read the state after the apply, for example because `terraform show -json` failed.
- A failed apply could not save the state. `terraform show -json` can then still print an older state. Do not give that
  older state to `--state`.

Give exactly one of `--state` and `--state-unreadable` (exit `2` otherwise). `--apply-log` is still required.

Only the state holds the sensitive values created during the apply, such as a generated password. Without the state, the
CLI hides the text of every message it keeps from the apply log. The record still shows each message's severity and
resource address.

The stage then records the apply from the apply log alone, and holds it to the applied plan only. The record says that
the state was not read:

- A change that only the state could have settled is recorded as unknown.
- The record names no resource identities.
- The built-in binding assertion still runs. `record verify` still states its answer on the Plan binding line. Exit
  `6` does not mean that the binding assertion passed: read the Plan binding line.
- An assertion that reads the state after the apply, such as one on `deployment.apply.state.tool`, comes out
  `unknown`, with the reason `state_not_read`.
- The stage's coverage names one gap of kind `state_not_read`. The stage exits `6` whatever its assertions found. Its
  verdict is `incomplete`, or `not_met` when a check failed, and its evidence has gaps with the reason
  `state_not_read`. No option lowers this. `record verify` and `record replay` compute it again.
- A post-verify stage after it is refused (exit `5`), because the record names no identities to read back.

The CLI cannot tell whether Terraform really could not read or save the state. The switch is the pipeline's statement.
The record says that the state was not read, and does not say why.

Terraform normally writes a file named `errored.tfstate` when it cannot save the state. The following script gives
`--state-unreadable` when that file exists or when `terraform show -json` fails. Start from a folder that holds no
`errored.tfstate` from an earlier apply.

```bash
terraform apply -json tfplan > apply.ndjson
if [ ! -e errored.tfstate ] && terraform show -json > state.json; then
  iltero iac check --stage post_deploy --plan tfplan.json --apply-log apply.ndjson --state state.json --out ./assurance
else
  iltero iac check --stage post_deploy --plan tfplan.json --apply-log apply.ndjson --state-unreadable --out ./assurance
fi
```

A record is not signed. Anyone who can write under `--out` between the two stages can change the record and its
files consistently. Keep `--out` where only your pipeline can write.

### Post-verify stage

The post-verify stage checks that the deployed resources still match what the apply left. Drift is a resource
changed or deleted since the apply, such as a setting changed by hand. The stage reads two refresh-only plans. A
refresh-only plan is Terraform's reading of every resource in the state, taken from the cloud without changing
anything.

Take both readings in the same job, after the post-deploy stage, at least `--minimum-interval-seconds` apart:

```bash
terraform plan -refresh-only -lock-timeout=5m -out first
terraform show -json first > first.json
sleep 60
terraform plan -refresh-only -lock-timeout=5m -out second
terraform show -json second > second.json
iltero iac check --stage post_verify --refresh-plan first.json --refresh-plan second.json --out ./assurance
```

A resource has drifted when the second reading, the latest, shows it changed or deleted since the apply. A resource
that differed in the first reading but not in the latest is listed in the record, but not as drifted.

One difference does not count as drift. After an apply, Terraform's AWS provider can report a resource without tags as
changed, although nobody changed it. The state says the tags are not set, and the reading says they are empty. The
record lists a resource with only this difference, but not as drifted. The resource counts as drifted when anything
else about it differs or cannot be compared.

The stage always evaluates the built-in assertion `ILT.IAC.DEPLOYMENT.DRIFT.NO_DRIFT`, which fails when any resource
drifted. Post-verify assertions in the project run too. A failed assertion exits `1`. The stage refuses `--advisory`.

With `--no-fail-on-difference`, a failed drift check exits `0`. The result says "Only the drift check failed, and
--no-fail-on-difference lets the step pass." A failed post-verify assertion of the project's own still
exits `1`. The stage's `summary.json` names the waiver in `waived`, which is `null` when nothing was waived. Its
`outcome` is then `checks_not_met_waived`, and its `exit_code` is `0`. A tracked run refuses the option (exit `2`),
so a failed check there always fails the step.

The record's `change` gains a `drift_check` section. It names the run, the change, the tool and its version, and how
many resources the readings covered. It gives the time and the given file digest of each reading, the minimum
interval, each drifted resource's address and whether it was changed or deleted (`differences`), and their number
(`differences_count`). It also lists, with the same two fields, each resource that differed in the first reading but
not in the latest (`first_reading_only_differences`). The record does not say why.

The section also lists the address of each resource that differed only by empty tags (`empty_tags_only_differences`).
`differences` leaves these resources out. A resource can be in both `first_reading_only_differences` and
`empty_tags_only_differences`. The CLI never stores the readings, because they hold every value of every resource. So
nobody can check from the record that nothing else differed.

Never upload or keep the readings as pipeline artifacts. They hold every value of every resource, including secret
values. Delete them when the stage ends. The record names them only by their
[given file digests](#digests), which are `null` in a local run.

The stage also keeps the identities that the second reading holds, as
`units/<unit>/post_verify/resource-identities.json`. The document names the state the second reading read by its
[state digest](#digests). In a local run, that digest ties the document only to the second reading's
`prior_state`. With `--upload`, it sends that document too. The record's own identities stay the ones the post-deploy
stage recorded. The document read back never replaces the post-deploy one.

Post-verify takes the commit, the environment and the change from the record. Before it evaluates anything, it refuses
the run, and leaves the record unchanged, when:

| Condition | Exit |
| --- | --- |
| `--refresh-plan` is not given exactly twice, `--minimum-interval-seconds` is outside 1 to 86400, or an option of another stage is given | `2` |
| The two readings are the same file, or are less than the minimum interval apart, or in the wrong order | `5` |
| The first reading is dated in an earlier second than the end of the apply or the post-deploy stage | `5` |
| A reading was taken by another tool than the apply, the two readings by different versions of it, or a reading is not a complete refresh-only plan | `5` |
| A reading does not hold exactly the resources the deployment left, so the state changed since. A resource the cloud no longer holds still counts, because the reading lists it as gone. An empty or partial reading is refused. | `5` |
| The record has no post-deploy stage, already has a post-verify stage, or does not expect one. When the run leaves the stage out, the stage exits `0` instead (see [A stage the run does not expect](#a-stage-the-run-does-not-expect)). | `5` |
| The post-deploy stage did not read the state after the apply, so the record names no resource identities. With `--state`, or with checks the plan stage postponed, the message says so. | `5` |
| The plan stage postponed checks and `--state` is not given | `5` |
| In a local run, the second reading's `prior_state` or `--state` is a state the CLI cannot redact (see [Digests](#digests)) | `5` |
| The record names the state by a digest made under another rule version than this CLI makes. The message says to run post-deploy and post-verify with one version of the CLI. | `5` |
| `--state` is not the state post-deploy read: its state digest, or the Terraform version it names, differs from what the record holds (see [Postponed checks](#postponed-checks)). Or the state holds no resource a postponed check is about, marks one tainted (the apply did not finish it), holds one without values, or holds a value that uses a key the CLI reserves for its redaction markers. | `5` |
| The project no longer has a postponed check's assertion as it was at the plan stage | `5` |
| The drift check or the identities name something the redaction policy hides | `5` |
| `--environment` or the redaction policy differs from the record's | `5` |
| The record fails its integrity checks | `9` |

Terraform dates a reading in whole seconds, from when the reading started. So the first reading may be dated in the
same second as the end of the apply or the post-deploy stage. A first reading dated in an earlier second is refused.

The same pipeline took the apply and both readings, so the drift check reports what that pipeline saw. It does not
cover resources outside the state, or values Terraform does not read back.

#### Postponed checks

When the plan stage postponed checks (see [Values known after the deployment](#values-known-after-the-deployment)),
post-verify checks each one again. It evaluates the same assertion for the same resource over the resource's values in
the state after the apply. The record never keeps that state, so give post-verify the same file post-deploy read, with
`--state`. The CLI computes the file's [state digest](#digests) under the record's redaction policy. It checks
that this digest, and the Terraform version the file names, are the ones post-deploy recorded (exit `5` otherwise).
The check is the same in both kinds of run.

In a local run, the digest is taken over the state with its hidden values replaced. So
post-verify also accepts a state that differs from the recorded one only in the following:

- the content of a hidden value: a value the policy hides, a value the state marks sensitive, or a string of 8 or more
  characters that equals one. The marker keeps why the value was hidden, its type and whether it is present. So a
  hidden value whose type changed, that became `null`, or that is now hidden for another reason, is refused.
- the top-level fields `format_version`, `terraform_version` and `checks` (the results of Terraform's checks). The CLI
  checks Terraform's version on its own.
- JSON formatting, the order of keys, and how numbers are written

Post-verify checks the postponed checks again over values redacted under the same policy. So a hidden value never
changes a check's result.

The CLI hides sensitive values before it evaluates anything, including a value that copies one the state marks
sensitive on another resource or in a sensitive output. The stage reports what it hid in `resource_redaction`.

```bash
iltero iac check --stage post_verify --refresh-plan first.json --refresh-plan second.json --state state.json \
  --out ./assurance
```

A settled check that fails makes the stage exit `1`, and `--no-fail-on-difference` does not waive it. A check that is
still undecided makes the stage exit `3`. Without an evaluator, post-verify records each postponed check as not
evaluated, with the reason `evaluator_unavailable`, as it does its own checks, and exits `6`. `--state` is accepted at
post-verify whenever post-deploy read a state, even when the plan stage postponed nothing.

### Output

`iac check` prints the checks that did not pass, then the stage's result. A check is one assertion about one subject,
such as one bucket.

Failures come first, grouped by resource. Each failure gives the assertion's title, why it failed, the suggested action
when the assertion has one, and the assertion id. Hand-written policy, or an assertion under a negation or an "any of",
gives the policy's own reason. Checks that could not be decided come next, grouped by their reason and marked `?`. When
every check of such a group gives the same detail, such as how to install the evaluator, the group says it once. The
list stops after 20 checks and names the summary file that holds the rest. A hidden value reads as hidden, and a value
too long to show is described by its length. A terminal without UTF-8 marks failures `FAIL` and separates the header's
counts with `-`. When every check passed or did not apply, the list is left out.

```text
2 failures · 1 check reached no decision

✗ aws_db_instance.payments
  Not met: An RDS instance keeps automated backups for at least seven days
  backup_retention_period is 3. It must be at least 7.
  Suggested action: Set backup_retention_period to 7 or more.
  ACME.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS

✗ aws_s3_bucket.logs
  Not met: An S3 bucket has its own public access block with all four settings turned on
  None of the 3 items in resource.related meets the assertion.
  ACME.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED

? 1 check reached no decision
  It needs values that only the server provides, such as the environment's class, the commit the continuous
  integration (CI) job ran on, the server's check of the build's attestation, or the details of the job that
  applies an infrastructure change.
  ACME.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS on aws_db_instance.payments
```

The result follows on stdout:

```text
Plan stage of unit root
✗ Checks not met. A required check failed. The step fails.
  12 checks: 9 passed, 2 failed, 1 could not be decided.
  Environment: production (named by this project, not verified)
  Record: assurance/units/root/car.json

Next:
  Fix the failed checks, then check the change again.
  For the full results, run: iltero record report assurance/units/root/car.json
```

The result has these parts:

1. The stage and the unit.
2. A mark, the stage's verdict, what the verdict means, and whether the step passes. The verdict comes from the
   record, never from the exit code.
3. How many checks the stage ran, and how they ended: passed, failed, could not be decided, postponed until after the
   deployment, did not apply, not run, or ended in an evaluator error. A stage with no check says "The stage ran
   no checks."
4. When the evidence has gaps, "The evidence has gaps:" and one sentence for each reason, the leading one first. The
   sentence about [checks only a server can decide](#checks-only-a-server-can-decide) names their assertions.
5. In a local run that names an environment, "Environment: NAME (named by this project, not verified)". The name comes
   from the command or the project's configuration. An image build or scan names none. In a tracked run, "The server
   opened run ID." When Iltero Platform classified the environment, a line says "The server classified the environment
   as production." or "… as a non-production environment." When the plan stage paired settings with a resource by index
   or key, a line gives their number.
6. The record's path, relative to the current directory when the record is under it.
7. "Next:", with what to do and the `iltero record report` command for the record. The command quotes the path only when
   it holds a space or a quote. It is left out when the step passes with every check met and the evidence whole. When a
   check failed and some required checks were not run, "Next:" also says "The checks that were not run also fail the
   step, even in an advisory run." When a check that advisory mode never waives kept the stage from passing, "Next:"
   says "Advisory mode does not waive the checks the stage lists in checks_enforced_in_advisory_mode, so they fail the
   step: CHECKS." CHECKS
   names them.

| Verdict | Mark | Words | Meaning |
| --- | --- | --- | --- |
| `met` | `✓` (`OK`) | Checks met | Every required check passed, did not apply, or was allowed to stay open. A check may stay open when it is postponed until after the deployment, when only a scanner can decide it and the run did not require a scanner result for it, or when it is one of the [checks only a server can decide](#checks-only-a-server-can-decide). |
| `not_met` | `✗` (`FAIL`) | Checks not met | A required check failed. |
| `not_met`, reason `every_failure_excepted` | `✗` (`FAIL`) | Checks not met | Every required check that failed is covered by an exception of the run; the checks still did not pass. |
| `undecided` | `?` | Checks undecided | A required check could not be decided. |
| `incomplete`, reason `not_evaluated` | `!` | Checks incomplete | The stage did not run every required check. |
| `incomplete`, reason `evaluator_failed` | `!` | Checks incomplete | An evaluator failed, so the stage did not run every required check. |

The mark in brackets is the one a terminal without UTF-8 shows. A step whose outcome is `nothing_required` or
`problem_after_recording` is marked `!`, whatever its verdict. A required check is one assertion the stage was required
to evaluate, about one subject in scope. An assertion that found no subject in scope ran all of its checks, because it
had none to run.

What the result says about the step follows from the `outcome` that `summary.json` keeps:

| `outcome` | When | The result says |
| --- | --- | --- |
| `checks_met` | The checks are met, and the evidence is whole. | The step passes. |
| `checks_met_with_gaps` | The checks are met, and the evidence has gaps. | The step passes, but the evidence has gaps. |
| `nothing_required` | The checks are met, but the stage was required to evaluate no assertion. | Nothing was checked. No assertion was required at this stage, so the step fails. |
| `checks_not_met` | A required check failed. | The step fails. |
| `checks_not_met_not_enforced` | A required check failed, and advisory mode lets the step pass. | The step passes because the run is advisory. The record keeps every failure. |
| `checks_not_met_waived` | Only the drift check failed, and `--no-fail-on-difference` was given. | The step passes because the failure is waived. The record keeps the failure. |
| `checks_not_met_excepted` | An exception Iltero Platform served covers every failed check in full. See [Exceptions Iltero Platform serves](#exceptions-iltero-platform-serves). | The step passes because an exception the server sent covers every failure. The record keeps every failure. |
| `undecided` | A required check could not be decided. | The step fails. |
| `undecided_not_enforced` | A required check could not be decided, and advisory mode lets the step pass. | The step passes because the run is advisory. The record keeps every undecided check. |
| `incomplete` | The stage did not run every required check. | The step fails. |
| `problem_after_recording` | The CLI found a problem after it recorded the stage, such as a run that expects a pre-deploy stage whose record has none at post-deploy. This holds whatever the verdict. | The step fails because of a problem the CLI found after it recorded the stage. The error message says what it is. |

For `problem_after_recording`, the CLI also prints the problem as an error on stderr, and exits with the problem's
code. `verdict` still holds the stage's verdict.

When `--store` or `--upload` fails the command after the result was shown, the text output ends with "The command
fails because a step after the stage failed. The error message says what it is."

The stage's `summary.json` keeps the result:

| Key | Value |
| --- | --- |
| `run` | `{id, opened_by}`. `opened_by` is `local` or `server`. A local run is not recorded by Iltero Platform, and the environment it names is the project's own, not verified. |
| `environment` | The name of the environment the run is for, or `null` when the run names none. |
| `unit`, `stage` | The unit and the stage. |
| `verdict` | The stage's verdict, as the record holds it. `value` is `met`, `not_met`, `undecided` or `incomplete`. `reason` is `not_evaluated` or `evaluator_failed` for an incomplete verdict, `every_failure_excepted` for a `not_met` verdict when an exception Iltero Platform served covers every failed check in full, and `null` otherwise. |
| `evidence_status` | Whether the evidence behind the verdict is whole, as the record holds it. `value` is `whole` or `has_gaps`. `reasons` lists every reason it has gaps, the leading one first, each with `reason`, `stage` and `detail`. |
| `outcome` | What the step did with the verdict. See the table above. |
| `exit_code` | The code the stage's step exits with, after `--advisory`, a waiver and a problem found once the stage was recorded. A later `--store` or `--upload` can still raise the command's code. |
| `enforcement_mode` | `enforcing`, or `advisory` with `--advisory` or when the run sets that mode. |
| `checks_enforced_in_advisory_mode` | The ids of the checks that stop the stage even in advisory mode, sorted. In a tracked run, the list also holds the checks the run names. In a local run, it is the fixed list. `null` at a stage after the deployment, which always enforces. |
| `production` | Whether Iltero Platform classified the environment as production, or `null` in a local run. |
| `status_counts`, `evaluations` | How many checks ended each way, and how many there were. |
| `failed_checks_excepted` | How many of the failed checks counted in `status_counts` an exception Iltero Platform served covers in full. `0` when none does. |
| `served_exceptions_applied` | `true` when the stage applied the exceptions Iltero Platform served it: the plan stage of a tracked IaC change, or the pre-deploy stage of a tracked image deployment. Otherwise `false`. |
| `checks_postponed` | How many checks the stage postponed until after the deployment. They are counted among `unknown` in `status_counts`. |
| `checks_only_a_server_decides` | The [checks only a server can decide](#checks-only-a-server-can-decide) that a local plan stage left open, as a list of objects with `assertion` and `subject`, both as in `findings`. They are counted among `unknown` in `status_counts`. Empty when there is none. |
| `settings_matched_by_inference` | How many settings the plan stage paired with a resource by index or key. A pairing can be wrong. `0` at every other stage. See [Related resources](#related-resources). |
| `subjects_in_scope`, `subjects_evaluated`, `assertions_required` | How many subjects were in scope, how many of them at least one assertion evaluated, and how many assertions the stage was required to evaluate. A subject in scope that no assertion applies to is counted in the first and not in the second. |
| `record`, `events` | The unit's record and the stage's events file. |
| `findings` | Every check that did not pass. |
| `problem` | `null`, or the message of a problem found once the stage was recorded. |
| `waived` | `null`, or why a failed check does not fail the step. |

Each finding under `findings` has `status`, `subject`, `assertion`, `title`, `why` (a list of sentences), `reason`,
`detail` and `remediation`. `status` is `fail`, `unknown`, `error` or `not_evaluated`. A check that passed or did not
apply is not a finding. `reason` is the reason code of a check that could not be decided, and `null` for a failure.
`detail` is what the runner added about that one check, or `null`. `remediation` is the assertion's suggested action
for a failure, or `null`. It is always `null` for a check that could not be decided.

With `--format json`, stdout carries one JSON object and nothing else. The CLI prints it last, after any `--store` and
`--upload`. It leaves out the lines a person reads, such as the run it opened or joined. Warnings and errors still go
to stderr. The object has these keys:

| Key | Value |
| --- | --- |
| `stage`, `unit`, `run`, `verdict`, `evidence_status`, `checks_only_a_server_decides`, `outcome`, `problem`, `waived` | As in `summary.json`. |
| `summary` | The path of the stage's `summary.json`. |
| `record` | The path of the unit's record. |
| `exit_code` | The code the command exits with, after `--store` and `--upload`. |
| `store`, `upload` | `null` when the option was not given. Otherwise `ran`, `exit_code`, `lines`, `warnings` and `error`. An upload the CLI skipped, because the store found that the record or a file it cites failed its checks, has `ran: false`, `exit_code: null` and the reason in `error`. |
| `signing_keys_file` | Where the signing keys file the stage used came from: `source` (`given` or `downloaded`) and `server_address`, the address it was downloaded from or `null`. `null` when the stage used none, as in a local run. |

A command that stops before its stage runs, such as on a usage error (exit `2`) or an input it refuses (exit `5`),
prints no JSON object. So does a command that stops on an unexpected error after its stage ran. Stdout stays empty,
and the error is on stderr.

```bash
iltero iac check --stage plan --plan tfplan.json --out ./assurance --format json > result.json
```

`iac check` writes these files under `--out`:

```text
run.json                           the run: its id, its units and the code each stage produced
units/<unit>/car.json              the unit's record, partial until every stage has run
units/<unit>/unit.json             the plan's digests and the assertion set's digest
units/<unit>/<stage>/summary.json  the stage's result
units/<unit>/<stage>/events.json   one event per evaluation
units/<unit>/<stage>/stage.json    what ran, under which limits, with the coverage
units/<unit>/<stage>/contexts/     every input the evaluator saw
units/<unit>/<stage>/assertions/   the programs that ran and their sources
units/<unit>/plan/scanner-check-mapping.json
                                   with scanner reports: the scanner check mapping Iltero ships, or in a
                                   tracked run the one the run provides, as the stage applied it
units/<unit>/plan/project-scanner-check-mapping.json
                                   with scanner reports and a project mapping: the project's own mapping
units/<unit>/plan/<tool>-observations.json
                                   the results the stage read from each scanner report
units/<unit>/plan/local-exceptions.<ext>
                                   with an exceptions file: the file exactly as given
units/<unit>/plan/served-exceptions.json
                                   in a tracked run: the exceptions of the run, in canonical JSON
units/<unit>/plan/redaction-policy.json
                                   the redaction policy the record's stages and files were redacted under
units/<unit>/artifacts/            the plan, each scanner report and the other given files the record keeps, redacted
units/<unit>/refused-attempts/     a note for each refused post-deploy attempt
units/<unit>/post_verify/resource-identities.json
                                   the identities the second post-verify reading holds
units/<unit>/<stage>/uploads/      with --upload: each answer of Iltero Platform, by its submission id
```

`car.json` lists every file it cites under `evidence_refs`, with its digest and size. Every stored file is named by
its digest.

Each stage's `redaction` is its redaction report. It lists each path the redaction policy hid in what the stage read,
with a `reason` and a `value_change`. The record keeps no hidden value. `value_change` says whether a hidden value
changes. It is set only in the plan stage's report of what it observed, on each path under the `after` of a resource
change, or of a related resource's copy:

| `value_change` | Meaning |
| --- | --- |
| `changed` | The value at the same path under `before` is hidden too, or sits inside a hidden value, and the two values differ. |
| `unchanged` | The value at the same path under `before` is hidden too, or sits inside a hidden value, and the two values are equal. |
| `unknown` | The value under `before` is not hidden and sits inside no hidden value, or one side is absent, as in a create, a delete or a list whose length changed. Also a value known only after the deployment, or one that cannot be compared. |

`value_change` is `null` on every other entry and in every other redaction report. A list item is compared with the
item at the same position under `before`, so an item that moved reads as `changed`. The CLI compares the values before
it hides them. No reader of the record can check the comparison later. A record whose reports break these rules fails
its format (exit `5`).

`run.json`, `unit.json`, each `stage.json` and each `summary.json` are indented JSON with sorted keys. `car.json` is
canonical JSON on one line, the one form its integrity covers. A file `car.json` cites keeps the exact bytes its
digest names, so a JSON file such as `events.json` is also on one line. Any JSON reader reads every form.

`car.json`, `run.json`, `unit.json`, each `events.json` and each evaluation input name themselves with
`apiVersion: iltero.com/v1` and a `kind`: `ChangeAssuranceRecord`, `RunRecord`, `UnitRecord`, `AssuranceEvents` and
`AssuranceContext`. A later stage refuses a `run.json` or a record with another pair (exit `5`).

Each evaluation reads whether the environment is production. In a tracked run, the value comes from the run. In a
local run, the value is unknown. An assertion that depends on it, such as the starter
`ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS`, which holds when a production database does not use the
`db.t3.micro` or `db.t3.small` instance class, then comes out `unknown`. See
[Checks only a server can decide](#checks-only-a-server-can-decide) for the stage's exit code.

The record names the environment as `subject.environment`, an object `{name, production, allowed_pipeline_definitions}`.
`production` is `true` or `false` in a tracked run. In a local run, it is the unknown marker
`{"__unknown": true, "reason": "not_supplied_by_the_server"}`. It is the same value every evaluation input of the run
carries. `allowed_pipeline_definitions` follows the same rule. `subject.environment` is `null` for an image build, which
belongs to no environment. `record verify` checks that every evaluation input agrees with the record about whether the
environment is production and which pipeline definitions it allows.

### Examples

```bash
terraform plan -out tfplan
terraform show -json tfplan > tfplan.json
iltero iac check --stage plan --plan tfplan.json --saved-plan tfplan --out ./assurance

iltero iac check --stage pre_deploy --plan tfplan.json --out ./assurance

terraform apply -json tfplan > apply.ndjson
terraform show -json > state.json
iltero iac check --stage post_deploy --plan tfplan.json --saved-plan tfplan \
  --apply-log apply.ndjson --state state.json --out ./assurance

terraform plan -refresh-only -lock-timeout=5m -out first && terraform show -json first > first.json
sleep 60
terraform plan -refresh-only -lock-timeout=5m -out second && terraform show -json second > second.json
iltero iac check --stage post_verify --refresh-plan first.json --refresh-plan second.json --out ./assurance
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Every required check passed, did not apply or was allowed to stay open (see [Output](#output)), an exception of the run covers every failed check in full, or `--advisory` let a failed or undecided check pass. Also, in a tracked run, a pre-deploy or post-verify stage that the run does not expect. Nothing is checked or added to the record (see [A stage the run does not expect](#a-stage-the-run-does-not-expect)). |
| `1` | A check failed that no exception of the run covers in full. At post-verify, a failed drift check exits `0` instead with `--no-fail-on-difference`. |
| `2` | Usage error, such as an option outside its stage, a scanner the CLI does not read, given to `--scanner` or `--require-scanner`, a group of required scanners mapped to no assertion of the run, a `--scanner` and a `--scanner-report` that do not pair up, a scanner given twice, `--refresh-plan` not given exactly twice at post-verify, neither or both of `--state` and `--state-unreadable` at post-deploy, no assertions, a unit the units file does not list, a file whose name a record cannot hold, `--out` overlapping the scratch directory, `--upload`, `--store` or the pre-deploy stage in a project not linked to Iltero Platform, `--store` without the client of the storage's cloud, a check in a tracked run outside CI or without `--environment`, the plan stage of a tracked run without `--upload`, a pre-deploy stage without `--plan` or `--replan` when a later job applies the plan, `--replan` at another stage than pre-deploy or without `--plan`, an `--environment` the configuration does not declare, a refused `--local`, a tracked run in a project that leaves out a stage the run expects, a tracked run in a project that lists a `redaction.exempt_paths` entry, a configuration file that names no `iac_tool`, or, in a tracked run, an empty `ILTERO_SIGNING_KEYS_FILE` or a signing keys file inside the repository or `--out`. |
| `3` | A check could not be decided, such as a check of a resource that a Checkov report says nothing about. Two kinds of check are not counted: a check postponed until after the deployment, and, in a local run where another check passed, a [check only a server can decide](#checks-only-a-server-can-decide) that is still open for that reason alone. |
| `4` | The evaluator failed on a check, the installed `iltero-schemas` has no package metadata, the CLI is older than the oldest version the run allows, or Iltero Platform's answer is malformed, including one that is not a signing keys file the CLI accepts. In a tracked run, also a scanner the run requires that is not in the cache, a pinned run the CLI cannot fill in, or a pinned scanner that failed on the plan. |
| `5` | An input could not be read or was refused, such as an input with an object key shaped like a credential, a scanner report that is not that scanner's output or is about another plan, a Checkov summary whose counts are not all `0` or whose count is hidden, a scanner check mapping the contract does not accept, a plan whose `sensitive_values` flags are not `true` or `false`, a plan with an address that is longer than 2048 characters or is not a resource address, a plan whose resources refer to each other more than 500,000 times, a plan whose redacted resources take more than 64 MiB, or an exceptions file that is not JSON or YAML or that the contract does not accept. At the plan stage, also a branch, tag, repository, environment or unit name that looks like a credential. Also a pre-deploy stage of a later apply job whose plan stage was given no `--saved-plan`, and a `--replan` that cannot be read, names no time or no IaC tool version, is not newer than the checked plan, or was made after the pre-deploy stage started. At post-deploy, also an apply that started before the re-plan the pre-deploy stage recorded. With `--store`, also a record and files larger than 512 MiB together. A stage that has more than 1024 assertions and hand-written policies together. Also an evaluation input larger than 16 MiB, or one that holds a number outside the range a JSON number holds exactly, such as a whole number above 9007199254740991. Also, at the pre-deploy stage of a tracked run, a `--plan` whose resources the CLI cannot list, such as one that names more than 100,000 distinct current and previous resource addresses. With `--upload` or at the pre-deploy stage of a tracked run, also a request the CLI or Iltero Platform refuses as too large, such as a pre-deploy request larger than 16 MiB, or a record or resource identities document to upload larger than 5 MiB, or a record that holds more than 300,000 values or nests deeper than 64 levels, or a scanner file to send with the record that holds more values or nests deeper than Iltero Platform accepts. In a tracked run, also a signing keys file that is refused, lists no key that can verify a signature, or has expired at the plan or pre-deploy stage. |
| `6` | The stage did not run every required check, or it was required to evaluate no assertion. A required assertion has no evaluation, or a required check was not evaluated. Examples are no evaluator, a check that only a scanner can decide, when no scanner decided it and the run requires a scanner result for it (see [Checks only a scanner can decide](#checks-only-a-scanner-can-decide)), a resource for which no scanner of a required group read the plan, a resource of an entry whose required Trivy report holds no result of its checks, and a resource of an entry whose Checkov report, read in full, holds no result at all, when no other evaluator decides the resource or a required group names that scanner. A post-deploy stage given `--state-unreadable` exits `6` too. So does a stage required to evaluate no assertion, such as a plan stage when every assertion is checked before the deployment, although its verdict is met. The stage exits `6` even when a check also failed, and `--advisory` never lowers it. |
| `7` | The record could not be written, a folder under `--out` is a link, Iltero Platform refused the request for a reason other than its size, could not be reached or stayed busy, the signing keys file could not be downloaded, `--store` could not store the files, or `--upload` left out the redacted plan, a scanner report or its results, because the file is larger than Iltero Platform accepts, alone or with the stage's other files. Also when, with `--upload`, Iltero Platform keeps a different record, or resource identities document at post-deploy, of the same unit and stage from the same attempt. Also when Iltero Platform opened no run because the organization reached a limit of its plan. The message names the limit when the CLI knows it. |
| `8` | No commit or environment at the plan stage, a CI job's event or `origin` remote the CLI cannot read or name, no repository in a tracked run, no plan-stage record at post-deploy, a working tree at another commit than the CI job, or a run token, or an answer that the run does not expect the stage, issued to another pipeline run, attempt or job. |
| `9` | The record or a cited file changed, a file of the installed `iltero-schemas` fails its digest check, or, in a tracked run, a pinned scanner's copy in the cache differs from the pin, a cache folder is a link, a folder in the cache can be changed by another user, or a `--plan` file changed before the pinned scanners read it. Also, in a tracked run, the run's bundle, scanner check mapping or record fails its integrity checks, run settings the CLI refuses for this kind of change, a signature by a key that the signing keys file does not list or lists as revoked, a run that expects a pre-deploy stage reached post-deploy with no pre-deploy stage in the unit's record, or a record that disagrees with Iltero Platform's answer about the run, the stage or the environment. With `--upload`, also a file that differs from the record before it is sent, an answer from Iltero Platform about a file sent with the record that does not match what the CLI sent, or a document to send that does not match the record format. Also an upload that Iltero Platform refused as not matching the run (the message names the reason), a pre-deploy `--saved-plan` or `--plan` that is not the file or plan the plan stage checked, details of the apply job that do not match this run, or a reply that names another CI job than the job running the pre-deploy stage. With `--store`, also a cited file whose bytes are not the ones the record names, or a record of another run. |

A stage's code follows from the counts its record holds. When several of these hold, the first one wins: `6` when
the stage did not run every required check, `4` when a check ended in an evaluator error, `3` when a check could
not be decided, and `1` when a check failed that no exception Iltero Platform served covers in full. The stage's
coverage in the record counts the failed checks an exception covers in full as `failed_checks_excepted`, and still
counts them as failed. Then, at the plan and pre-deploy stages, advisory mode may lower `1` or `3` to `0`, except
when a check the stage lists in `checks_enforced_in_advisory_mode` ended other than `pass` or `not_applicable` (see
[Pre-deploy stage](#pre-deploy-stage)).
At
post-verify, `--no-fail-on-difference` lowers `1` to `0` when the drift check is the only check that failed. An
assertion that found no subject in scope does not change the code. When no required assertion found a
subject in scope, the stage exits `0`, and its evidence has the gap `no_resource_in_scope_for_any_check`. A stage
required to evaluate no assertion checked nothing, so it exits `6` although its verdict is met. Its evidence has the
gap `no_assertion_required`. Its record names no evaluator and no bundle, and gives the same reason in
`execution.reason`. The record holds no exit code. `record report --exit-with-record` works the code out
again from the same counts.

## Units

A unit is the part of your infrastructure one plan covers. Most projects apply everything from one plan, never pass
`--unit`, and get one record under `units/root/`.

A project that applies its infrastructure in parts, such as a network plan and an application plan, runs `iac check`
once per part into the same `--out`, for example `--unit network` and then `--unit app`. Each unit gets its own
record. `run.json` records, for each stage, the precedence-highest exit code across units, so one failing unit fails
the run.

All units of one run share an environment. A unit already recorded cannot be recorded again over a different plan, or
a different image. Breaking either rule exits `5`.

A unit name:

- is 1 to 64 characters of letters, digits, underscores or hyphens
- does not start with a hyphen
- is lowercased, so `Network` and `network` are the same unit
- is not a Windows reserved device name (`con`, `nul`, `com1`, and so on), on any platform

### Units file

A project with several units can list them in `.iltero/units.json`, next to `config.yml`. Each unit names the units
it depends on and the directory that holds its code. [`units list`](#iltero-units-list) prints them in deploy order.

```json
{
  "version": 1,
  "units": [
    {"name": "network", "depends_on": [], "working_directory": "units/network"},
    {"name": "app", "depends_on": ["network"], "working_directory": "units/app"}
  ]
}
```

When the file exists, `iac check`, `image check`, `record build` and `identity extract` need `--unit`, and the unit
must be one the file lists. Otherwise they exit `2` before they read or write anything else. `iac runtime check` takes
no `--unit`, because it covers every current unit of the stack.

The CLI refuses the file (exit `2`) unless:

- `version` is `1`, and no object has an unknown key or a key given twice
- the file has 1 to 64 units and is at most 1 MiB
- each name follows the unit name rule above, is already lowercase, is not `root`, and appears once
- each `depends_on` entry names another unit in the file, once, and no units depend on each other in a cycle
- each `working_directory` follows the path rule of the [configuration file](#configuration-file), exists, is a
  directory, stays inside the project after links are followed, and belongs to one unit only

## `iltero iac runtime check`

`iac runtime check` checks resources that are already deployed, from a scanner's report of them. The report comes from
Prowler, an open-source scanner that reads the resources in a cloud account. The command covers every
current unit of the stack in one environment. It writes one record for each unit under `--out`, sends the records to
Iltero Platform and waits for the answers. It changes nothing in the cloud account.

The command runs only in a CI job, in a project linked to Iltero Platform. The pipeline runs Prowler first. The CLI
does not install or run it.

The command needs version `0.9.0rc1` of the CLI or a later one. See
[Install a release candidate](01-installation.md#install-a-release-candidate).

A resource is decided only when a tracked deployment recorded it. The command matches each resource in the report to a
unit through the unit's applied identities document. That document comes from the unit's tracked deployments and ties
each deployed resource to its cloud identifier. A resource that matches no unit is counted, and it does not change the
exit code.

### Usage

```text
iltero iac runtime check --scanner prowler --scanner-report <path> --environment <name> --out <path> --upload [options]
iltero iac runtime check --scanner prowler --scanner-wrote-no-report --environment <name> --out <path> --upload [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--scanner <prowler>` | The scanner that read the deployed resources. | Required |
| `--scanner-report <path>` | The report the scanner wrote. See [Scan the resources](#scan-the-resources). | This option or `--scanner-wrote-no-report` is required, and not both (exit `2`) |
| `--scanner-wrote-no-report` | In place of `--scanner-report`: the scanner finished and wrote no report. The command then never exits `0`, because nothing shows what the scanner found. | off |
| `--environment <name>` | The environment the deployed resources are in. | Required |
| `--out <path>` | A new folder to write the records under. A folder that already holds a run, or files of an earlier check, is refused (exit `2`). | Required |
| `--upload` | Send each unit's record and files to Iltero Platform. | Required (exit `2` without it) |
| `--opening-unit <name>` | A deployed unit to open the run with. It is not a filter: the check still covers every unit. In a project with a [units file](#units-file), the file must list it (exit `2`). | The first unit in deploy order, or `root` without a units file |
| `--config <path>` | The project configuration file. | `.iltero/config.yml`, found from the current directory |
| `--keep-scratch` | Keep this command's scratch files for inspection. | off |
| `--format <text\|json>` | `text` for a person. `json` prints one JSON object on stdout. | `text` |

The command takes no `--unit`, `--store`, `--advisory`, `--local`, `--assertions` or `--custom-policy`.

The job needs the same identity token, commit and signing keys file as a stage [in a tracked run](#in-a-tracked-run).
The CLI requests a run token for each unit, and `ILTERO_ID_TOKEN` can be used only once. So a run of several units
needs a job that can ask its CI system for tokens (exit `2` otherwise). On GitHub Actions, give the job
`id-token: write`.

### Scan the resources

Give the command the JSON report that Prowler writes with `--output-formats json-ocsf`. OCSF is the Open Cybersecurity
Schema Framework, a common format for security findings.

- **Scan soon before the check.** The report must be less than 6 hours old when Iltero Platform issues each run token
  (exit `5`). The age counts from the time in the report, which is when the scan started.
- **Scan for the checks the run uses.** The run sets which Prowler checks decide its assertions. After a check, each
  unit's `runtime/scanner-check-mapping.json` lists them, as the `rule_ids` of its `prowler` entries. Results of other
  checks decide nothing.
- **Use a Prowler version the run accepts.** The same entries give the accepted versions, as `tool_version_constraint`.
  With another version, no check is decided (exit `6`).
- **Mute nothing.** A report that holds a muted finding is refused (exit `5`). Prowler applies a mute list of its own
  on AWS unless you give one, so give an empty one.
- **Give one report, from one scan.** A report with more than one scan time or Prowler version is refused, and so is
  one larger than 256 MiB or with more than 25,000 findings (exit `5`).

The report may cover only the cloud accounts that Iltero Platform expects for the environment (exit `5`).

### Output

The text output says, for each unit, what the check found and what became of its record. They are separate facts.
"Accepted" means that Iltero Platform took the record. It does not mean that the checks passed. No output names a
resource or a cloud account.

```text
Runtime check of environment production
Unit app
  Check: At least one check failed.
  Record: The server accepted the record.
Unit network
  Check: Nothing was checked, because the unit has no resource that a check selects.
  Record: The server accepted the record.
```

The output then gives:

- how many assertions the run requires, and how many of them selected a resource matched to a unit
- how many resources matched no unit, how many of those failed a scanner check, and why they did not match
- the units that were not checked, and the time of the scan
- the folder of the records, whether the checks passed and the server accepted the records, and what needs attention
- what to do next, such as the `iltero record report` command that shows which checks failed

With `--format json`, stdout carries one JSON object:

| Key | Value |
| --- | --- |
| `run` | `{id, opened_by_this_check}`. `opened_by_this_check` is `false` when the check joined a run that was already open. |
| `environment` | The environment checked. |
| `exit_code` | The code the command exits with. |
| `reasons` | Why the command does not exit `0`, as sentences. Empty when it does. |
| `units` | One object for each unit, with the keys in the next table. |
| `accepted_means` | What "accepted" means, as a sentence. `null` when no record was accepted. |
| `units_without_record` | The units for which no record could be written. |
| `assertions_required`, `assertions_with_a_resource` | How many assertions the run requires, and how many of them selected at least one resource matched to a unit. |
| `unmatched_resources` | The resources that matched no unit: their `count`, how many `failed` a scanner check, and `by_reason`, a list of `{reason, count, sentence}`. |
| `units_without_applied_identities` | The units with no applied identities document. Their resources cannot be matched. |
| `units_declared_not_covered` | The units the project's units file lists that the run does not cover. |
| `units_no_longer_current` | The units deployed earlier that the units file of the stack no longer lists. They are not checked. |
| `units_may_be_missing` | `true` when Iltero Platform has no list of the stack's units, so the result may leave some out. Compare `units` with the units of your project. |
| `scanner_wrote_no_report` | Whether `--scanner-wrote-no-report` was given. |
| `report_names_no_account` | `true` when no result of the checks the run uses names a cloud account. |
| `read_at` | The time of the scan, from the report. `null` without a report. |
| `record_folder` | The path of `--out`. |
| `warnings` | Warnings about the CI job. |
| `advice` | What to do about records Iltero Platform may still accept, or `null`. |
| `next` | What to do next, as a list of lines. |
| `signing_keys_file` | As in the JSON object of `iac check`. See [Output](#output). |

Each object in `units` has these keys:

| Key | Value |
| --- | --- |
| `unit` | The unit. |
| `check` | What the check found: `outcome`, `sentence` and `exit_code`. `outcome` is `checks_met`, `checks_not_met`, `undecided`, `incomplete` or `nothing_to_check`. |
| `upload` | What became of the record: `status`, `sentence`, `submission_id`, `exit_code` and `may_still_be_accepted`. `status` is `accepted`, `refused`, `not_checked`, `no_answer` or `not_sent`. |
| `record`, `summary` | The paths of the unit's `car.json` and `summary.json`, or `null` when no record was written. |

A command that stops before it has a result prints no JSON object. The error is on stderr. When the command had already
opened or joined the run, stderr also says whether records may have been sent.

### Files the runtime check writes

The command writes these files under `--out`:

```text
run.json                           the run: its units and the exit code of its checks
units/<unit>/car.json              the unit's record
units/<unit>/unit.json             the digests of what was checked
units/<unit>/runtime/summary.json  the unit's result
units/<unit>/runtime/stage.json    what the stage did, with its coverage
units/<unit>/runtime/sha256-<hex>  the scanner report, redacted and cut to the fields the check reads
units/<unit>/runtime/prowler-observations.json
                                   the results read from the report
units/<unit>/runtime/scanner-check-mapping.json
                                   which scanner checks decide which assertions
units/<unit>/runtime/applied-identities-<unit>.json
                                   the applied identities document of each unit of the run
units/<unit>/runtime/unresolved-resources.json
                                   the resources that matched no unit
units/<unit>/runtime/resolutions/  the resources matched to this unit
units/<unit>/runtime/evaluations/  the result of each check
units/<unit>/runtime/assertions/   the assertions
units/<unit>/runtime/bundle.tar.gz the assertion bundle of the run
units/<unit>/runtime/redaction-policy.json
                                   the redaction policy
units/<unit>/runtime/uploads/      the final answer of Iltero Platform to the record, by its submission id
```

> **Warning:** These files name your cloud accounts and deployed resources. Treat the folder as confidential.

Three files differ from those of [`iac check`](#output):

- `run.json` also has `units_due`, every unit the run covers. `units` holds only the units whose record was written, so
  a check that stopped halfway shows which units are missing. `exit_codes.runtime` is the code of the checks of all
  units together, before the upload.
- `summary.json` also has `run_exit_code`, the same code as `exit_codes.runtime`. `exit_code` is the unit's own. When
  the run fails for a reason beyond the unit's own result, `run_reasons` lists why. A unit with nothing to check has the
  `outcome` `nothing_to_check`, and a `note` that says so. `events` is `null`, because the evaluations are in
  `evaluations/`.
- `uploads/` holds only the final answer to each record. The CLI does not keep an answer that says a record still
  waits, or the receipts of the other files.

Without a report there is no `prowler-observations.json`. Without a matched resource there is no `resolutions/`.

### Example

This GitHub Actions workflow scans and checks every day, then closes the run.

```yaml
on:
  schedule:
    - cron: "0 3 * * *"

env:
  ILTERO_API_URL: https://api.iltero.com/v1

jobs:
  check:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    outputs:
      may_close: ${{ steps.check.outputs.may_close }}
    steps:
      - uses: actions/checkout@v4
      # … install the CLI and Prowler, and get read-only credentials for the cloud account
      - name: Scan
        run: |
          printf 'Mutelist:\n  Accounts: {}\n' > ./mutelist.yaml
          prowler aws --checks <check-ids> --mutelist-file ./mutelist.yaml --ignore-exit-code-3 \
            --output-formats json-ocsf --output-directory ./scan --output-filename report
      - name: Check
        id: check
        run: |
          code=0
          iltero iac runtime check --scanner prowler --scanner-report ./scan/report.ocsf.json \
            --environment production --out ./runtime-check --upload || code=$?
          case "$code" in 0|1|3|6) echo "may_close=true" >> "$GITHUB_OUTPUT" ;; esac
          exit "$code"

  close:
    needs: check
    if: ${{ !cancelled() && needs.check.outputs.may_close == 'true' }}
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v4
      # … install the CLI
      - run: iltero run close --runtime-check --environment production
```

`ILTERO_API_URL` must name the server the project is linked to. Replace `<check-ids>` with the ids of the Prowler checks
the run uses, separated by spaces. For a first check, leave out `--checks` to scan for every check. See [Scan the
resources](#scan-the-resources). `--ignore-exit-code-3` keeps the scan step from failing when Prowler finds a problem,
so the check still runs. The `close` job also runs after a failed check, but only when the check exits `0`, `1`, `3` or
`6`. With these codes, every record has a final answer.

### Notes

- **The pipeline supplies the report.** The CLI cannot tell whether the scan was filtered or incomplete.
- **A pass is about the time of the scan.** It says nothing about a change made to a resource afterwards.
- **A check missing from the scan never passes.** The check is undecided for the resource (exit `3`). When the report
  names the resource in no result the run uses, the unit is incomplete (exit `6`).
- **A new check needs a new scan.** To run the check again, re-run the job that scans too. When one job scans and
  checks, re-running that job is enough.
- **One check reads one scan.** Prowler scans the accounts one identity can read in one run. A resource in an account
  that the report leaves out makes its unit incomplete (exit `6`).
- **Close the run from a later job, also after a failed check.** Do not close it while the output says that a record
  has no answer, was not sent or was not checked. A script can close it after exit `0`, `1`, `3` or `6`: every record
  then has a final answer. A record not yet checked when the run closes is not accepted. See
  [`run close`](#iltero-run-close).
- **The CLI waits up to 30 minutes without a new answer.** Then it stops and exits `7`. Allow for this in the job's
  time limit.

### Exit codes

The exit code covers both the checks and the upload. When several codes apply, the order of the exit code table
decides, so a run that exits `6` or `7` can also hold a failed check. The output then names the units with a failed
check.

| Code | Meaning |
| --- | --- |
| `0` | No check failed or stayed undecided, at least one unit had something to check, and Iltero Platform accepted every record. |
| `1` | A check failed. |
| `2` | Usage error, such as neither or both of `--scanner-report` and `--scanner-wrote-no-report`, no `--upload`, a project not linked to Iltero Platform, no CI job, no identity token, an `--out` that already holds a run, an opening unit the units file does not list, a report file whose name a record cannot hold, or a non-empty `redaction.exempt_paths`. |
| `3` | A check could not be decided, such as one the scan has no result for. |
| `4` | Iltero Platform's answer is malformed, it rejected a record as not valid, or the CLI is older than the oldest version the run allows. |
| `5` | The report cannot be read, is refused or is too old, or covers a cloud account that is not expected. Also a run that covers a unit the units file does not list, files too large to send, or a signing keys file that is refused or has expired. |
| `6` | The check is incomplete. See the list after this table. |
| `7` | A record or a file could not be written, `--out` is reached through a link, or stdout closed. Or Iltero Platform refused a request or a record, did not check a record, gave no answer in time, or opened no run because the organization reached a limit of its plan. |
| `8` | The CLI cannot name the commit or the repository, the working tree is at another commit than the CI job, or the answer was for another job. |
| `9` | Something Iltero Platform sent fails its integrity checks, or a record was refused because it does not match the run. |

The command exits `6` when:

- `--scanner-wrote-no-report` was given. The records are still written and sent.
- a unit has no applied identities document, or its document is older than the unit's most recent deployment. Deploy the
  unit in a tracked run, then check again.
- a resource of a type that a required check selects is not in the report, was deployed after the scan, or has no known
  cloud identifier
- the run accepts no result of this Prowler version, or has no scanner check for a required assertion
- no result of the checks the run uses names a cloud account
- the unit that opened the run was never deployed in a tracked run. Give a deployed unit with `--opening-unit`.
- no unit had anything to check, or the run requires no assertion

A unit with nothing to check does not change the exit code when another unit was checked.

## `iltero image check`

`image check` records one container image that a build pushed. It checks the image, and the files the pipeline gave
about it, against your assertions and writes the record under `--out`. A build has one stage, the plan stage. Run
`image check` after the image is pushed and before any deployment uses it. Each image gets its own record, under its
unit.

`image check` also records a deployment of an image to one environment, in three stages of its own. See
[Image deployment](#image-deployment).

`image check` reads the files that the build's tools wrote and never runs a build tool. It evaluates the assertions
about image releases (`spec.change_type: image_release`) at the plan stage, such as the starter
`ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN`. That assertion shows that at least one test ran on the built image. It does
not show whether the tests passed. `image check` leaves out an assertion or a hand-written policy about another kind of
change, such as an `ACME.IAC.*` policy. In a local run, notes on stderr say what the run leaves out, as they do for
[`iac check`](#iltero-iac-check).

`image check` always evaluates the built-in assertion `ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT`. It holds when
the build tool's provenance, which is not signed, names the commit of the CI job. In a build run, each evaluation reads
that commit from Iltero Platform's answer. A local check has no such answer, so the assertion is always undecided
(`unknown`). When another check passed and every other check is met, a local check exits `0`. Its result says that this
assertion was not decided. See [Checks only a server can decide](#checks-only-a-server-can-decide).

The starter `ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_FOR_RUN` reads `attestation_outcome`, the result of
checking the build's signed attestation. The assertion holds when the signature is valid and the provenance names this
image and this run. On a local check the CLI has no such result, so `attestation_outcome` is
unknown and the assertion is undecided with the reason `not_supplied_by_the_server`. It is also a
[check only a server can decide](#checks-only-a-server-can-decide).

A platform image is the image of one platform, such as `linux/arm64`, that an image index lists. Each evaluation input
carries `vulnerability_findings`, with one entry for each platform image of the build, or for the image itself when it
was pushed as one manifest. In a local run, `image check` reads the vulnerability scans the pipeline gives. See
[Vulnerability scans in a local run](#vulnerability-scans-in-a-local-run). In a build run that requires scanners, it
scans the image itself. See [Vulnerability scans in a build run](#vulnerability-scans-in-a-build-run). A platform image
that no scan read is not scanned. The starter `ILT.IMAGE.ARTIFACT.VULNERABILITIES.ALL_PLATFORMS_SCANNED_AT_BUILD` then
fails, and the starter `ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_BUILD` is undecided, with the reason
`platform_image_not_scanned`. A build run that requires no scanner has no scan, so neither starter can pass there.

### Usage

```text
iltero image check --stage plan --image <repository[:tag]@sha256:digest> --out <path> [options]
iltero image check --stage pre_deploy --image <repository@sha256:digest> --out <path> [options]
iltero image check --stage post_deploy --image <repository@sha256:digest> --out <path> [options]
iltero image check --stage post_verify --cluster-id <uid> --workload-before-pods-listing <path> --pods <path>
                   [--pod-owners <path>] --workload-after-pods-listing <path> --out <path> [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--stage <plan\|pre_deploy\|post_deploy\|post_verify>` | The stage to evaluate: `plan` for a build, and `pre_deploy`, `post_deploy` and `post_verify` for a deployment. | Required |
| `--image <reference>` | At the plan stage, the image the build pushed, by its digest: `repository[:tag]@sha256:<digest>`. At the pre-deploy and post-deploy stages of a deployment, the deployed image, by its digest without a tag: `repository@sha256:<digest>`. Refused at the post-verify stage. | Required, except at the post-verify stage |
| `--out <path>` | The directory to write the record under. | Required |
| `--unit <name>` | The part of your project the image is built from or deployed as. Give each image its own unit when several images share one `--out`. See [Units](#units). | `root` |
| `--environment <name>` | Deployment stages only. The environment the image is deployed to. Required in a linked project (exit `2`). | In a project that is not linked, the environment the project's rules give the current branch |
| `--build-metadata <path>` | The metadata file Docker Buildx writes with `docker buildx build --push --metadata-file FILE`. It ties the tag in `--image` to the digest, says whether the image was pushed as an index or as one manifest, and can name the commit the image was built from. Required when `--image` names a tag. | |
| `--image-index <path>` | The image's index, exactly as the registry holds it. At most 4 MiB. Required unless `--build-metadata` says the build pushed the image as one manifest, or `--image-layout` is given (exit `2`). | |
| `--image-layout <path>` | Plan stage. The image as an OCI image layout folder, such as `skopeo copy --all --preserve-digests docker://REPOSITORY@sha256:DIGEST oci:PATH` writes. It replaces `--image-index`: the layout holds the index and the manifest of each platform image. Giving both is refused (exit `2`). Required in a build run that requires scanners (exit `2`), with every layer in the layout (exit `5`). See [Vulnerability scans in a build run](#vulnerability-scans-in-a-build-run) and [Vulnerability scans in a local run](#vulnerability-scans-in-a-local-run). | |
| `--scanner <grype\|trivy>` | Plan stage, in a local run. The scanner that wrote the report given by the next `--scanner-report`. Repeatable. | |
| `--scanner-report <path>` | Plan stage, in a local run. A report of the scanner the matching `--scanner` names. The first report goes with the first `--scanner`, and so on. One scanner may give a report for each platform image. | |
| `--scanner-package-list <path>` | Plan stage, in a local run. The CycloneDX package list Grype wrote beside a Grype report. Repeatable, at most once for each Grype report. | |
| `--vulnerability-database-metadata <path>` | Plan stage, in a local run. The `metadata.json` of the Trivy vulnerability database the Trivy report used. Needs a Trivy report. | |
| `--java-database-metadata <path>` | Plan stage, in a local run. The `metadata.json` of the Trivy Java database the Trivy report used. Needs a Trivy report. | |
| `--vulnerability-database-age-limit-days <days>` | Plan stage, in a local run. How many days old a scan's vulnerability database may be, from `1` to `30`. Needs a scan report or a required image scanner (exit `2`). | None. Without it, every scan reads `vulnerability_database_age_limit_not_set`. `ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_BUILD` can then fail but never pass |
| `--attestation <path>` | The build's signed SLSA (Supply-chain Levels for Software Artifacts) provenance, a Sigstore bundle. The CLI does not check its signature. At most 1 MiB. The record keeps it. | |
| `--test-report <path>` | A test report in JUnit XML. Repeatable, up to 64 times. | |
| `--config <path>` | The project configuration file. | `.iltero/config.yml`, found from the current directory |
| `--assertions <path>` | Not in a tracked run. An assertion file or directory. Repeatable. | `assertions.paths` |
| `--custom-policy <path>` | Not in a tracked run. A directory of hand-written Rego policy with its own `manifest.yaml`. Repeatable. | `assertions.custom_policies` |
| `--advisory` | Not in a tracked run. A failed or undecided check does not fail the step, and the command exits `0`. In a deployment, the pre-deploy stage only. | off |
| `--application <key>` | The application's key in Iltero Platform. Required in a linked project (exit `2`). Refused in a project that is not linked, and with `--local` (exit `2`). See [In a build run](#in-a-build-run) and [In an image deploy run](#in-an-image-deploy-run). | |
| `--local` | Plan stage only. In a linked project, check the image on this machine, or in a CI job a pull request started. See [Local check of an image](#local-check-of-an-image). | off |
| `--upload` | In a build run or an image deploy run: after the stage, send the record, and then its evaluation results to Iltero Platform. In a build run, the image index and the scan files go in the same request as the record. Required in a build run (exit `2`). See [In a build run](#in-a-build-run). | off |
| `--store` | In a build run or an image deploy run: after the stage, keep the record and every file it cites in the run's storage, with the pipeline's own cloud credentials. See [Storing the record and its files](#storing-the-record-and-its-files). | off |
| `--cluster-id <uid>` | Post-verify stage only. The cluster the workload runs on, by the uid of its `kube-system` namespace. It must be a uid, written as a UUID (exit `2`). | |
| `--workload-before-pods-listing <path>` | Post-verify stage only. The workload, read before its pods. | |
| `--pods <path>` | Post-verify stage only. The workload's pods, as one `PodList`. | |
| `--pod-owners <path>` | Post-verify stage only. A Deployment's ReplicaSets, as one `ReplicaSetList`. Required for a Deployment. Refused for a StatefulSet or a DaemonSet (exit `2`). | |
| `--workload-after-pods-listing <path>` | Post-verify stage only. The same workload, read again after its pods. | |
| `--keep-scratch` | Keep this command's scratch files for inspection. | off |
| `--format <text\|json>` | `text` for a person. `json` prints one JSON object on stdout, with the keys `iac check` prints. See [Output](#output). | `text` |

`--build-metadata`, `--image-index`, `--image-layout`, `--attestation`, `--test-report`, `--local` and the scan options
apply to the plan stage only. A
build belongs to no environment, so the plan stage refuses `--environment`. It also refuses the post-verify stage's
options. A stage refuses any option it does not take (exit `2`). The record names the commit of the git repository
that holds the configuration. If the CLI cannot find a commit, the run stops with exit `8`.

### The image and its files

`--image` names the image by its digest. The record writes the
repository in one spelling: with its registry host, the host in lower case, and without the default HTTPS port `:443`.
A Docker Hub image is written under `docker.io` with its namespace, so `nginx` is `docker.io/library/nginx`. The other
host names of Docker Hub, such as `index.docker.io`, are written `docker.io` too.

The CLI checks each file before it records anything, and refuses a file that is not about the image (exit `5`):

- `--build-metadata` must name the image's digest. When `--image` names a tag, it must also list the repository and
  tag of `--image` among the names it pushed. Both names are compared in their one spelling, so `nginx:1.25` and
  `docker.io/library/nginx:1.25` are the same name. When the build was of a Git repository, the file names the commit
  that the build tool's provenance names. The record keeps it as `build_commit`, not verified. A build of a local
  folder names no commit. On a local check, `ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT` is undecided with the
  reason `not_supplied_by_the_server`, with or without a commit. In a build run, it is undecided when the build names
  no commit.
- `--image-index` must be an OCI image index or a Docker manifest list, at most 4 MiB, with at most 16,384 JSON values
  nested at most 64 levels deep. The digest of its bytes must be the digest in `--image`, and it must list at least one
  platform image. The record keeps the digest of each platform's image.
- `--attestation` must be a Sigstore bundle of version 0.1, 0.2 or 0.3, at most 1 MiB. It must hold a signed in-toto
  statement of the build's provenance, in SLSA (Supply-chain Levels for Software Artifacts) provenance v1 or v0.2. The
  statement must name the image by the digest in `--image`. For an image of several platforms, that is the index
  digest. The CLI refuses a bundle that only signs a file, a statement of another kind such as a software bill of
  materials, and a statement that names only a platform image. The record marks the bundle `not_verified`, because
  the CLI does not check its signature.
- A test report names no image. The pipeline ties it to the build by giving it with the image.

The record keeps every file byte for byte, as the pipeline gave it. A redacted copy would no longer be what the tool
wrote. So the CLI refuses a file in which the redaction policy would hide a value, or that has a key shaped like a
credential (exit `5`). The check covers each JSON file, the statement an attestation signs and each test report. In a
test report it reads the elements, attributes and text, the comments and processing instructions, and each
`<property name=… value=…>` as a name with its value. The message names where the value is. Remove the value from
the file, or allow its path in the redaction policy (`redaction.exempt_paths`). Paths are read from the root of each
file.

The CLI lets through one list: the ids of the secrets the build was given, such as `GIT_AUTH_TOKEN`. BuildKit,
the builder Buildx runs, writes only each secret's id there, never its value. The CLI lets the list through at one
place in each of two files:

| File | Place of the list | When |
| --- | --- | --- |
| The Buildx metadata file | `invocation.parameters.secrets`, under the top-level key `buildx.build.provenance` | The list is there, as in a build of a Git repository. |
| The statement an attestation signs | `predicate.invocation.parameters.secrets` | The statement's `predicateType` is `https://slsa.dev/provenance/v0.2` and its `predicate.buildType` is `https://mobyproject.org/buildkit@v1`. The CLI does not let the list through in SLSA provenance v1. |

The type and the builder are what the statement itself says. The CLI does not check the attestation's signature, so it
does not know who wrote the statement.

The list may have at most 64 entries. Each entry holds an `id` and, optionally, `optional`, which is `true` or `false`.
An id has 1 to 128 letters, digits, `_`, `.` or `-`, and starts with a letter or a digit. A list that holds anything
else is refused (exit `5`). The CLI still checks each id, and the rest of the file. For example, it refuses an id shaped
like a credential.

When `redaction.additional_paths` names the list or anything inside it, the CLI refuses a file that holds ids there.
When `redaction.exempt_paths` names the list, the project's rule decides how the CLI checks the ids in the list. The
CLI still refuses anything at that place that is not a list of secret ids, whatever the rule says (exit `5`). That
covers a list with more entries than the limit, an entry that holds a value, and a value that is not a list.

A test report may nest at most 32 elements deep and hold at most 2,000,000 elements (exit `5`).

The CLI also refuses two files with the same content (exit `5`). It refuses the name of any given file that a record
cannot hold (exit `2`). The record keeps each test report under the digest of its content, as
`plan/reports/sha256-<hex>.xml`. Its `evidence_refs` entry keeps the name the pipeline gave it, as `source.name`. So
two reports may have the same name. The CLI takes at most 64 test reports.
The CLI checks the size twice. The files given, scan files included, may hold at most 448 MiB. The files given plus
the scan files the record keeps may hold at most 448 MiB too. That leaves room for the record's own files within the
512 MiB that `record verify` reads (exit `2` beyond either limit).

The CLI reads and checks every file, and the record's change, before it evaluates or writes anything. So a refused
file leaves `--out` as it was.

### In a build run

In a project linked to Iltero Platform, `image check` runs in a build run, unless it is given `--local`. A build run is
a tracked run about one application, the software whose image the build pushed. It has only a plan stage. See
[In a tracked run](#in-a-tracked-run) for what a tracked run is.

The stage asks Iltero Platform for a run token for the plan stage of the build run of the application given with
`--application`. `image check` prints "This stage opened run X on the server." or "This stage joined run X on the
server."

A build run runs only in a CI job. Outside CI, `image check` refuses it (exit `2`), and the message names `--local`.
`--application` is required (exit `2` without it). An application key follows the same rule as an environment name
(see [Configuration file](#configuration-file)). `image check` refuses any other key (exit `2`) before it fetches an
identity token. `--assertions`, `--custom-policy` and `--advisory` are refused too (exit `2`). So are the options about
the pipeline's own scans: `--scanner`, `--scanner-report`, `--scanner-package-list`,
`--vulnerability-database-metadata`, `--java-database-metadata` and `--vulnerability-database-age-limit-days`.

A build run requires `--upload`. Without it, `image check` stops with exit `2` before it sends the job's identity
token, so no run is opened. The message says to add `--upload`.

`image check` reads and checks every file the pipeline gave before it asks Iltero Platform for anything. A refused
file exits `2` or `5`, as in a local run, and no run is opened. Only Iltero Platform's answer says whether the run
requires scanners. So the stage checks what the scans need, such as the layers in the layout, after the run is open.

The stage uses the server's [signing keys file](#signing-keys-file), gets the job's identity token and verifies the
run's bundle, as `iac check` does in a tracked run. It refuses an answer for another application or stage (exit `9`).

The stage then downloads Iltero Platform's reply for the build. The request names the unit and the image, by its
repository and digest. The reply holds the commit and CI run of the job, and the outcome of the check of the build's
attestation. Every evaluation reads them. The working tree must be at the commit of the CI job (exit `8` otherwise).
`image check` refuses (exit `9`):

- a reply issued for another run, stage, application or image
- a reply that lacks the commit or the outcome of the attestation check
- a commit or CI run that is not this job's
- an attestation outcome when the pipeline gave no `--attestation`, or one about another file

When Iltero Platform refuses the request, the stage stops (exit `7`, or `5` when the request is too large).

The record's `change.attestation` names the `--attestation` file. Its `sent_to_server` says whether the file was sent
for checking. When it was not, `image check` prints a note on stderr, in both formats: "Note: The attestation was not sent
to the server. The record keeps the attestation file, and says it was not sent."

With `--upload`, `image check` sends the unit's record and then the stage's evaluation results. The upload follows the
rules of `iac check --upload`. A record under `--out` of another run than the one of this job is not sent (exit `9`).
The exit code is `9` when what was sent names another image than the one of the run. The exit code is the higher of the
stage's and the upload's, in the order of the exit code table. `--upload` in a project that is not linked is refused
(exit `2`).

`image check` sends these files in the same request as the record:

- the image index, when the image was pushed as one
- when the CLI scanned the image, each scanned platform image's manifest, the package counts of each Grype scan and
  the kept scanner reports

Before it sends anything, the CLI checks each file against the record. When a file is not the one the record names, the
CLI sends nothing and exits `9`.

`image check` then prints "Sent the unit's record with N files." When it sent an index, it also prints "The server found
that the image index matches the record." It leaves that sentence out when Iltero Platform says it already keeps another
record of the build. When there is no file to send, it prints "Sent the unit's record."

When Iltero Platform refuses a file, or finds that the index does not match the record, the command exits `9`. The
message names the reason, and the evaluation results are not sent.

With `--store`, `image check` keeps the unit's record and every file it cites in the build run's storage, before
any `--upload`. It follows the rules of [`iac check --store`](#storing-the-record-and-its-files). `--store` in a project
that is not linked is refused (exit `2`).

The record says the run was opened by Iltero Platform and carries its run id.

```yaml
permissions:
  id-token: write
steps:
  - run: >
      iltero image check --stage plan --application api --out image-assurance --upload
      --image registry.example.com/acme/api@sha256:<digest> --build-metadata metadata.json
```

### Vulnerability scans in a build run

When a build run requires image scanners, `image check` runs them itself. It scans every platform image with the pinned
release of each scanner the run names, Grype or Trivy. A build run that requires no scanner runs none.

The job needs:

- Linux or macOS. On Windows, the stage stops (exit `4`).
- The pinned scanners in the cache. Run `iltero scanners install --change-type image --stage plan` earlier in the same
  job. A scanner that is not in the cache stops the stage (exit `4`).
- `--image-layout`, with every layer of every platform image in the layout. Without the option, the stage exits `2`.
  When a layer is missing, it exits `5`. Both happen before any vulnerability database is downloaded.
- Network access to the addresses the vulnerability databases are published at. The proxy and certificate variables in
  [Environment variables](#environment-variables) apply.
- Free disk space in the scratch directory for the largest scanner database, which can take several gigabytes, and a
  copy of the largest platform image. A scanner needs more while it unpacks an image. When the space is certain to be
  too small, the stage stops before it downloads a database (exit `4`). The message says how much it needs. Set
  `ILTERO_SCRATCH_DIR` to use another disk.

```yaml
permissions:
  id-token: write
steps:
  - run: >
      skopeo copy --all --preserve-digests
      docker://registry.example.com/acme/api@sha256:<digest> oci:./layout
  - run: iltero scanners install --change-type image --stage plan
  - run: >
      iltero image check --stage plan --application api --out ./image-assurance --upload
      --image registry.example.com/acme/api@sha256:<digest>
      --build-metadata ./metadata.json --image-layout ./layout
```

The record holds the scans under `change.vulnerability_scans`. Each scan that gave a report says the CLI ran it
(`ran_by: iltero_cli`) and names the databases it used. The record keeps these files under `units/<unit>/plan/scans/`:

- a shorter copy of each report
- the manifest of each platform image a report is about
- for each Grype report, the package counts: how many packages of each type Grype found

With `--upload`, these files are sent with the record. See [In a build run](#in-a-build-run).

A scan gives no report when the scanner fails, runs longer than 65 minutes or writes too much. The same holds for a
report that is too large to record or send. What happens then depends on what the run requires:

- When the run accepts another scanner in its place, the stage stops at once and writes no record (exit `4`).
- When the run requires that scanner on its own, the stage goes on, even if another
  group of the run also names it. The record lists that platform image as not scanned by the scanner, and a warning on
  stderr says why. When no assertion of the run reads the scans, a missing scan does not change the exit code.

The stage stops and writes no record (exit `4`) when:

- Iltero Platform named no database for one of the scanners the run names, even when the run accepts another scanner
- the run was opened for other scanner releases than the ones this CLI runs
- a vulnerability database is older than the run allows
- a database cannot be downloaded or prepared
- the job's clock is more than 5 minutes behind Iltero Platform's
- the scans do not end in time for the stage to send its record
- a scanner's report cannot be read
- a scan gives no report, and the run accepts another scanner in its place and does not also require that scanner on
  its own

A scanner, a database or a copy of an image that changed stops the stage with exit `9`.

The stage holds `--out` while it scans. To check several units at the same time, give each its own `--out`.

### Local check of an image

In a project that is not linked to Iltero Platform, `image check` runs in a local run and never connects to the
network. `--local` has no effect there. `--application` is refused there (exit `2`), because a local run has no
build run.

In a linked project, `--local` follows the rules of the [local check](#local-check) of `iac check`. It runs on a
developer's machine, or in a CI job that a pull request started, and is refused in any other CI job and with
`--upload`, `--store` or `--application` (exit `2`). It prints the same notice. The record says the run was opened
locally. It is a local record.

### Vulnerability scans in a local run

In a local run, the pipeline scans the image with Trivy or Grype and gives `image check` the files they wrote. A local
run is a run the CLI opens: a project that is not linked, or `--local` in a linked project. `image check` never runs a
scanner there. It reads the files and records what each scan shows of each platform image under
`change.vulnerability_scans`. Each evaluation input's `vulnerability_findings` holds the findings. Without a scan file
and without a required image scanner, `change.vulnerability_scans` is `null` and every platform image reads as not
scanned.

The block records these facts:

- Each scan names its scanner and the version its report states.
- Each scan says it was run by the pipeline (`ran_by: pipeline`), and its run details are `null`.
- Each database has its build time, or says the build time is not stated.
- The block holds the age limit.
- The block holds the required scanner groups.
- A report or package list that the CLI's reader refused is recorded with its file name, its size and the reader's
  sentence.

#### Files and how a pipeline writes them

The reader accepts the output of the scanner versions Iltero pins: Grype 0.122.1 and Trivy 0.76.2. Run each scanner
once for each platform image, on a layout folder that holds that platform image alone. `skopeo copy --preserve-digests
docker://REPOSITORY@sha256:PLATFORM_DIGEST oci:./layout` writes one. With `--preserve-digests`, skopeo fails instead of
changing a digest.

In the commands below, `$GRYPE_DATABASE_FOLDER` and `$TRIVY_DATABASE_FOLDER` are the folders that hold each scanner's
database. Each folder must already hold the database. Fill it before the scan, for example with `grype db update`,
`trivy image --download-db-only` and `trivy image --download-java-db-only`, run with the folder as the scanner's cache
directory. Trivy then writes `db/metadata.json` and `java-db/metadata.json` there, the files that
`--vulnerability-database-metadata` and `--java-database-metadata` take. Give Grype the layout folder, here `layout`:

```bash
GRYPE_ALERTS_ENABLE_EOL_DISTRO_WARNINGS=true GRYPE_CHECK_FOR_APP_UPDATE=false GRYPE_DB_AUTO_UPDATE=false \
GRYPE_DB_CACHE_DIR="$GRYPE_DATABASE_FOLDER" GRYPE_DB_REQUIRE_UPDATE_CHECK=false \
GRYPE_DB_VALIDATE_AGE=false GRYPE_DB_VALIDATE_BY_HASH_ON_START=true GRYPE_EXTERNAL_SOURCES_ENABLE=false \
grype layout --from oci-dir --by-cve -o json -o cyclonedx-json=packages.json -c empty-grype-config.yaml > grype.json
```

`empty-grype-config.yaml` is an empty file. The first `-o json` writes the report to standard output. The second `-o`
writes the package list. Name `grype.json` and `packages.json` for each platform image, as the example at the end of
this section does. Trivy takes the same folder:

```bash
trivy image --input layout --format json --scanners vuln --list-all-pkgs --show-suppressed --skip-db-update \
  --skip-java-db-update --offline-scan --skip-version-check --disable-telemetry --cache-backend memory \
  --no-progress --cache-dir "$TRIVY_DATABASE_FOLDER" --config empty-trivy-config.yaml --ignorefile empty-ignore \
  > trivy.json
```

`empty-trivy-config.yaml` and `empty-ignore` are empty files.

| File | Option | Where it comes from |
| --- | --- | --- |
| A Trivy report | `--scanner trivy --scanner-report <path>` | The Trivy command above |
| A Grype report | `--scanner grype --scanner-report <path>` | The Grype command above, from standard output |
| Grype's package list | `--scanner-package-list <path>` | `packages.json` of the Grype command |
| A Trivy database's metadata | `--vulnerability-database-metadata <path>`, `--java-database-metadata <path>` | `db/metadata.json` and `java-db/metadata.json` in `$TRIVY_DATABASE_FOLDER` |
| The image's layout | `--image-layout <path>` | `skopeo copy --all --preserve-digests docker://REPOSITORY@sha256:DIGEST oci:PATH` |

The CLI reads what a report states. It cannot see how the pipeline ran a scanner beyond that. A Grype report states the
settings that decide what Grype matches, hides and reports, and the CLI compares them with the ones above. A Trivy
report states none of its settings. A Trivy report with `--show-suppressed` lists the findings that an ignore file or a
VEX document hid, and the CLI records the reason `findings_hidden_by_scanner_ignore_rules` for it. The CLI records no
reason for a Trivy setting that hides findings, such as `--severity`, `--ignore-unfixed` or a `TRIVY_` environment
variable. The record names a Trivy scan as run by the pipeline, with no run details. A Trivy report with a result of any
other class than the operating system's packages or a language's packages is refused whole, so run Trivy with
`--scanners vuln`.

Give one report of each scanner for each platform image. A pair of `--scanner` and `--scanner-report` repeats for each
report. The CLI ties each report to a platform image. A Grype report names the manifest it read. A Trivy report names
the image configuration, which the manifest from `--image-layout` names. A Trivy finding counts only with
`--image-layout`. A report that matches no platform image counts for every platform image its scanner gave no other
report of. Each of those scans reads `scan_names_another_image`, or for Trivy without a layout,
`scanned_image_not_confirmed`. A Grype package list goes with the Grype report of the manifest it names.

`assertions.image_scanner_requirements` names the scanners the build requires, in groups. A group is met when one of
its scanners read the platform image. A required scanner that gave no report leaves its platform images not scanned.
That shows in the findings, with the reason `platform_image_not_scanned`. It is not a coverage gap, so it does not
change the exit code to `6`. A scanner that is not required and gave a report is recorded as well.

#### Reasons a scan is not read

Each scan names why it was not read, or why its findings cannot be trusted to be complete or current. The most common
reasons:

| Reason | Meaning |
| --- | --- |
| `platform_image_not_scanned` | No report of the scanner was given for the platform image. |
| `scanner_report_refused` | A report was given and the CLI's reader refused it. The record keeps the reader's sentence and not the file. |
| `scan_names_another_image` | The report is about another image. Its findings do not count. |
| `scanned_image_not_confirmed` | A Trivy report with no manifest to tie it to the platform image. |
| `package_list_not_supplied` | A Grype report with no package list. |
| `vulnerability_database_build_time_not_stated` | A Trivy report without its database metadata. |
| `vulnerability_database_age_limit_not_set` | No `--vulnerability-database-age-limit-days`. |
| `vulnerability_database_older_than_limit` | The database is older than the limit. |
| `scanner_run_with_other_settings` | A Grype report whose settings differ from the ones in the Grype command above. |

#### What the record keeps

The record keeps each scan file under `units/<unit>/plan/scans/`. For a report, a package list or a database's metadata
it keeps a shorter document the CLI writes from the file, not the file itself. The evidence entry names the file the
pipeline gave by its file name only, and its `source.digest` is `null`. Keep the scanner's own file if you need to show
where the copy came from. A platform image's manifest is kept exactly as the layout holds it. Its `source.name` is its
digest, and its `source.digest` is the digest of the kept file. A file in which the redaction policy would hide a value
is not kept. A report or a package list is then recorded as refused, and database metadata is refused (exit `5`).

`--image-layout` replaces `--image-index`: the index is the file in the layout named by the image's digest. The layout
may hold other images, which the CLI ignores. A layout does not replace what `--build-metadata` says about the push. An
image pushed as one manifest still needs `--build-metadata` that says so, and the CLI refuses a layout and a metadata
file that disagree on whether the image is an index (exit `5`).

The CLI refuses with exit `2`:

- an unpaired `--scanner` or `--scanner-report`
- a scanner that is not `grype` or `trivy`
- `--vulnerability-database-age-limit-days` outside 1 to 30, or without a scan report or a required image scanner
- `--image-layout` with `--image-index`
- a package list for no Grype report
- Trivy metadata for no Trivy report
- two reports of one scanner about one platform image
- reports of one scanner that it cannot tie to a platform image
- two scan files with the same content, or a scan file with the content of another given file
- files that together are more than a record can keep

The CLI refuses with exit `5`:

- a scan file it cannot read, such as a missing file or a link
- a layout that is not a layout, or does not hold the image
- a layout that holds a file whose content does not match its digest
- a layout manifest in which the redaction policy would hide a value
- more reports of a scanner than the image has platform images
- a report of another platform than the index names
- a package list that names an image no Grype report read
- Trivy metadata that the reader refuses

An example, with one report of each scanner for the amd64 platform image. `IMAGE_DIGEST` holds the image's digest,
`sha256:` and 64 hexadecimal digits:

```bash
iltero image check --stage plan --out ./image-assurance \
  --image "registry.example.com/acme/api@$IMAGE_DIGEST" \
  --image-layout ./layout \
  --scanner grype --scanner-report grype-amd64.json --scanner-package-list packages-amd64.json \
  --scanner grype --scanner-report grype-arm64.json --scanner-package-list packages-arm64.json \
  --scanner trivy --scanner-report trivy-amd64.json --scanner trivy --scanner-report trivy-arm64.json \
  --vulnerability-database-metadata trivy-db/metadata.json \
  --vulnerability-database-age-limit-days 7
```

### Record

In a local run, the run's id comes from the image's digest, the commit the checkout is at and the assertion
set. The record's id comes from the run and the unit. Checking the same image again, at the same commit with the same
assertions, gives the same ids. Another commit or other assertions make another run. A build expects only its plan
stage. `stages.out_of_scope` does not apply to it.

The record's `change` names the activity `image_build` and the image by its repository and digest. With a tag,
`image.tag_resolution` names the tag (`tag`), how it was read (`read_from`) and the kept metadata file that ties it to
the digest (`read_from_evidence_ref`). `build_commit` is the commit the build tool names, or `null`. The change also
lists the platform digests, the kept index and the kept attestation.
`attestation.sent_to_server` says whether the file was sent to Iltero Platform for checking. It is `false` in a local
run. `reports` lists each test report as `{evidence_ref, format, image_digest, counts}`, sorted by `evidence_ref`. A
test report names no image, so `image_digest` is the image the pipeline gave it with. `counts` holds `tests`,
`failures`, `errors` and `skipped`. The CLI counts the report's `<testcase>` elements itself and ignores the totals a
`<testsuite>` states. It ignores a test case inside another test case. Each test case ends one way, checked in this
order: it is an error, else a failure, else skipped. `vulnerability_scans` holds the vulnerability scans, and is `null`
when none was read and no image scanner is required.
In a local run, the plan stage's `checks_enforced_in_advisory_mode` is `[]`.
The record's `evidence_refs` names each of the build's own files under `source`, by its original file name and digest.
The build's metadata file, index, attestation and test reports are kept exactly as given, so that digest is also the
digest of the kept copy. For scan files, see [What the record keeps](#what-the-record-keeps). A build deploys nothing,
so the record has no change digest and nothing to approve.

Before it writes `car.json`, `image check` checks the record the way `record verify` does, against the files it keeps.
A record that fails the check is not written (exit `4`), whatever `--advisory` says. The files the stage already copied
stay under `--out`. Only `car.json` is not written.

A build is a run of its own. An IaC check and an image check each need their own `--out`. An `--out` that holds the
other kind of run is refused (exit `5`).

`image check` writes these files under `--out`:

```text
run.json                                 the run: its id, its units and the code the plan stage produced
units/<unit>/car.json                    the unit's record
units/<unit>/unit.json                   the image's repository and digest, and the assertion set's digest
units/<unit>/plan/summary.json           the stage's result, with the keys `iac check` writes
units/<unit>/plan/events.json            one event per evaluation
units/<unit>/plan/stage.json             what ran, under which limits, with the coverage
units/<unit>/plan/contexts/              every input the evaluator saw
units/<unit>/plan/assertions/            the programs that ran and their sources
units/<unit>/plan/redaction-policy.json  the redaction policy the evaluation inputs were redacted under
units/<unit>/plan/sha256-<digest>        the artifact, tests and vulnerability_findings parts that every input was
                                         cut from, as redacted.
                                         The stage's redaction report names this file by its digest
units/<unit>/plan/build-metadata.json    the --build-metadata file
units/<unit>/plan/image-index.json       the --image-index file, or the index in the --image-layout folder
units/<unit>/plan/attestation.sigstore.json
                                         the --attestation file
units/<unit>/plan/reports/sha256-<hex>.xml
                                         each test report, under the digest of its content
units/<unit>/plan/scans/                 the scan files: reports, package counts, platform image manifests and, in
                                         a local run, database metadata
```

[`record build`](#iltero-record-build), [`record verify`](#iltero-record-verify),
[`record report`](#iltero-record-report) and [`record replay`](#iltero-record-replay) read an image build's record.
Replay checks that each evaluation input carries the record's image, and the same test
reports, in the order the record lists them, and vulnerability findings as the redacted parts the record keeps.

### Examples

```bash
docker buildx build --platform linux/amd64,linux/arm64 --push \
  --tag registry.example.com/acme/api:1.4.2 --metadata-file metadata.json .

iltero image check --stage plan --out ./image-assurance \
  --image registry.example.com/acme/api:1.4.2@sha256:<digest> \
  --build-metadata metadata.json \
  --image-index index.json \
  --test-report junit.xml
```

`index.json` is the image's index, fetched from the registry by the image's digest without changing its bytes.

An image pushed as one manifest, without a tag. The metadata file says the image was pushed as one manifest, so no
index is needed:

```bash
iltero image check --stage plan --out ./image-assurance \
  --image registry.example.com/acme/api@sha256:<digest> \
  --build-metadata metadata.json
```

### Exit codes

The codes of the plan stage. For a deployment, see
[Exit codes of a deployment](#exit-codes-of-a-deployment).

| Code | Meaning |
| --- | --- |
| `0` | Every required check passed, did not apply or was allowed to stay open (see [Checks only a server can decide](#checks-only-a-server-can-decide)), or `--advisory` let a failed or undecided check pass. |
| `1` | A check failed. |
| `2` | Usage error, such as an `--image` without a digest, a tag without `--build-metadata`, no `--image-index` when `--build-metadata` does not say the image was pushed as one manifest, more than 64 test reports, given files larger than 448 MiB together, an unpaired `--scanner`, a scan option the stage cannot use, `--image-layout` with `--image-index`, reports of one scanner the CLI cannot tie to a platform image, two scan files with the same content, a file name the record cannot hold, no assertions, or a unit the units file does not list. In a linked project, also a check outside CI without `--local`, a build run without `--upload`, a missing or invalid `--application`, `--assertions`, `--custom-policy`, `--advisory`, an option about the pipeline's own scans or a `redaction.exempt_paths` entry in a build run, no `--image-layout` in a build run that requires scanners, a refused `--local`, or, in a build run, an empty `ILTERO_SIGNING_KEYS_FILE` or a signing keys file inside the repository or `--out`. `--upload` or `--store` in a project that is not linked, and `--store` without the client of the storage's cloud. |
| `3` | A check could not be decided. On a local check where another check passed, an open [check only a server can decide](#checks-only-a-server-can-decide) is not counted. |
| `4` | The evaluator failed on a check, the CLI is older than the oldest version the run allows, Iltero Platform's answer is malformed, or the finished record failed `record verify`'s checks of the files it keeps, so no record was written. In a build run that requires scanners, also a scan that cannot be made or recorded, for the reasons in [Vulnerability scans in a build run](#vulnerability-scans-in-a-build-run). |
| `5` | A file is refused: it is not what its option names, it is about another image, the redaction policy would hide a value in it, a test report is nested too deep or is too large, a scan file is unreadable or a layout is refused, or two files other than scan files have the same content. In a build run that requires scanners, also a layout that lacks a layer. Also an image index that does not name each platform image's platform plainly, such as one with an empty variant or one digest listed for two platforms. Also an `--out` that holds another kind of run, or a unit already recorded over another image. In a build run, also a signing keys file that is refused, has expired or lists no key that can verify a signature, or a request the CLI or Iltero Platform refuses as too large, such as a record to upload larger than 5 MiB. With `--store`, also a record and files larger than 512 MiB together. A stage that has more than 1024 assertions and hand-written policies together. Also an evaluation input larger than 16 MiB, or one that holds a number outside the range a JSON number holds exactly, such as a whole number above 9007199254740991. |
| `6` | The stage did not run every required check. |
| `7` | The record could not be written, a folder under `--out` is a link, Iltero Platform refused a request for a reason other than its size or could not be reached, the signing keys file could not be downloaded, or `--store` could not store the files. Also when, with `--upload`, Iltero Platform keeps a different record of the same unit and stage from the same attempt. Also when Iltero Platform opened no run because the organization reached a limit of its plan. The message names the limit when the CLI knows it. |
| `8` | No commit for the record, no repository in a build run, or the job is not the job the run names. |
| `9` | The evaluator's binary fails its digest check. In a build run, also an answer, a bundle or reply that fails its checks, a pinned scanner, a vulnerability database or a copy of the image that changed, or an upload that Iltero Platform refuses as not matching the run. With `--upload`, also a document to send that does not match the record format, a file to send that is not the one the record names, a file Iltero Platform refuses, or an image index that does not match the record. With `--store`, also a cited file whose bytes are not the ones the record names, a `car.json` that does not hold the standard encoding of its record, or a record of another run. |

### Image deployment

`image check` records a deployment of an image to one environment in three stages, into one record under the unit:

| Stage | When to run it | What it records |
| --- | --- | --- |
| `pre_deploy` | Before the deployment | The approval gate. It starts the record. |
| `post_deploy` | After the deployment | The image the pipeline reports it deployed. |
| `post_verify` | After the rollout | What the workload's pods run, read from files the pipeline gives. |

In a project that is not linked to Iltero Platform, `image check` runs in a local run and never connects to the
network. In a linked project, each stage runs in CI, in an image deploy run. See
[In an image deploy run](#in-an-image-deploy-run).

Each stage evaluates the assertions about image releases (`spec.change_type: image_release`) at that stage. The CLI
never talks to a cluster or to a deploy tool. It reads only what the pipeline gives it.

`stages.out_of_scope` does not apply to a deployment. In a local run, a deployment expects all three stages. In an image
deploy run, the record expects `pre_deploy` and `post_deploy` always, and `post_verify` unless the run leaves it out. A
stage the run does not expect is out of scope with the reason `environment_policy`, and the stage exits `0` without
checking anything. See [A stage the run does not expect](#a-stage-the-run-does-not-expect). A later stage takes the
commit, the environment and the image from the record.

#### In an image deploy run

In a project linked to Iltero Platform, each stage of a deployment runs in an image deploy run. An image deploy run is
a tracked run about one application's image, deployed to one environment. See
[In a tracked run](#in-a-tracked-run) for what a tracked run is.

Each stage asks Iltero Platform for a run token for that stage of the image deploy run of the application given with
`--application` and the environment given with `--environment`. `image check` prints "This stage opened run X on the
server." or "This stage joined run X on the server."

An image deploy run runs only in a CI job. Outside CI, `image check` refuses it (exit `2`). `--local` is refused at
every deployment stage (exit `2`). `--application` and `--environment` are both required (exit `2` without them).
An application key follows the same rule as an environment name (see [Configuration file](#configuration-file)).
`image check` refuses a key or a name that breaks this rule (exit `2`) before it fetches an identity token.
`--assertions`, `--custom-policy` and `--advisory` are refused (exit `2`).

The stage uses the server's [signing keys file](#signing-keys-file), gets the job's identity token and verifies the
run's bundle, as `iac check` does in a tracked run. It refuses an answer for another application, environment or stage
(exit `9`).

The pre-deploy stage then downloads Iltero Platform's reply for the unit. The request names the unit and the image
given with `--image`, by its repository and digest. The reply holds the approvals, earlier evaluations and commit review
that the stage's assertions read. It also names the build of the image that Iltero Platform accepted for the
environment, or no build. The record names that build under `change.build`, or `null` when none was accepted. The
pre-deploy stage of the record keeps the approvals and the commit review its assertions read, as for an IaC change.
`image check` refuses a reply issued for another run, stage, application, environment or change (exit `9`), and an
accepted build whose platform images include the deployed image itself (exit `9`). The working tree must be at the
commit of the CI job (exit `8` otherwise). When Iltero Platform refuses the request, the stage stops (exit `7`, or `5`
when the request is too large).

Iltero Platform can name the accepted build only after the build has sent its record with
`image check --stage plan --upload`. Order the pipeline so that this upload has succeeded before the
deployment's pre-deploy stage starts.

The post-deploy and post-verify stages continue the record that the pre-deploy stage wrote under `--out`. Before they
fetch an identity token, they refuse a record written by a local run, and a record for another environment
than `--environment` (exit `9`). They then refuse a record of another run than the one of the job, and a record of
another commit than the one of the CI job (exit `9`). The message about another run says to give a new folder with
`--out`. They also refuse a record that disagrees with Iltero Platform's answer about whether the environment is
production (exit `9`).

With `--upload`, `image check` sends the unit's record and then the stage's evaluation results. The upload follows the
rules of `iac check --upload`. When Iltero Platform refuses what was sent as not matching the run, the command exits
`9` and the message names the reason. The exit code is the higher of the stage's and the upload's, in the order of the
exit code table.

With `--store`, `image check` keeps the unit's record and every file it cites in the run's storage, before any
`--upload`. It follows the rules of [`iac check --store`](#storing-the-record-and-its-files). `--upload` and `--store`
in a project that is not linked are refused (exit `2`).

```yaml
permissions:
  id-token: write
steps:
  - run: >
      iltero image check --stage pre_deploy --application api --environment production
      --image registry.example.com/acme/api@sha256:<digest> --out deploy-assurance --upload
  # Deploy the image, then report it.
  - run: >
      iltero image check --stage post_deploy --application api --environment production
      --image registry.example.com/acme/api@sha256:<digest> --out deploy-assurance --upload
```

#### Vulnerability scans in an image deploy run

A deployment runs no scanner. Its pre-deploy stage reads what the scans of the accepted build found. Those scans ran in
the build run (see [Vulnerability scans in a build run](#vulnerability-scans-in-a-build-run)).

The stage downloads the scan files that the accepted build cites: each scanner's report, each platform image's manifest
and the package counts. It checks the size and digest of each file before it reads it. When the build cites no scan,
the stage downloads nothing, and every platform image reads as not scanned.

The stage applies the rules of the image deploy run, not those of the build run:

- The run can name groups of scanners. One scanner of each group must have read each platform image.
- The run sets how many days old a vulnerability database may be, counted at the time of the deployment. A database
  that was recent enough for the build can be too old for a later deployment.

A platform image has unknown findings, beside those its scans reported, in these cases among others:

| Reason | Case | What to do |
| --- | --- | --- |
| `platform_image_not_scanned` | The build has no scan of the platform image, or none by any scanner of a group the run names. | Build the image again in a build run that requires the same scanner groups. |
| `vulnerability_database_older_than_limit` | A scan used a database that is now too old. | Build the image again, which scans it with a recent database. |

A check that reads the findings is then undecided, unless a finding the scans reported fails it.

The record keeps an exact copy of each file under `units/<unit>/pre_deploy/scans/`, and `--store` stores the copies.
`--upload` does not send them. In the record's list of files, `collected_at` is when the deployment kept its copy, not
when the scan ran. Each scanner's report holds the scan's own time.

When the stage cannot use a file, it stops before it writes anything under `--out`:

| Cause | Exit code |
| --- | --- |
| Iltero Platform no longer holds the file. Build the image again, and deploy that build. | `4` |
| The project's redaction policy would hide a value in the file. Change the policy so that it does not hide this value. If the value is a secret, remove it from the image instead. | `5` |
| The file could not be downloaded. | `7` |
| Iltero Platform says it never accepted the file. | `9` |
| The file differs from the one the build cites, or the CLI cannot read it. | `9` |
| The report is from another scanner, or used another vulnerability database, than the build says. | `9` |
| The build cites a file larger than a build can send, or files that are too large together. | `9` |

#### Exceptions in an image deploy run

In an image deploy run, the pre-deploy stage applies the exceptions of the run, and no others. Each exception is about
findings. It names an assertion, the repository the image was built from, the environment, and the vulnerabilities it
accepts in which packages.

An exception can cover a failed result of `ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_DEPLOY` or
`ILT.IMAGE.CHANGE.VULNERABILITIES.NO_FIXABLE_CRITICAL_OR_HIGH`. The result is covered only when exceptions cover every
finding the check fails on. Each of those exceptions must be for the run's environment and for the repository of the
accepted build. It must be in force at the stage's reference time. No exception covers a result while a platform image
has unknown findings, for example because a vulnerability database is too old. A covered result stays `fail` in the
record. The stage lists it under `stages.pre_deploy.served_exceptions.excepted_failures`, with its assertion, its
evaluator (`engine`), and each finding with the exception that covers it (`excepted_findings`). When exceptions cover
every failed check in full, the step passes, as at the plan stage of an IaC change (see [Exceptions Iltero Platform
serves](#exceptions-iltero-platform-serves)).

The stage keeps a copy of the exceptions as `units/<unit>/pre_deploy/served-exceptions.json`, in canonical JSON, as the
plan stage of an IaC change does. It keeps the copy also when no build was accepted. The record's
`stages.pre_deploy.served_exceptions` names the copy by `digest` and `copy_path`, and lists `excepted_failures`. It is
`null` at the later stages and in a local run.

#### Pre-deploy stage of a deployment

The pre-deploy stage is the approval gate before the deployment. It starts the record. `--image` names the image to
deploy by its digest alone, as `repository@sha256:<digest>`. The CLI refuses an image named with a tag (exit `2`).
In a project that is not linked, the environment is the one the project's rules give the current branch when
`--environment` is not given. With no environment, the stage exits `8`.

The change is the image, by its repository and digest, deployed to the unit's environment. The change digest
(`change.digest`) names exactly that. So an approval of the digest approves exactly that image in that environment.

The stage always evaluates two built-in assertions about whether the environment accepted the image:

| Assertion | Holds when |
| --- | --- |
| `ILT.IMAGE.CHANGE.BUILD.BUILT_IN_A_TRACKED_RUN` | The image was built in a tracked run, a run the server opened, from a source the environment allows. It applies only when the environment does not allow the image as an external image (see the next row). It fails when the server recorded no such build. |
| `ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ALLOWED` | The environment allows this exact image, by its repository and digest, as an external image: an image built outside Iltero. In an image deploy run, the assertion is `not_applicable`. |

In a local run, both assertions are undecided, with the reason
`not_supplied_by_the_server`, and the record names no build. Without `--advisory`, the stage then exits `3` at best.
An image build applies no exceptions. A deployment applies only the exceptions Iltero Platform serves in an image deploy
run (see [Exceptions in an image deploy run](#exceptions-in-an-image-deploy-run)).

Each evaluation input at the pre-deploy stage also carries `vulnerability_findings` for the build Iltero Platform
accepted. In a local run it is unknown, with the reason `not_supplied_by_the_server`. When Iltero Platform accepted no
build, it is unknown with the reason `no_build_accepted`. In both cases, the starters
`ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_DEPLOY` and
`ILT.IMAGE.CHANGE.VULNERABILITIES.NO_FIXABLE_CRITICAL_OR_HIGH` are undecided. Otherwise it lists each platform image of
the accepted build with what its scans found (see
[Vulnerability scans in an image deploy run](#vulnerability-scans-in-an-image-deploy-run)). The two starters
cannot pass while a platform image has unknown findings.

In an image deploy run, the stage reads the approvals, earlier evaluations, the commit review and the verified source
from Iltero Platform's reply for the unit. In a local run, they read as
unknown, with the reason `not_supplied_by_the_server`. So an assertion that reads them, such as the starter
`ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED` or `ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED`, is undecided (exit
`3`).

The starter `ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED` counts an approval only when Iltero Platform says the
approver is not an author of the change. An author of the change is anyone who wrote or committed one of its commits, or
opened its pull request. When the commit review is unknown, or did not judge every commit, Iltero Platform cannot say
that an approver is not an author. No approval counts, and the assertion fails. The CLI refuses an answer from Iltero
Platform that holds an approval it marks as given by an author when the run's settings do not count such approvals (exit
`4`).

The starter `ILT.COMMON.CHANGE.SOURCE.ALLOWED_PIPELINE` holds when the deploying job ran
from a pipeline definition its environment allows. In a local run, the assertion is undecided.

`--advisory` turns a failed or undecided assertion into exit `0`. Only the pre-deploy stage of a deployment takes
it, in a local run.

In a local run, the run's id comes from the image's digest, the environment, the commit and the assertion
set. In an image deploy run, Iltero Platform issues it. The CLI refuses a unit
that already has a record under `--out` (exit `5`). Give each deployment a fresh `--out`.

#### Post-deploy stage of a deployment

`--image` names the image the pipeline reports it deployed, by its digest alone. The report names no time. The
pipeline made it by the time the stage ran. Nothing verifies the report.

The stage always evaluates the built-in assertion `ILT.IMAGE.DEPLOYMENT.CONTENT.DEPLOYED_IMAGE_MATCHES`.
It holds when the repository and digest the pipeline reports are those of the image the pre-deploy stage
checked. It is the pipeline's own report, and does not show what runs in the workload. Post-deploy assertions in the
project run too.

Without a record for the unit under `--out`, the stage exits `5` and says "Run the pre-deploy stage first".

#### Post-verify stage of a deployment

The post-verify stage checks what the workload runs after the rollout. A workload is the Kubernetes object whose
controller runs the image's pods: a Deployment, a StatefulSet or a DaemonSet of `apps/v1`. The pipeline reads the
workload, its pods and the objects between them, and gives the CLI the files it read.

Read the files in this order, each with `kubectl get --raw` from its API path:

```bash
kubectl get namespace kube-system -o jsonpath='{.metadata.uid}'   # the value of --cluster-id
kubectl get --raw /apis/apps/v1/namespaces/<namespace>/deployments/<name> > workload-before.json
kubectl get --raw '/api/v1/namespaces/<namespace>/pods?labelSelector=<selector>' > pods.json
kubectl get --raw '/apis/apps/v1/namespaces/<namespace>/replicasets?labelSelector=<selector>' > pod-owners.json
kubectl get --raw /apis/apps/v1/namespaces/<namespace>/deployments/<name> > workload-after.json
```

`<selector>` is the workload's label selector, such as `app=api`. For a StatefulSet or a DaemonSet, read
`statefulsets` or `daemonsets` in place of `deployments`, and skip the ReplicaSets. The pods of those workloads name the
workload itself, so `--pod-owners` is refused for them (exit `2`). A Deployment's pods name its ReplicaSets, so
`--pod-owners` is required for a Deployment (exit `2` without it).

The record names each of these files by its name alone. The CLI refuses a file whose name a record cannot hold before
anything runs (exit `2`), by the same rule as [`iac check`](#options).

The CLI refuses these files (exit `5`):

- A list built by `kubectl get -o json`. That `List` names no version (`metadata.resourceVersion`) of what it lists.
- Two reads of the workload at different versions. The workload changed while its pods were listed. Read all four
  files again.
- One page of a longer list, which names `metadata.continue` or a `metadata.remainingItemCount`. Read the whole list,
  without a limit.
- Two reads of different workloads, a workload of another kind, or a workload without `metadata.generation`.
- A pod or a ReplicaSet of another namespace than the workload's.
- A file with a key shaped like a credential.
- A file larger than 64 MiB, or whose redacted copy is larger than 64 MiB.

A pod is the workload's when its controller is the workload itself, or one of a Deployment's ReplicaSets. Each owner
is matched by its `apiVersion` (`apps/v1`), its kind, its name and its uid.

The CLI redacts each file before it reads it. The copy it keeps holds only the fields the reading uses, such as each
object's identity and owners, each container's name and image, the image each container runs and the rollout's
counts. It hides every other field, with the reason `field_not_read`. A container's environment (`env`) is one of
these fields. The CLI also hides a copy of an environment value elsewhere in any file of the reading, with the reason
`sensitive_value_reuse`, when the value is at least 8 characters long. The redaction policy may hide more. The CLI
reads the workload from the redacted copy, and the record keeps that copy. When the policy hides a field the reading
needs, the CLI refuses the file (exit `5`) and names the field. Allow its path in the redaction policy
(`redaction.exempt_paths`).

The stage always evaluates the built-in assertion `ILT.IMAGE.DEPLOYMENT.DRIFT.RUNNING_IMAGE_MATCHES`. It
holds when the rollout finished and every live pod of the workload runs, in every compared container, the deployed image
or one of the accepted build's platform images. A container is compared when its image is from the deployed repository.
The assertion fails while the rollout has not finished. A record made in a project that is not linked has no accepted
build. There, a compared container of a live pod that runs any other digest than the deployed one, a platform image's
included, leaves the assertion undecided (exit `3`). In such a project, the assertion holds only when every compared
container runs the deployed digest itself.
Post-verify assertions in the project run too.

When an image deploy run leaves out the post-verify stage, the stage reads none of these
files and exits `0`. See [A stage the run does not expect](#a-stage-the-run-does-not-expect).

#### Record of a deployment

The record's `change` names the activity `image_deploy`, the change's digest and the image by its repository and digest.
`build` names the build accepted for the environment, by its run, the digest of its record and its platform images'
digests. It is `null` when no build was accepted, and in a local run. The post-deploy stage adds `deployment`: the
reported image's repository and digest, and who reported it (`reported_by`). In a local run, the pre-deploy stage's
`checks_enforced_in_advisory_mode` is `[]`. That of each later stage is `null`. The post-verify stage adds
`drift_check`: the workload and its cluster as the pipeline named them, its rollout, the containers of its pod template,
what every container of its pods ran, and how many live pods were read. Neither part names a time. Each stage names only
when it ran (`observed_at`). `drift_check` names each kept file by its entry in the record's `evidence_refs`, such as
`post_verify/pods.json`. That entry names the file as the pipeline gave it under `source`, by its name and its [given
file digest](#digests). For the other fields, see the record format in
[`iltero-schemas`](https://github.com/ilterohq/iltero-schemas).

`image check` writes these files under `--out`, beside `run.json`, `car.json` and `unit.json`:

```text
units/<unit>/pre_deploy/                             the stage's files, as listed for the plan stage of a build
units/<unit>/pre_deploy/redaction-policy.json        the redaction policy every stage redacts under
units/<unit>/pre_deploy/served-exceptions.json       in an image deploy run: the exceptions of the run, in
                                                     canonical JSON
units/<unit>/pre_deploy/scans/                       in an image deploy run: an exact copy of each scan file the
                                                     accepted build cites
units/<unit>/post_deploy/                            the stage's files
units/<unit>/post_verify/                            the stage's files
units/<unit>/post_verify/workload-before-pods-listing.json
units/<unit>/post_verify/pods.json
units/<unit>/post_verify/pod-owners.json             for a Deployment only
units/<unit>/post_verify/workload-after-pods-listing.json
                                                     each file the pipeline gave, as redacted
```

[`record verify`](#iltero-record-verify), [`record report`](#iltero-record-report) and
[`record replay`](#iltero-record-replay) read a deployment's record. Replay checks that each evaluation input carries
the record's change: its digest, the image's repository and digest, and the build. Each pre-deploy input must also
carry the approvals and the commit review that the record's pre-deploy stage keeps. Each post-deploy and post-verify
input must also carry the record's deployment. Each post-verify input must also carry the record's reading of the
workload (`drift_check`).

#### Example of a deployment

```bash
iltero image check --stage pre_deploy --out ./deploy-assurance --environment production \
  --image registry.example.com/acme/api@sha256:<digest>

# Deploy the image, then report it.
iltero image check --stage post_deploy --out ./deploy-assurance \
  --image registry.example.com/acme/api@sha256:<digest>

# Wait for the rollout, read the four files in order, then:
iltero image check --stage post_verify --out ./deploy-assurance \
  --cluster-id <uid> \
  --workload-before-pods-listing workload-before.json \
  --pods pods.json \
  --pod-owners pod-owners.json \
  --workload-after-pods-listing workload-after.json
```

#### Exit codes of a deployment

| Code | Meaning |
| --- | --- |
| `0` | Every required check passed or did not apply, an exception of the run covers every failed check in full, or `--advisory` at the pre-deploy stage let a failed or undecided check pass. Also, in an image deploy run, a post-verify stage that the run does not expect. Nothing is checked or added to the record (see [A stage the run does not expect](#a-stage-the-run-does-not-expect)). |
| `1` | A check failed that no exception of the run covers in full. At the pre-deploy stage of an image deploy run, `ILT.IMAGE.CHANGE.BUILD.BUILT_IN_A_TRACKED_RUN` fails when Iltero Platform recorded no such build. |
| `2` | Usage error, such as an option the stage does not take, a missing `--image`, an `--image` with a tag or without a digest, a missing `--cluster-id` or workload file, a `--cluster-id` that is not a uid, a workload file whose name a record cannot hold, `--pod-owners` missing for a Deployment or given for a StatefulSet or a DaemonSet, or an `--environment` the project does not declare. In a linked project, also a check outside CI, a missing or invalid `--application` or `--environment`, `--assertions`, `--custom-policy` or `--advisory`, a `redaction.exempt_paths` entry, an empty `ILTERO_SIGNING_KEYS_FILE`, or a signing keys file inside the repository or `--out`. In a project that is not linked, `--application`, `--upload` or `--store`. `--store` without the client of the storage's cloud. |
| `3` | A check could not be decided. In a local run, an assertion that reads approvals, earlier evaluations or the commit review always is, and so are `ILT.IMAGE.CHANGE.BUILD.BUILT_IN_A_TRACKED_RUN` and `ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ALLOWED`. |
| `4` | The evaluator failed on a check, the CLI is older than the oldest version the run allows, or Iltero Platform's answer is malformed. Also a scan file of the accepted build that Iltero Platform no longer holds. |
| `5` | A file is refused, as listed for the post-verify stage. In an image deploy run, also a signing keys file that is refused, lists no key that can verify a signature, or has expired at the pre-deploy stage, a scan file of the accepted build in which the redaction policy would hide a value, or a request the CLI or Iltero Platform refuses as too large, such as a record to upload larger than 5 MiB. At the pre-deploy stage, also a unit that already has a record. At a later stage, also no record for the unit, a record of another activity, a record that already has the stage or a later one, a post-verify stage before the post-deploy stage, or another `--environment` or redaction policy than the record's. In a project that is not linked, also a post-verify stage that the record leaves out. |
| `6` | The stage did not run every required check. |
| `7` | The record could not be written, a folder under `--out` is a link, Iltero Platform refused a request for a reason other than its size or could not be reached, the signing keys file could not be downloaded, or `--store` could not store the files. Also when, with `--upload`, Iltero Platform keeps a different record of the same unit and stage from the same attempt. Also when Iltero Platform opened no run because the organization reached a limit of its plan. The message names the limit when the CLI knows it. |
| `8` | No commit or no environment for the record, no repository in a tracked run, or the job is not the job the run names. Also an answer that the run does not expect the stage, issued to another pipeline run, attempt or job. |
| `9` | The evaluator's binary fails its digest check, or the record fails its integrity checks. In an image deploy run, also an answer, a bundle or reply that fails its checks, a reply that names another CI job than the job running the pre-deploy stage, a scan file of the accepted build that is refused (see [Vulnerability scans in an image deploy run](#vulnerability-scans-in-an-image-deploy-run)), a record under `--out` of a local run, of another run or environment, or of another commit, a record that disagrees with Iltero Platform's answer about the run, the stage or the environment, or an upload that Iltero Platform refuses as not matching the run (the message names the reason). With `--upload`, also a document to send that does not match the record format. With `--store`, also a cited file whose bytes are not the ones the record names, a `car.json` that does not hold the standard encoding of its record, or a record of another run. |

## `iltero image scan`

`image scan` records a vulnerability scan of an external image: a container image that another party built, such as a
vendor's. The pipeline scans the image with Trivy or Grype and gives `image scan` the files they wrote. `image scan`
checks the image and those files against your assertions and writes the record under `--out`. A scan has one stage,
the plan stage. Each image gets its own record, under its unit.

`image scan` never runs a scanner. It reads the scan files exactly as `image check` does in a local run. See
[Vulnerability scans in a local run](#vulnerability-scans-in-a-local-run) for the files, how a pipeline writes them,
why a scan may not be read and what the record keeps. A platform image that no scan read is not scanned, and the
record lists it as such.

`image scan` evaluates the assertions about image releases (`spec.change_type: image_release`) at the plan stage, such
as the starters `ILT.IMAGE.ARTIFACT.VULNERABILITIES.ALL_PLATFORMS_SCANNED_AT_BUILD` and
`ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_BUILD`. Each evaluation input holds the image, its
platform digests and the findings for each platform image. It holds no build commit, no attestation and no test
report. The build assertions about image releases, such as `ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN`,
`ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_FOR_RUN` and `ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT`, do not apply to
a scan. The scan leaves them out, and its stage record lists them in `excluded_assertions`. A project whose only
assertions are build assertions exits `6` on a scan.

### Usage

```text
iltero image scan --image <repository@sha256:digest> --out <path> [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--image <reference>` | The image to scan, by its digest without a tag: `repository@sha256:<digest>`. A tag is refused (exit `2`). | Required |
| `--out <path>` | The directory to write the record under. | Required |
| `--unit <name>` | The part of your project the image belongs to. Give each image its own unit when several images share one `--out`. See [Units](#units). | `root` |
| `--image-index <path>` | The image's index, exactly as the registry holds it, for an image built for several platforms. At most 4 MiB, with at most 16,384 JSON values nested at most 64 levels deep. Its digest must be the digest in `--image`. | None. Without it or `--image-layout`, the image is taken as pushed as one manifest |
| `--image-layout <path>` | The image as an OCI image layout folder. It replaces `--image-index`, and giving both is refused (exit `2`). | |
| `--scanner <grype\|trivy>` | The scanner that wrote the report given by the next `--scanner-report`. Repeatable. | |
| `--scanner-report <path>` | A report of the scanner the matching `--scanner` names. One scanner may give a report for each platform image. | |
| `--scanner-package-list <path>` | The CycloneDX package list Grype wrote beside a Grype report. Repeatable, at most once for each Grype report. | |
| `--vulnerability-database-metadata <path>` | The `metadata.json` of the Trivy vulnerability database the Trivy report used. Needs a Trivy report. | |
| `--java-database-metadata <path>` | The `metadata.json` of the Trivy Java database the Trivy report used. Needs a Trivy report. | |
| `--vulnerability-database-age-limit-days <days>` | How many days old a scan's vulnerability database may be, from `1` to `30`. Needs a scan report or a required image scanner (exit `2`). | None. Without it, every scan reads `vulnerability_database_age_limit_not_set` |
| `--config <path>` | The project configuration file. | `.iltero/config.yml`, found from the current directory |
| `--assertions <path>` | An assertion file or directory. Repeatable. | `assertions.paths` |
| `--custom-policy <path>` | A directory of hand-written Rego policy with its own `manifest.yaml`. Repeatable. | `assertions.custom_policies` |
| `--advisory` | A failed or undecided check does not fail the step, and the command exits `0`. | off |
| `--local` | In a project linked to Iltero Platform, scan the image on this machine or in any CI job. Required there. | off |
| `--keep-scratch` | Keep this command's scratch files for inspection. | off |
| `--format <text\|json>` | `text` for a person. `json` prints one JSON object on stdout, with the keys `iac check` prints. See [Output](#output). | `text` |

`image scan` needs at least one `--scanner` and `--scanner-report` pair, or a required image scanner in
`assertions.image_scanner_requirements` (exit `2`). It has no `--upload` and no `--store`. The record names the commit
of the git repository that holds the configuration. If the CLI cannot find a commit, the run stops with exit `8`.

### Local scan

`image scan` always runs in a local run and never connects to the network. In a project that is not linked to Iltero
Platform, `--local` has no effect.

In a linked project, `image scan` needs `--local` (exit `2` otherwise).
`--local` runs on a developer's machine and in any CI job. `image scan` then prints "This is a local scan. Its record
is a local record. It is not sent to the server."

The record says the run was opened locally (`run.opened_by: local`). It is a local record, and it cannot be uploaded.

### Record of a scan

The run's id comes from the activity, the image's digest, the commit the checkout is at and the assertion set. The
record's id comes from the run and the unit. So the ids stand for the image, the commit and the assertions, not for
the scan results. Scanning the same image again, at the same commit with the same assertions, gives the same ids.
Write each scan to a fresh `--out`. A scan never takes the id of a build of the same image.

The record's `change` names the activity `external_image_scan`, the image by its repository and digest, and no tag.
It lists the platform digests that the kept index lists, or none for an image pushed as one manifest.
`index_evidence_ref` names the kept index, or is `null`. `vulnerability_scans` holds the scans, and lists each platform
image that no scan read as not scanned. A scan builds and deploys nothing, so the record belongs to no environment, has
no change digest and has nothing to approve.

Before it writes `car.json`, `image scan` checks the record the way `record verify` does, against the files it keeps.
A record that fails the check is not written (exit `4`). An `--out` that holds another kind of run is refused (exit
`5`).

`image scan` writes the files that `image check` writes for a build (see [Record](#record)), without the metadata
file, the attestation and the test reports. The kept index is `units/<unit>/plan/image-index.json`, and the scan
files are under `units/<unit>/plan/scans/`.

[`record build`](#iltero-record-build), [`record verify`](#iltero-record-verify),
[`record report`](#iltero-record-report) and [`record replay`](#iltero-record-replay) read the record.

### Example

`IMAGE_DIGEST` holds the image's digest, `sha256:` and 64 hexadecimal digits. The layout folder holds the image's
index and the manifest of each platform image:

```bash
skopeo copy --all --preserve-digests "docker://registry.example.com/vendor/agent@$IMAGE_DIGEST" oci:./layout

iltero image scan --out ./scan-assurance \
  --image "registry.example.com/vendor/agent@$IMAGE_DIGEST" \
  --image-layout ./layout \
  --scanner grype --scanner-report grype-amd64.json --scanner-package-list packages-amd64.json \
  --scanner trivy --scanner-report trivy-amd64.json --vulnerability-database-metadata trivy-db/metadata.json \
  --vulnerability-database-age-limit-days 7
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Every required check passed or did not apply, or `--advisory` let a failed or undecided check pass. |
| `1` | A check failed. |
| `2` | Usage error, such as an `--image` with a tag or without a digest, no scan report and no required image scanner, an unpaired `--scanner`, `--image-layout` with `--image-index`, reports of one scanner the CLI cannot tie to a platform image, two scan files with the same content, given files larger than 448 MiB together, a file name the record cannot hold, no assertions, or a unit the units file does not list. In a linked project, also a scan without `--local`. |
| `3` | A check could not be decided. A report about another image leaves its platform image not scanned: `ILT.IMAGE.ARTIFACT.VULNERABILITIES.ALL_PLATFORMS_SCANNED_AT_BUILD` fails and `ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_BUILD` is undecided, so the scan exits `3`. |
| `4` | The evaluator failed on a check, or the finished record failed `record verify`'s checks of the files it keeps, so no record was written. |
| `5` | A file is refused: it is not what its option names, it is about another image, the redaction policy would hide a value in it, a scan file is unreadable or a layout is refused. Also an `--out` that holds another kind of run, or a unit already recorded over another image. |
| `6` | The stage did not run every required check. |
| `7` | The record could not be written, or a folder under `--out` is a link. |
| `8` | No commit for the record. |
| `9` | The evaluator's binary fails its digest check. |

## `iltero image statement`

`image statement` writes the files to attach to a built image. Run it in the job that built the image, after
[`run close`](#iltero-run-close) has closed the build's [tracked run](#in-a-build-run). It reads the records that
`image check` wrote under `--out`. It then fetches the run's signed statement from the Iltero Platform the project is
linked to. It checks every record against the statement, and writes the records and the statement, with an index, to
the `attach` folder under `--out`. A program that attaches files to the image, such as an OCI registry client, reads
that folder.

The command needs a linked project. In a project that is not linked, it exits `2` before it reads any file, and the
message tells you to add a `platform` section to the configuration file. See [Configuration file](#configuration-file).

`image statement` catches mistakes in the pipeline. It is not the control.
[`image admission check`](#iltero-image-admission-check) checks the attached files again, together with the build's
verdict, its evidence, its source and the image. Attach the files only after `image statement` exits `0`.

### Usage

```text
iltero image statement --out <path> [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--out <path>` | The directory `image check` wrote the records to. It must hold the record of each unit under `units/<unit>/car.json`, all from one run. The command writes the `attach` folder inside it. | Required |
| `--config <path>` | The project configuration file. | `.iltero/config.yml`, found from the current directory |
| `--format <text\|json>` | `text` for a person. `json` prints one JSON object on stdout. See [Output](#output-of-image-statement). | `text` |
| `--signing-keys-file <path>` | The server's [signing keys file](#signing-keys-file). It must not have expired, and must be outside `--out`. | `ILTERO_SIGNING_KEYS_FILE`, otherwise downloaded from the linked server |

`ILTERO_API_URL` must name the server the project is linked to (exit `2` otherwise). In a CI job the CLI asks the CI
system for an identity token for each request. On a CI system it cannot ask, set `ILTERO_ID_TOKEN`, which allows one
request.

### What the command does

The command checks everything that needs no network first, so a mistake costs no wait. When no signing keys file is
given, it downloads the server's and keeps it in memory only. It then fetches the statement. When Iltero Platform has
not signed the statement yet, the CLI asks again, at least 15 seconds apart, for up to 30 minutes. It then checks every
record against the statement, and writes the files.

The command writes everything or nothing. It writes no file unless every unit's record passes. It refuses an `attach`
folder that exists already, whether it is a folder, a file or a link, and exits `2` before it asks Iltero Platform for
anything. It never replaces a file. Remove the folder, or choose another `--out`, and run the command again.

### Files written

The files are private to the user who ran the command. Their names are fixed.

| File under `<out>/attach/` | Content |
| --- | --- |
| `<unit>.record.json` | A copy of the unit's record, byte for byte. One file for each unit. |
| `run-statement.json` | The run's signed statement, as Iltero Platform sent it. |
| `attach.json` | The index. It gives the run id, and for each unit the digests of the image, and the file name, media type, digest and size of the two files that belong to the unit. |

The CLI writes `attach.json` last. A folder without `attach.json` is incomplete: do not attach it.

### Output of `image statement`

With `--format json`, the command prints one object on stdout. On success, with exit `0`:

```json
{
  "written": true,
  "run_id": "5f0c7d1e-3b2a-4c86-9a14-7e6d2b8f0a35",
  "directory": "/work/assurance/attach",
  "units": ["root"],
  "files": ["root.record.json", "run-statement.json", "attach.json"],
  "exit_code": 0,
  "signing_keys_file": {
    "source": "downloaded",
    "server_address": "https://iltero.example.com/v1"
  }
}
```

When there is no statement, nothing is written. The command exits `7` and prints:

```json
{
  "written": false,
  "reason": "timed_out",
  "exit_code": 7,
  "signing_keys_file": {
    "source": "given",
    "server_address": null
  }
}
```

`signing_keys_file` says whether the signing keys file was `given` or `downloaded`, and from which address. It is `null`
when the file could not be downloaded.

| `reason` | Meaning |
| --- | --- |
| `statement_not_made` | Iltero Platform made no statement for this run. |
| `deployment_does_not_sign` | Iltero Platform does not sign statements for this build. |
| `statement_not_ready` | Iltero Platform had not signed the statement yet, and the job's `ILTERO_ID_TOKEN` allows one request only. Close the run, then run the command again. |
| `timed_out` | Iltero Platform did not sign the statement within 30 minutes, or the CLI sent its limit of 50 requests. Close the run, then run the command again. |
| `refused` | Iltero Platform refused the request, for the statement or for the signing keys file. |
| `not_reached` | The CLI got no usable answer from Iltero Platform, to either request. |

In every case the text output prints the reason in a sentence on stderr. A failure that is not "no statement" prints no
JSON object.

### Example

```bash
iltero image check --application web --out ./assurance --upload ...
iltero run close ...
iltero image statement --out ./assurance
```

The files to attach are then `./assurance/attach/root.record.json`, `./assurance/attach/run-statement.json` and
`./assurance/attach/attach.json`.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The files were written. |
| `2` | The project is not linked, `ILTERO_API_URL` is unset or names another server than `platform.api_url`, an `attach` folder exists already, `ILTERO_SIGNING_KEYS_FILE` is set but empty, or the signing keys file is inside `--out` or inside the repository. |
| `4` | The downloaded signing keys file is not one the CLI accepts, or an unexpected error. Nothing was written. |
| `5` | A record under `--out` cannot be read: there is no record, or a record is not one this CLI reads, is not the record of an image build, is for another unit than its folder, or belongs to another run than the other records. Also a signing keys file that the CLI refuses or that has expired. |
| `7` | There is no statement, with the reason in the JSON output, the signing keys file could not be downloaded, or the files could not be written. |
| `9` | A record does not match the statement. For example, the statement is for another organization than the one the project is linked to, its signature does not verify with the keys the signing keys file lists, the run did not end closed, or the statement lists a unit that has no record under `--out`. The message names up to three problems. No file was written. |

## `iltero image admission check`

`image admission check` decides whether to admit one container image, for example before a cluster runs it. It reads
the record that a tracked build attached to the image, and the files that record names. It admits the image only when
that record is the build's accepted record and says every check the build required was met with its evidence whole.
The command runs offline. It reads no registry and makes no network request. A program that already fetched the files
from the registry, such as an admission controller, runs it.

A decision is about one image at the moment it is made. The command keeps nothing.

### Usage

```text
iltero image admission check --image <sha256:digest> --manifest <path> --record <path> --statement <path>
  --expectations <path> [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--image <digest>` | The digest of the image to decide on, `sha256:` and 64 lowercase hexadecimal digits. It is the digest of the image's index, or of one of its platform images. Anything else is a usage error (exit `2`). | Required |
| `--manifest <path>` | The build's record as attached to the image: the Open Container Initiative (OCI) manifest that refers to the image. At most 64 KiB. | Required |
| `--record <path>` | The build's record, the first file the manifest names. At most 5 MiB. | Required |
| `--statement <path>` | The run statement, the second file the manifest names. At most 16 MiB. | Required |
| `--expectations <path>` | What the check expects of the build. See [Expectations file](#expectations-file). At most 1 MiB. | Required |
| `--format <text\|json>` | `text` for a person. `json` prints the decision as one JSON object on stdout. | `text` |
| `--signing-keys-file <path>` | The server's [signing keys file](#signing-keys-file). Required, by this option or by the variable (exit `2` without it). It must not have expired (exit `5`). Keep it in another folder than the `--manifest`, `--record`, `--statement` and `--expectations` files (exit `2`). | `ILTERO_SIGNING_KEYS_FILE` |

Each file must exist and be a regular file reached through no link. The CLI checks that `--record` and `--statement`
are the files the manifest names, by size and digest.

### Expectations file

The expectations file is a JSON document. Every field is required. A field that leaves a question open is written as
`null`, which is not the same as an empty list. A file with a missing or an unknown field, or with a key given twice,
is refused (exit `5`). So is a file that another user could replace: one that another user owns or that its group or
other users can write to, or one in such a folder unless the folder is sticky.

| Field | Meaning |
| --- | --- |
| `server` | The name of the server the build's run statement must come from, as a host name. |
| `organization_id` | The organization the build must have run for, as a UUID. |
| `allowed_sources` | The repositories the build may have run in, at least one. Each entry has `ci_provider`, `ci_instance` (the host name of the CI system, such as `github.com`) and `repository_id`. |
| `allowed_pipeline_definitions` | The pipeline definitions the build's job may have run from. Each entry has `repository`, `path`, and exactly one of `ref` or `commit`, the other `null`. `null` allows any definition of an allowed repository. `[]` allows none. |
| `required_assertions` | The digests of the assertion documents the build must have evaluated, such as `sha256:…`. `null` expects none. |
| `require_policy_results_decided_again` | `true` to admit only a build whose policy results the server decided again with the same results. |

The [AdmissionExpectations][admission-expectations] format describes every field.

[admission-expectations]: https://docs.iltero.com/schemas/documents/image/image-admission/expectations-and-decision

### Output

The text format starts with one sentence that says whether the image is admitted and why, then lists the image, what
it matched, the run, the record's digest, the signing key, the expectations' digest and the signing keys file:

```text
Admitted: the run statement signed by <key id> lists this build's record as accepted; the record states …
  Image: sha256:…
  Matched: the build's image
  Run: 7c1f0d52-…
  Run ended at: 2026-12-01T09:30:00Z
  Record: sha256:…
  Signed by: <key id>
  Expectations: sha256:…
  Signing keys file: The file given is for the server platform.example.com and names …
```

Notes follow when the signing keys file has no expiry date, or was issued before the run statement was signed.

`Matched` reads "the build's image" or "a platform image of the build". An image that is not admitted prints
`Not admitted:` and the reason. The lines that name the run appear only when the run statement's signature held.

The JSON format prints these keys:

| Key | Meaning |
| --- | --- |
| `admitted` | `true` when the image is admitted. |
| `reason` | `admitted`, or why the image is not admitted. See below. |
| `sentence` | The reason in one sentence. |
| `image_digest` | The digest given with `--image`. |
| `expectations_digest` | The digest of the expectations the decision was made against. |
| `run_id`, `record_digest`, `key_id`, `run_ended_at` | The run, its record, the signing key and the time the run ended. `null` until the run statement's signature held. |
| `matched` | `image` or `platform_image` when admitted, otherwise `null`. |
| `signing_keys_file` | The signing keys file used: its `operator`, `server`, `issued_at`, `expires_at` (`null` when it has no expiry date) and `digest`. |
| `signing_keys_file_notes` | The notes on the age of the signing keys file, as in the text output. A note never changes the decision. |

The `reason` of an image that is not admitted is one of these:

| Reason | The image is not admitted because |
| --- | --- |
| `attached_record_unreadable` | The manifest is not a build's record attached to this image. |
| `record_unreadable` | The record is not the file the manifest names, or is not a record. |
| `run_statement_not_verified` | The run statement is not the file the manifest names, or its signature does not verify with a key the signing keys file lists, including when the file does not list its key. |
| `another_server` | The build ran on another server than `server`. |
| `another_organization` | The build ran for another organization than `organization_id`. |
| `not_an_image_build` | The record is not one of an image build. |
| `run_abandoned` | The build's run was abandoned. |
| `run_statement_does_not_hold` | The run statement does not agree with the record. |
| `not_the_record_that_counts` | The run statement does not list this record as the one that counts for its unit. |
| `bundle_signing_key_not_held` | The signing keys file does not list the key that signed the build's assertion bundle. Get the current file from the server that opened the run. |
| `bundle_signing_key_revoked` | A key that signed the build's assertion bundle is revoked. |
| `run_left_gaps` | The run left a required result unanswered or a document unaccepted. |
| `source_not_allowed` | The build ran in a repository that `allowed_sources` does not list. |
| `pipeline_definition_not_allowed` | The build ran from a pipeline definition that `allowed_pipeline_definitions` does not list. |
| `expected_assertion_not_required` | The record holds no evaluation of an assertion in `required_assertions`. |
| `policy_results_not_decided_again` | `require_policy_results_decided_again` is `true` and the server did not decide the policy results again with the same results. |
| `verdict_not_met` | The build's checks were not all met. |
| `evidence_has_gaps` | The build's evidence is not whole. |
| `another_image` | The record names another image than `--image`. |

### Example

The expectations file `expectations.json`:

```json
{
  "server": "platform.example.com",
  "organization_id": "5f0f4e0e-7a0b-4c52-9d3e-2b1c6a8d9e10",
  "allowed_sources": [
    {"ci_provider": "github_actions", "ci_instance": "github.com", "repository_id": "123456789"}
  ],
  "allowed_pipeline_definitions": null,
  "required_assertions": null,
  "require_policy_results_decided_again": false
}
```

`IMAGE_DIGEST` holds the image's digest. `manifest.json`, `record.json` and `statement.json` are the manifest
attached to the image and the two files it names, fetched from the registry:

```bash
iltero image admission check \
  --image "$IMAGE_DIGEST" \
  --manifest manifest.json --record record.json --statement statement.json \
  --expectations expectations.json \
  --signing-keys-file /etc/iltero/signing-keys.json
```

### Exit codes

This command has its own meaning for the exit codes. An error never exits `0`.

| Code | Meaning |
| --- | --- |
| `0` | The image is admitted. |
| `1` | The image is not admitted, for any reason. |
| `2` | Usage error, such as an `--image` that is not a digest, a file that does not exist, no signing keys file, or a signing keys file in the same folder as a file the command reads. The image is not admitted. |
| `4` | The decision could not be made. The image is not admitted. |
| `5` | A file cannot be read or is over its size limit, or the expectations file is not accepted. Also a signing keys file that is refused or has expired. The image is not admitted. |

## `iltero record build`

`record build` gathers a unit's record and every file it cites into `<out>/units/<unit>/car-<uuid>/`, a
self-contained directory called the record package. Run it after the last stage. It prints how many files it wrote,
`MANIFEST.json` included.

`<uuid>` is the record's id, `metadata.uuid` in `car.json`. The CLI derives it from the run's id and the unit, so the
same run and unit always give the same id. A record whose id does not follow from its run and unit fails its integrity
checks (exit `9`).

### Usage

```text
iltero record build --out <path> [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--out <path>` | The directory that `iac check` or `image check` wrote. | Required |
| `--unit <name>` | Which unit's record to build. See [Units](#units). | `root` |
| `--allow-missing-stages` | Build even though some expected stages have not run. | off |

The record package contains:

```text
car.json        the record, naming the record package's own paths
MANIFEST.json   every file in the record package with its digest, and the path
                each path field of the record held before packaging
README.txt      what the directory is, how to check it, and what the record says
                about its completeness, verdict, scope, approvals, commit
                review and CI job
assertions/     each rule as written, beside the program compiled from it
                and each stage's compiled.json, which lists them
artifacts/      every file the record cites, named by its digest (sha256-<hex>). The copy of the
                project's exceptions file keeps its suffix, as sha256-<hex>.yaml
bundle/         which programs were loaded together, and the digest of that set
```

`record build` packages the record as `iltero-schemas` defines. It rewrites each path field of the record, such as an
evidence entry's `path` or a stage's `events.path`, to where the record package keeps the file. `MANIFEST.json` keeps
the path each field held before, under `unpackaged_paths`. Each key is the field's JSON Pointer, for example
`/evidence_refs/0/path`. A JSON Pointer names one field of a JSON document by its path from the top.

`record build` refuses a `car.json` that is not written exactly as the contract writes it, in canonical JSON
(exit `9`). Canonical JSON is the one byte-for-byte form the contract defines for a JSON document.

If a stage the record expects has not run, `record build` refuses and names the missing stages. With
`--allow-missing-stages`, it builds anyway and the record package names the pending stages. Which stages a record
expects is set in the [configuration file](#stages) and by the run.

### Examples

```bash
iltero record build --out ./assurance
iltero record build --out ./assurance --unit network
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The record package was written. |
| `2` | An expected stage has not run, and `--allow-missing-stages` was not given, or the units file does not list the unit. |
| `5` | `--out` holds no record for the unit, or the record cannot be read. This includes a record whose evidence register lists one path more than once, and a runtime check's record with a file of its evaluations or resolutions missing. The message names the file. |
| `9` | The record fails its integrity checks, is not written exactly as the contract writes it, a file it cites does not match the digest the record names for it, or a stage names a file the record does not cite. |

## `iltero record verify`

`record verify` checks a record against the files it cites and against itself, and gives the record a trust level.
Run it when you receive a record or before you hand one on.

### Usage

```text
iltero record verify <target> [options]
```

`<target>` is a record package directory, a unit directory under `--out`, a unit folder of an extracted
[audit package](#iltero-audit-package), or a `car.json` with its cited files beside it. For a unit folder of an
extracted audit package, the CLI reads the cited files from the run folder two levels up, which holds the run's
`run-statement.json`. Pass that file with `--statement`. See
[Cited files](#cited-files).

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--format <text\|json>` | `text` for a person. `json` prints the verification report. | `text` |
| `--statement <file>` | The run statement Iltero Platform signed when the record's run ended. See [Run statement](#run-statement). | `run-statement.json` beside a record package, if present |
| `--signing-keys-file <path>` | The server's [signing keys file](#signing-keys-file). Keep it [apart from the record](#where-to-keep-the-file). | `ILTERO_SIGNING_KEYS_FILE`, otherwise none |

A record of a tracked run needs the signing keys file. The command never downloads it. Without the file, or when the
file does not list the key that signed a stage's bundle, the verification is not decided and the command exits `9`. See
[A signing key not given](#a-signing-key-not-given). A record of a local run needs no file. A file that has expired is
still used, and a warning on stderr says so. The exit code does not change.

The CLI first reads the record against the format defined by `iltero-schemas`. A record that fails the format exits
`5`. Before it reads any other file, the CLI adds up the sizes on disk of the files the record cites and, in a record
package, the files the manifest lists. When those files hold more than 576 MiB together, the command exits `9` and
reads none of them.
The CLI then checks that:

- every cited file is present with the digest and size the record gives it, and the record keeps a file with the
  redaction policy digest its stages name
- a bundle of assertions that a stage ran, when the server served it, is kept with the digest the stage names. A key
  that the signing keys file lists, and does not list as revoked, signed it. The signature verifies, and each
  evaluation names a program the bundle holds
- each rule's document and program match the record's index, and in each stage the events name exactly the assertions
  the stage's index lists. In a runtime check's record, the record's rows name them, one row for each assertion
- in a runtime check's record, which lists no events and names no events file, the numbered evaluation files
  (`runtime/evaluations/001.json`, `002.json` and so on) that its evidence register lists hold every evaluation. They
  agree with the counts of the record's rows, and the evaluations the record lists are the first of them that failed or
  were not decided. When the record lists numbered resolution files (`runtime/resolutions/001.json` and so on), they
  hold every resource that resolves to the unit. Resolving each resource's cloud identity again gives the resource its
  file names. A record of a run that no server opened lists no resolution files. A changed file fails verification, and
  so does a link or a folder in place of a file. A missing file leaves the verification not decided. See
  [A runtime check's files not given](#a-runtime-checks-files-not-given)
- each built-in assertion and each shipped starter in the record is the one the installed `iltero-schemas` ships,
  unchanged, at the same version, with the same program
- each suppressed result names exactly the exception that the kept exceptions file gives it, or none when the file gives
  none. In a stage that kept the run's exceptions, the failed results listed under `served_exceptions.excepted_failures`
  are exactly the ones the kept copy covers
- each result that a scanner decided follows from the files its stage kept: the scanner check mapping, the report, what
  was read from it, the plan and the assertion. Each kept report can be read by its scanner's reader, and its
  `redacted_values` counts the redaction markers it holds
- each check the plan stage postponed is one the contract allows it to postpone, and each post-verify evaluation about
  a resource settles one of them
- every evaluation that the policy evaluator decided names an input its stage kept, with the digest the evaluation
  names. The input is for the same assertion, stage and subject as the evaluation. For an infrastructure change, the
  input holds no value that the record's redaction policy hides. The input names the record's environment (name and
  `production`) and, when it names a change, the record's change. This shows only that the inputs and the record agree
  about whether the environment is production
- for an infrastructure change, each assertion the plan stage evaluated has an evaluation for every resource of the kept
  plan that it is about. The resources the stage left out, and its count of settings matched to a resource by inference,
  are the ones the kept files give
- every other value the contract recomputes matches, such as each stage's counts, verdict and coverage gaps, the
  record's verdict, its change digest and its id
- in a local run, every plan digest is the digest of a redacted plan the record keeps. For every other digest, the CLI
  checks only its form and the version of its rule. See [Digests](#digests)
- for an image build, the kept files agree with the record: the platform digests are the ones the kept index lists, the
  kept metadata file names the image, its tag and its build commit, and the attestation is the build provenance of the
  image. For an image deployment, the kept workload files show the reading the record holds. For an external image scan
  (activity `external_image_scan`), the platform digests are the ones the kept index lists
- the record is written exactly as the contract writes it, with every field present and `null` where a field has no
  value
- in a record package, every file matches the manifest, no unlisted file is present, and `unpackaged_paths` in
  `MANIFEST.json` names exactly the record's path fields

`record verify` does not check that the resource values in an evaluation input are the ones the kept plan holds.

A record package passes the same checks as the folder it was built from.

For a record package, `record verify` puts back the paths `unpackaged_paths` keeps and works out the digest of the
record as it was written. A note on stderr names it. `MANIFEST.json` is not signed, so the note shows only that the
package is consistent.

For each stage whose served bundle passed every check, a warning on stderr names the key that signed it and the server
the signing keys file lists it for. It says that this does not sign the record.

### A signing key not given

The CLI cannot check a bundle's signature when no signing keys file is given, or when the file does not list the key
that the bundle names. When it finds no other problem, the verification is not decided. The command exits `9`, and the
trust level is `self_attested` with the reason `signing_key_not_held`. This does not show that the record is wrong, or
that it is right. The file may be another server's or an earlier issue, the bundle may not be the server's, or the
record may have been changed. Give the server's current file and run the command again.

A bundle signed with a key the file lists as revoked fails verification (exit `9`).

### A runtime check's files not given

A runtime check's record keeps its evaluations, and the resources that resolve to its unit, in numbered files beside
the record. When some of these files are not there, the CLI cannot decide whether the record holds, because a missing
file may be one that would show a problem. The CLI still checks every file that is there.

- When the files that are there show no problem, the verification is not decided, and the command exits `9`. The CLI
  lists each missing file on stderr, with the digest the record names it by. With `--format json`, the report still goes
  to stdout, and the list to stderr.
- When the files that are there show a problem, the record fails verification. The CLI reports every problem they
  show, and lists the missing files among the problems.
- A link or a folder in place of one of these files is not a missing file. It counts as a changed file, and the record
  fails verification (exit `9`).
- A file that is there but cannot be opened or read stops the command with exit `5`. The message names the
  file and the reason, and says that the record was not verified.

A record package lists every file in its manifest. So a file of a runtime check missing from a record package fails
verification (exit `9`), and the verification is not left undecided.

```text
Error: units/database/runtime/evaluations/001.json is not given. The record names it by sha256:97de…
```

A record whose verification is not decided is never trusted, even when a run statement lists it as accepted. Its trust
level is `self_attested` with the reason `runtime_files_not_given`. When the run statement given does not accept the
record, the reason is the statement's own instead, as in the table of [trust levels](#run-statement).

### Run statement

A run statement is a file that Iltero Platform signs when a tracked run ends. Pass it with `--statement`. The CLI never
downloads a run statement and never writes one.

`record verify` reads the file `--statement` names. Without `--statement`, when the target is a record package, it
reads `run-statement.json` from the folder that holds the package, if that file exists. It never reads a statement
inside the package, or beside a unit folder or a `car.json`. `record report` reads a statement only from
`--statement`, so without it the same package can read `policy_enforced` in `record verify` and `self_attested` in
`record report`. `record replay` reads none.

The CLI checks the statement's signature with the keys that the signing keys file lists. The CLI then compares the
statement with the record, for example its run, unit, environment, stages and bundle.

When no signing keys file is given, or the file does not list the statement's key, the CLI does not check the signature.
It says so, names the key, and exits `9`. Do not rely on such a statement unless a file from the server's operator lists
that key.

`record verify` and `record report` do not compare a record with the other records its run statement accepts for the
unit. When the record is policy-enforced and the statement accepts other records, `record verify` prints this note on
stderr, and `record report` lists it with its other notes: "The run statement accepts N other records of this unit. This
command does not compare them. An audit package grades this record self-attested until they are compared." The same
record can therefore be `policy_enforced` in `record verify` and `self_attested` with the reason
`other_records_not_given` in `audit package`.

A storage is attested when Iltero Platform has checked that it keeps files where they cannot be deleted before their
retention period ends. When the run statement given says that the storage for the run's kept files was not attested, or
that the organization had connected none, `record verify` prints a note on stderr, and `record report` lists it with its
other notes. The note says why Iltero cannot show the files were kept that way. A copy of a kept file can still be
checked against the digest its record names. A record whose run statement says the storage was attested gets no such
note.

The trust level says how far the record can be relied on. A record whose own checks fail is never trusted, whatever a
statement says of it.

| Trust level | Reason | When | The CLI says | Exit |
| --- | --- | --- | --- | --- |
| `policy_enforced` | `run_statement` | A run statement whose signature verifies lists the record as one Iltero Platform accepted, and the record matches it in every field the statement covers. | "The server that opened the run accepted this record and signed for it: a run statement it signed with a trusted key lists this record. This says the server accepted the record, not that what it records met its checks." | `0` |
| `self_attested` | `run_opened_locally` | The CLI opened the run. Only the record's writer vouches for it. | "A local run, opened by the CLI, not by a server: only the record's writer vouches for it, and no server signs for it." | `0` |
| `self_attested` | `no_statement_given` | The run is a tracked run, and no run statement was given. | "The record says a server opened the run, and no run statement was given, so only the record's writer vouches for it." | `0` |
| `self_attested` | `refused_by_server` | The run statement lists the record as one Iltero Platform refused. | "The run statement says the server refused this record." | `9` |
| `self_attested` | `not_checked_by_the_server` | The run statement lists the record as one Iltero Platform received but did not check. | "The run statement says the server received this record but never checked it." | `9` |
| `self_attested` | `run_statement_key_not_held` | No signing keys file is given, or the file does not list the statement's key, so its signature was not checked. | "The run statement names a signing key that the signing keys file given to the verifier does not list, or no such file was given, so its signature was not checked and nothing it says is taken. The file may be another server's or an earlier issue, or the statement may be forged; this does not show which. Get the server's current file and check again. If the key is still not listed, do not rely on the record." | `9` |
| `self_attested` | `run_statement_does_not_hold` | The statement's signature does not verify, its key is revoked, or the record differs from the statement, as with a statement of another run. | "The run statement given could not be verified, or does not match this record; the problems listed say why." | `9` |
| `self_attested` | `integrity_failed` | The record and the files it cites do not hold together. | "A file the record cites does not match the digest the record names, an assertion bundle's signature does not hold or its key was revoked, or the record breaks one of its own rules, so nothing the record says about itself is taken." | `9` |
| `self_attested` | `runtime_files_not_given` | A file of a runtime check the record lists is not given, the files that are there show no problem, and either no run statement is given or the one given accepts the record. See [A runtime check's files not given](#a-runtime-checks-files-not-given). | "A runtime check's file the record lists is not given, so the record is not verified, even when a run statement accepts it; a file not given may be one that would have shown a problem." | `9` |
| `self_attested` | `signing_key_not_held` | No signing keys file is given, or the file does not list the key that signed a stage's bundle, and no other problem was found. See [A signing key not given](#a-signing-key-not-given). | "A stage's assertion bundle names a signing key that the signing keys file given to the verifier does not list, or no such file was given, so its signature was not checked and the record is not verified, even when a run statement accepts it. The file may be another server's or an earlier issue, the bundle may not be the server's, or the record may have been changed; this does not show which." | `9` |
| `self_attested` | `records_of_the_unit_disagree` | The record disagrees with another record of its unit and run that the run statement accepts and that the package holds or the CLI was given. Only `audit package` compares records. See [Other records of a unit](#other-records-of-a-unit). | "Another record of this unit and run, held in the package or given beside it, holds part of this record differently; the disagreements listed say where. The record is treated as having a problem, even when a run statement accepts it, and this does not say which record is right." | `9` |
| `self_attested` | `other_records_not_given` | The run statement accepts the record, but another record it accepts for the unit is in neither the package nor the `--cited-files` folder, or was left unread. Only `audit package` compares records. See [Other records of a unit](#other-records-of-a-unit). | "The run statement accepts this record, but not every record it accepts for this unit was compared with it, because a record was not held in the package or given beside it, or was left unread; the records listed say which. The record is not policy-enforced, and its properties show what the record claims until those records are compared. Give the verifier the records listed. Records left unread past the most a verifier reads for one unit cannot be compared, so a record of such a unit stays self-attested." | `6` |
| `self_attested` | `other_record_wrong_file` | A file given beside the package for another record the run statement accepts for the unit is not that record. A wrong file the package holds is the run problem `other_record_wrong_file_in_the_package` instead. Only `audit package` compares records. See [Other records of a unit](#other-records-of-a-unit). | "A file held in the package or given beside it for another record that the run statement accepts for this unit is not that record, so it was not compared; the records listed say which. The record is treated as having a problem, even when a run statement accepts it." | `9` |

The CLI names `policy_enforced` as Policy-enforced and `self_attested` as Self-attested, followed by the reason in
words. These words, like the words for results and verdicts, are the ones `iltero-schemas` defines, so the CLI and
Iltero Platform say the same thing.

For a record of a tracked run, with no statement given or found, a note on stderr reads:

```text
No run statement was given for this record of a tracked run. Give it with --statement <file>.
```

```bash
iltero record verify --statement ./run-statement.json --signing-keys-file ../signing-keys.json \
  ./assurance/units/root/car-<uuid>
```

A note on stderr also says when a record that agrees with its files names an Open Policy Agent release or program file
other than the one this CLI carries. It says how to run the checks again with
[`record replay --allow-different-evaluator`](#iltero-record-replay). The exit code does not change. A Markdown or HTML
`record report` lists the same note under "Does the evidence match?".

### Output

The text output starts with one line that says whether the record verified:

| Case | First line |
| --- | --- |
| A record package holds together, and nothing signs for it | "The files the record and its manifest list agree with each other. This does not show who wrote them, because the record is not signed." |
| A record package holds together, and a run statement that holds lists it | "The files the record and its manifest list agree with each other. A run statement lists this record. The run statement is signed with a key of SERVER, according to the signing keys file you gave." |
| A unit directory or a `car.json`, which has no manifest, holds together, and nothing signs for it | "The files the record cites agree with it. This does not show who wrote them, because the record is not signed." |
| A unit directory or a `car.json`, which has no manifest, holds together, and a run statement that holds lists it | "The files the record cites agree with it. A run statement lists this record. The run statement is signed with a key of SERVER, according to the signing keys file you gave." |
| The record holds together, and the run statement given does not hold | "Verification failed: the run statement given does not verify, or does not match this record." |
| The record holds together, and the run statement given lists it as refused, or as received but not checked | The trust level's sentence, such as "The run statement says the server refused this record." |
| The record does not hold together | "Verification failed: 3 problems. Nothing the record says is established." |
| Files of a runtime check are not given, and the files that are there show no problem | "Verification could not be decided: 1 file of a runtime check is not given. No problem was found in the files given. The checks that require every file were not made. Nothing the record says is established." When the run statement given does not accept the record, the trust level's sentence comes first. |
| No signing keys file lists the key of a stage's bundle, and no other problem was found | "Verification could not be decided: the signature of an assertion bundle the server sent was not checked. No other problem was found. The checks that require the signature were not made. Nothing the record says is established." |
| The record holds together, and the signature of the run statement given was not checked | "The run statement's signature was not checked, because" and the reason: no signing keys file was given, or the file does not list the key. |

A list of claims follows. Each claim states what verification can and cannot establish. For a local run:

```text
  Trust level            Self-attested — a local run, opened by the CLI, not by a
                         server: only the record's writer vouches for it, and no
                         server signs for it
  Signed by              NONE — no run statement was given, or its signature
                         did not verify
  Run statement          NONE GIVEN — no run statement was read
  Record integrity       HOLDS TOGETHER — file digests only. Anyone who can
                         edit this record can recompute every digest in it
  Framework compliance   NOT ASSESSED — a record says what was checked and how
                         it came out; it never establishes compliance with a
                         framework
  Evidence status        WHOLE — every required check was run and nothing is
                         missing from the evidence
  Completeness           ALL STAGES REPORTED — every stage in scope ran. This
                         says which stages ran, not whether their assertions
                         passed
  Verdict                CHECKS NOT MET. 41 checks: 38 passed, 3 failed
  Scope                  in scope: plan, post_deploy, post_verify; pre_deploy left
                         out: this stage runs only in a run the server opens, and
                         this is a local run
  Authorization          NOT EVIDENCED — the pre-deploy approval gate is out of
                         scope because this stage runs only in a run the server
                         opens, and this is a local run; look for the approval in
                         the pull request review or the change ticket
  Commit review          NOT EVIDENCED — the pre-deploy stage is out of scope
                         because this stage runs only in a run the server opens,
                         and this is a local run; look at the change's pull
                         requests and their reviews at the git host
  CI job                 NONE — this is a local run, and no server verified a
                         CI job
  Assertion results      NOT RE-RUN BY VERIFY — verification reads the recorded
                         results. `iltero record replay` runs them again
  Policy source          COMPILED — every program was compiled from its
                         assertion, and can be compiled again
  Plan binding           SAME PLAN — the applied plan is the checked plan, by the
                         files the pipeline supplied; nothing observed the apply
                         independently
  Deployment             3 changes: 2 applied, 1 done without an operation
  Drift check            REPORTED BY THE PIPELINE — by the IaC tool's times, two
                         readings were taken at 2026-10-29T02:28:13Z and
                         2026-10-29T02:29:15Z, at least 60 seconds apart. The
                         latest found no difference in the 20 resources the
                         deployment left. Readings do not cover resources
                         outside the state, or values the tool does not read
                         back.
  Coverage               plan: 5 assertions from the project's files, over 20
                         subjects (counted from the resources the plan lists);
                         post_deploy: 1 assertion from the project's files, over
                         1 subject (the deployment of the unit); post_verify: 1
                         assertion from the project's files, over 1 subject (the
                         deployment of the unit)
```

For a record of a tracked run, verified with a run statement that holds:

```text
  Trust level            Policy-enforced — the server that opened the run
                         accepted this record and signed for it: a run statement
                         it signed with a trusted key lists this record. This
                         says the server accepted the record, not that what it
                         records met its checks
  Signed by              The run statement is signed by key KEY_ID, which the
                         signing keys file given to the verifier lists for the
                         server SERVER. …
  Run statement          HOLDS — it lists this record as subject. The run
                         statement says this record holds no scanner result to
                         count
  Record integrity       HOLDS — a run statement names the digest of this record
                         as it was written. The run statement is signed with a
                         key of SERVER, according to the signing keys file you
                         gave
```

| Claim | Meaning |
| --- | --- |
| Trust level | The trust level and its reason in words, starting lower-case after the dash and without the reason's final full stop. See [Run statement](#run-statement). |
| Signed by | The key that signed the run statement, and the signing keys file that lists it: its server, its operator, when it was issued and its digest. `NONE` when no statement was given, or its signature was not checked or did not verify. |
| Run statement | `NONE GIVEN` when no statement was read. `HOLDS` with how the statement lists the record, such as `subject`. When the statement signs a part of a stage that the record keeps no copy of, the line adds ". Not compared, because the record keeps no copy:" and each such part with its stage, for example `pre-deploy apply job details`. `NOT CHECKED` when no signing keys file lists the statement's key. `DOES NOT HOLD` with every problem found, each as a sentence, or with the reason of the trust level. The first one starts lower-case, for example `DOES NOT HOLD — the run statement says the server refused this record`. When the statement does not hold and lists no problem, the reason reads "the run statement given could not be verified, or does not match this record". When the statement holds and lists the record, the line ends with one sentence that says what the statement states of the counting of the record's scanner results. It always starts "The run statement says", because the line reports the statement's word and not a finding of the CLI: "The run statement says the server counted this record's scanner results", "The run statement says this record holds no scanner result to count", or "The run statement says the server does not count the scanner results of this kind of change, so they are the pipeline's word". The line has no such sentence when the statement gives none for the record. |
| Record integrity | `HOLDS` when the record holds together and a run statement that holds names the digest of the record as it was written. `HOLDS TOGETHER` when the record holds together and nothing signs for it: its digests show the files did not change by accident, but not who wrote them. `FAILED` with the number of problems. `NOT DECIDED` when a signing key, or files of a runtime check that the record lists, are not given and no problem was found. |
| Framework compliance | Always `NOT ASSESSED — a record says what was checked and how it came out; it never establishes compliance with a framework`. |
| Evidence status | Whether the evidence behind the verdict is whole. `WHOLE`, or `HAS GAPS` followed by every reason, the leading one first. Each reason gives its cause in words, the stage it comes from, and its code, for example `HAS GAPS — at the plan stage, the plan does not say it is complete (plan_not_complete)`. Reasons are separated by `;`. |
| Completeness | `ALL STAGES REPORTED` when every stage in the record's scope ran, or `STAGES MISSING` with the stages that did not. It never says whether assertions passed. |
| Verdict | `CHECKS MET`, `CHECKS NOT MET`, `CHECKS UNDECIDED`, or `CHECKS INCOMPLETE`, with the verdict's reason in words in brackets when it has one, then how many checks ended each way: passed, failed, could not be decided, did not apply, not run, or ended in an evaluator error. An incomplete verdict's reason reads "the stage did not run every required check" or "an evaluator failed, so the stage did not run every required check", for example `CHECKS INCOMPLETE (the stage did not run every required check). 12 checks: 9 passed, 3 not run`. A verdict not met because every failure has an exception reads `CHECKS NOT MET (every required check that failed is covered by an exception of the run; the checks still did not pass)`. The report names a stage's verdict the same way, with its reason in brackets. |
| Scope | The stages in scope, and why each other stage is out. |
| Authorization | The approvals the pre-deploy stage's assertions read. `LISTED, NOT SIGNED` names each one: who gave it and the kind of that account (user, machine user or app), how it was obtained and what it approved. An approval of a change approves that change's plan. An approval of a run does not approve the content of its plan. A self-approval names the policy version that permitted it. When the server could not tell whether the approver also started the run or the CI attempt, the line says so. An approval by an author of the change names the policy version that permitted it. When the server could not tell whether the approver is an author of the change, the line says so. With no approval listed, the line reads `NOT EVIDENCED`, says why, and says where to look instead. For a record whose kind of work has no approval stage, such as an image build, it reads `NOT APPLICABLE`. |
| Commit review | Whether every commit the change ships was reviewed, as the pre-deploy stage kept it. The line names the head commit, the repository and the commit the count starts after. It says which accounts the git host links the counted commits and their pull requests to, or that the server did not say. These are the accounts the commits declare. Iltero does not verify them. It ends by saying that the record is not signed, so anyone who can edit it can change it. `REVIEWED` when every commit was reviewed, or when there were no commits to check. `NOT REVIEWED` names up to five commits that were not reviewed, each with the reason, and counts the rest, which the pre-deploy stage lists. It also reads `NOT REVIEWED` when the review starting point is not in the head commit's history, when the head commit is older than the review starting point, or when the change's source commit or the image's build commit is not the verified commit. `COULD NOT DECIDE` when there were too many commits to check. `NOT PERFORMED` when the repository has no review starting point. `NOT EVIDENCED` when the pre-deploy stage has not run, when it is out of scope (the line gives the record's reason), when it kept no commit review, or when it kept a marker in its place. It then says to look at the change's pull requests and their reviews at the git host. For a record whose kind of work has no pre-deploy stage, such as an image build, it reads `NOT APPLICABLE`. |
| CI job | `NONE` for a local run. For a tracked run, `NOT IN THE RECORD`. The line names the run to ask about. |
| Policy source | `COMPILED` when every program was compiled from an assertion. `CUSTOM POLICY` with a count when some rules were hand-written. |
| Plan binding | `NOT CHECKED` (no post-deploy stage yet), `SAME PLAN`, `SAME PLAN IN EVERY VALUE THE RECORD KEEPS`, `ANOTHER PLAN APPLIED` or `NOT DECIDED`. `SAME PLAN IN EVERY VALUE THE RECORD KEEPS` is given when the plans match in a local run whose plan stage was given no `--saved-plan`. The check then compared the plans without their hidden values. Give `--saved-plan` at the plan and post-deploy stages to compare those values too. The line rests only on the files the pipeline supplied. |
| Deployment | How many changes the apply made, and whether each was applied, done without an operation, failed, not attempted or unknown. When the apply log reports errors, the line says that the apply failed and how many errors there are. When the log was cut short, the line says that the log does not show whether the apply finished. For an image deployment: the image checked at the pre-deploy stage, its environment and that stage's verdict in words, such as `checks met`, the build a server accepted or none, and the image the pipeline reported it deployed, by the time the post-deploy stage ran, with the clock that time was read from: "the runner's clock" or "the time the server gave". Nothing verified the deployment. When the post-deploy stage did not read the state, the line says so, and says that post-verify cannot run. `NO DEPLOYMENT` before the post-deploy stage. The line never says the image was approved. The Authorization line says that. |
| Drift check | `REPORTED BY THE PIPELINE` with what the post-verify readings found: when the IaC tool dated them, the minimum interval, how many of the resources the deployment left drifted, how many the first reading alone found changed or deleted, and how many differed only by empty tags. It then says what readings cannot see. `NOT READ BACK` when the record has no post-verify stage, with the reason when the stage is out of scope. For an image deployment: the workload and its cluster, as the pipeline named them, whether the rollout finished, how many live pods were read of how many expected, and that the CLI was given the files by the time the post-verify stage ran, with the clock that time was read from. The line says that the record does not show when the pipeline read the cluster. `NOT READ BACK` before the post-verify stage. For a runtime check, the line opens with a label, then the reason in words. The label is `REPORTED BY THE PIPELINE` when its drift check agrees with the unit's applied identities document (the list of the unit's resources, and the cloud identifier of each, that a tracked change's post-deploy stage sent). It is `DOES NOT MATCH` when the drift check does not agree with that document, and `NOT SUPPLIED` when the pipeline supplied none. It is `OUTSIDE THE RUN'S TIME` when the run statement shows a reading made outside the time the run allows, and `NOT COMPARED` when the check was resolved against applied identities documents other than the ones the run statement signs. Any other result is labelled by its state alone, such as `NOT ASSESSED`, `NOT PERFORMED` or `NOT ESTABLISHED`. When a drift check was supplied, the line then says how many resources the pipeline says two readings found changed and deleted. It says that `record report` lists more when other resources differed without counting as drift. It also says that nothing shows the unit's current state is the one a tracked change applied. [`record report`](#iltero-record-report) gives the details. When the pipeline said the scanner wrote no report, the line also says that the stage read no deployed resource. |
| Image | For an image build: the image as `repository@digest`, its platforms as read from the kept index or `pushed as one manifest, with no index`, and the tag, tied to the digest by the build tool's metadata file. No registry was consulted. For an external image scan: the image as `repository@digest`, its platforms as read from the kept index or `pushed as one manifest, with no index`, and no tag, as nothing ties a tag to this digest. |
| Build | For an image build: the commit the build tool names, not verified, or `NO COMMIT`. What became of the attestation: "no attestation", "attestation kept, not sent to the server; the CLI did not check its signature", or "attestation kept and sent to the server; the server's answer is in the evaluation inputs the record keeps, and the CLI did not check its signature". How many test reports the pipeline alone tied to the image. Then `the record keeps no vulnerability scan` when it names none. Otherwise how many of the image's platform images a vulnerability scan read, such as `1 of 2 platform images read by a vulnerability scan`. For an external image scan: that the run scanned an image another party built, so the record names no build commit, no attestation and no test report. Then how many of the image's platform images a vulnerability scan read. |
| Coverage | For each stage, how many assertions ran over how many subjects, and how they were counted. |

The text output leaves out the lines that do not describe the record's activity:

| Activity | Lines left out |
| --- | --- |
| IaC change | Image, Build |
| Image build | Plan binding, Deployment, Drift check |
| Image deployment | Plan binding, Image, Build |
| External image scan | Plan binding, Deployment, Drift check |
| Runtime check | Plan binding, Deployment, Image, Build |

When the record fails its integrity check, the CLI prints the first five claims (Trust level, Signed by, Run
statement, Record integrity and Framework compliance), and every other line reads `NOT ESTABLISHED`.

When the verification is not decided, the CLI prints the first five claims, and Record integrity reads `NOT DECIDED`.
The Verdict line shows the record's own verdict as "NOT CHECKED — the record says: …", because the CLI could not
check it. Every other line reads `NOT ESTABLISHED` with what was not given, such as
`NOT ESTABLISHED — the signature of an assertion bundle the server sent was not checked`.

After the claims, a "Signing keys file" line describes the file given, or reads "none given". It is left out when the
Signed by line names the file. A last line gives the time of the verification.

For an image build, an image deployment or an external image scan, the text output then prints "Notes on the
vulnerability scans:" on stdout, followed by the notes that [`record report`](#iltero-record-report) lists. A record
that does not verify gets no notes. `--format json` prints no notes.

`--format json` prints the verification report on stdout and nothing else, in the format `iltero-schemas` defines. The
report has `apiVersion: iltero.com/v1` and `kind: VerificationReport`. Its `metadata` names the verifier and the time
it verified the record (`verified_at`), by the clock of the machine that ran it. The report names the record by its
`uuid` and the digest of its `car.json`. It also holds:

| Field | Meaning |
| --- | --- |
| `trust_level` | The trust level, as `level` and `reason`. See [Run statement](#run-statement). |
| `trust_root` | The key that signed the run statement, as `key_id`. `null` when no statement verified. |
| `signing_keys_file` | The signing keys file given: its `operator`, `server`, `issued_at`, `expires_at` (`null` when it has no expiry date) and `digest`. `null` when none was given. A file named here does not mean that a signature verified. |
| `run_statement` | What reading the statement found: its `digest`, how it lists the record (`listed_as`), what it says of the counting of the record's scanner results (`scanner_results_counted`: `counted`, `no_scanner_results` or `not_counted_for_this_activity`, and `null` when the statement did not verify or has no entry for the record), how the run ended (`run`, which includes `kept_file_storage` and `when_kept_file_storage_is_not_attested`), and its `problems` and `notes`, each with a `reason` and a `sentence`. `null` when no statement was given. |
| `stage_signing_keys_file_digests` | For each stage, the digest of the signing keys file the stage says it used, or `null` for a stage that ran the project's own assertions or none. |

The report gives each of twenty properties a `state`, a `reason` and a `detail`. The `reason` is a short code, or
`null` when there is nothing to name. The `detail` is one plain sentence about what the CLI found, or `null`.

| State | Meaning |
| --- | --- |
| `verified` | A signature the CLI checked covers the facts the property rests on, and they show it holds. The reason names that signature: `run_statement`, or `bundle_signature_checked` for the bundle's own signature. |
| `failed` | The CLI checked the property, and it does not hold. |
| `could_not_decide` | The CLI looked, and could not decide. |
| `not_assessed` | The CLI did not assess the property for this record, for example because the step it reads is pending or out of scope. |
| `not_performed` | The record shows that the step the property is about did not happen. |
| `claimed_by_record` | The only evidence is the record's own claim. |

The exit code is the same as in text mode. A property that reads `failed` does not change it. When the record fails
its integrity check, `integrity` is `failed` with the reason `file_digests`, and every other property is
`could_not_decide` with the reason `integrity_failed`. When the verification is not decided, every property, `integrity`
included, is `could_not_decide`. The reason is `signing_key_not_held` or `runtime_files_not_given`.

When a run statement holds for the record, each property whose facts the statement signs reads `verified`, with the
reason `run_statement`. These are the record's integrity, the CI jobs of its stages, the approvals, the commit review
and the exceptions Iltero Platform served, the reference times, the bundle the run was held to, and the apply job's
facts that are Iltero Platform's own: the plan's age, the order of the approvals, and the pinned plan (reason
`pinned_and_named_by_accepted_record`). What the statement does not sign stays the record's claim. When the statement
verifies and the record differs from it, each property the difference is about reads `failed`, with the difference as
its reason, such as `ci_job_differs`, `reference_time_differs`, `bundle_differs`, `bundle_of_another_server`,
`stage_not_listed` or `served_part_differs`. When the statement lists the record as refused, `integrity` is `failed`
with the reason `refused_by_server`.

| Property | What it is about | Results, as state and reason |
| --- | --- | --- |
| `integrity` | The record's structure, and the files it cites | `claimed_by_record`, `file_digests` |
| `source_identity` | The repository, the commit and the pipeline | `not_assessed`, `ci_job_held_by_server` in a tracked run. `not_performed`, `run_opened_locally` in a local run. |
| `approval_identity` | The approvals the pre-deploy stage read | See [Approvals, exceptions and the commit review](#approvals-exceptions-and-the-commit-review). |
| `bundle_signature` | Whether a key that the signing keys file lists, and does not list as revoked, signed the bundle each stage ran | `verified`, `bundle_signature_checked` when every stage that names a served bundle kept it and its signature verified. The detail names each stage that says it used another signing keys file. `failed`, `bundle_of_another_server` when a key of another server than the run statement's signed it. `not_performed`, `local_assertions` when the checks were the project's own. |
| `bundle_used` | Whether Iltero Platform held the run to the bundle every stage names | `verified`, `served_and_named_by_every_accepted_result` when a run statement says so. `claimed_by_record`, `server_bundle_named` when a stage names a served bundle and no run statement says the run was held to it. `failed`, `bundle_differs`. `not_performed`, `local_assertions`. |
| `stage_completeness` | Whether every stage the record expects reported | `claimed_by_record`, `expected_stages`. `not_assessed`, `stages_pending` while the record is not built into a record package. `failed`, `stage_not_reported` when a built record lacks a stage it expects. |
| `plan_apply_match` | Whether the applied plan is the checked plan | `claimed_by_record`, `plan_digests_compared` for the same plan, and `failed`, `plan_digests_compared` for another one. `claimed_by_record`, `redacted_plan_only` for the same plan in a local run whose plan stage was given no `--saved-plan` (`artifact_digest_source` is `not_provided`), so hidden values were not compared. `could_not_decide`, `binding_undecided`. `not_performed`, `no_post_deploy_stage`. `not_assessed`, `not_in_activity`. |
| `check_after_deployment` | Whether the deployed resources were read back after the deployment | See below. |
| `deployment_coverage` | Whether a deployment left no record | Always `not_assessed`, with no reason. No reader of one record can know of a deployment that left none. |
| `exceptions` | The exceptions the record relied on | See [Approvals, exceptions and the commit review](#approvals-exceptions-and-the-commit-review). |
| `commit_review` | Whether every commit the change ships was reviewed | See [Approvals, exceptions and the commit review](#approvals-exceptions-and-the-commit-review). |
| `reference_time` | The clock each stage took its reference time from | `not_performed`, `runner_clock` when any stage took the runner's clock. `claimed_by_record`, `server` when every stage took the time Iltero Platform gave. |
| `evaluator_binary` | The Open Policy Agent (OPA) binary each evaluation names | `claimed_by_record`, `pinned_binary_named` when every OPA evaluation names the binary of the OPA release the installed `iltero-schemas` pins for its platform. `failed`, `other_binary_named` when one names another version, platform or binary. The detail names the first problem and counts the rest. `not_assessed`, `no_opa_evaluation` when no evaluation ran OPA. The CLI compares what the record states with the pin. It cannot show which binary ran. |
| `scanner_reports` | The scanner results the record relies on | See [Scanner reports property](#scanner-reports-property). |
| `plan_age` | Whether the plan was within its age limit when Iltero Platform issued the apply job's details | `claimed_by_record`, `plan_age_within_limit`. `failed`, `plan_older_than_limit`. The detail gives the age and the limit in seconds. |
| `apply_job_approval_order` | Whether the apply job was approved after Iltero Platform accepted the plan-stage record, and not before. Only an approval by a user account, a person, received at or after the acceptance counts. | `claimed_by_record`, `approved_after_plan_stage_record_accepted`. `failed`, `approved_before_plan_stage_record_accepted` or `no_approval_after_plan_stage_record_accepted`. `not_performed`, `approval_not_required` when the run requires no approval of the apply job. |
| `received_plan_file` | Whether the apply job sent the saved plan file the plan stage checked, by its digest | `claimed_by_record`, `received_plan_file_matches`. `failed`, `plan_file_not_sent` or `received_plan_file_differs`. |
| `rendered_plan` | Whether the plan the apply job reports it rendered from its saved plan file is the checked plan | `claimed_by_record`, `rendered_plan_matches`. `failed`, `rendered_plan_differs`. `could_not_decide`, `rendered_plan_not_sent`. |
| `pinned_plan` | Whether the plan the record names as checked is the plan recorded for the run | `claimed_by_record`, `checked_plan_is_run_plan`. `failed`, `plan_differs_from_pinned_plan`. |
| `replan_resource_actions` | Whether the re-plan the pipeline reports acts on the same resources, in the same way, as the checked plan | `claimed_by_record`, `same_resource_actions`. `failed`, `resource_actions_differ`, and the detail counts the differences and names the first address. `failed`, `rendered_plan_differs` when the rendered plan is not the checked plan. `could_not_decide`, `replan_not_compared`. |

The last six properties are about the job that applies an infrastructure change. They read the apply job's details that
the pre-deploy stage kept, and `change.replan_check`. Their best result is `claimed_by_record`, never `verified`.
`apply_job_approval_order`, `received_plan_file`, `rendered_plan` and `replan_resource_actions` are `not_performed`,
`plan_and_apply_in_one_job` when one job plans and applies the change. Before its own results, each of the six takes the
first of these results that holds:

1. `not_assessed`, `not_in_activity`, for a record that is not of an infrastructure change.
2. `not_assessed`, `pre_deploy_out_of_scope`, when the pre-deploy stage is out of scope.
3. `not_performed`, `run_opened_locally`, in a local run.
4. `not_assessed`, `pre_deploy_pending`, when the record has no pre-deploy stage yet.
5. `could_not_decide`, `not_supplied_by_the_server`, when the pre-deploy stage kept the unknown marker in place of a
   part of the server's reply.

#### Approvals, exceptions and the commit review

For `approval_identity`, `exceptions` and `commit_review`, the CLI takes the first result in this table that holds for
the record. The CLI works out the exceptions results from the record and the exceptions files its stages kept.

| Result | When | Property |
| --- | --- | --- |
| `failed`, `kept_exceptions_do_not_hold` | An exceptions file a stage kept does not give the exceptions the record names, or was for another run, stage or environment. This covers the project's own file and the copy of the run's exceptions. The detail names the first problem and counts the rest. This is a record integrity failure: `record verify` exits `9`, and its report gives `integrity` `failed` and every other property `could_not_decide`. | `exceptions` |
| `claimed_by_record`, `served_exception_approved_by_run_starter` | A stage relied on an exception of the run, the kept copy gives each failed result the record names as excepted, and the kept copy says that the person who approved one of those exceptions started the run. When the kept copy cannot tell, the result is `served_exception_relied_on`. | `exceptions` |
| `claimed_by_record`, `served_exception_relied_on` | A stage relied on an exception of the run, and the kept copy gives each failed result the record names as excepted. Whether an exception was in force rests on the stage's reference time (see `reference_time`). The detail says so. | `exceptions` |
| `claimed_by_record`, `project_exception_relied_on` | A result relied on an exception from the project's own exceptions file. This is the project's own word. | `exceptions` |
| `claimed_by_record`, `served_exceptions_not_relied_on` | A stage applied the exceptions of the run, and no failed result relied on them. | `exceptions` |
| `claimed_by_record`, `project_exceptions_file_not_relied_on` | A stage applied the project's exceptions file, and no result relied on it. | `exceptions` |
| `not_assessed`, `not_in_activity` | The record's kind of work has no pre-deploy stage, such as an image build. For `exceptions`, its kind of work applies no exception at any stage. | All three |
| `not_assessed`, `pre_deploy_out_of_scope` | The record leaves the pre-deploy stage out of scope, for a reason other than `needs_the_server`. | All three |
| `not_performed`, `run_opened_locally` | The CLI opened the run, so the record holds no reply of Iltero Platform. An IaC record of such a run leaves the pre-deploy stage out with the reason `needs_the_server`. | All three |
| `not_assessed`, `pre_deploy_pending` | The record has no pre-deploy stage yet. | All three |

The report shows only the first result that holds.
events name the project's own exceptions. For an IaC change, `stages.plan.served_exceptions.excepted_failures` names
the ones Iltero Platform served. For an image deployment,
`stages.pre_deploy.served_exceptions.excepted_failures` does. Every record whose structure holds gets one of the
results above for `exceptions`. The CLI refuses to build a report for a record that gets none (exit `4`).

When none of these holds for `approval_identity` or `commit_review`, the pre-deploy stage's own result applies:

- `approval_identity` is `claimed_by_record` with the reason `approvals_listed` when the stage lists approvals. It is
  `not_performed` with the reason `no_approval_served` when it lists none.
- `commit_review` takes its result from the review's outcome, which is also the reason:

| Outcome | State |
| --- | --- |
| `reviewed` | `claimed_by_record` |
| `not_reviewed`, `review_starting_point_not_in_history`, `head_commit_before_review_starting_point`, `source_commit_not_verified_commit`, `build_commit_not_verified_commit` | `failed` |
| `too_many_commits` | `could_not_decide` |
| `no_review_starting_point` | `not_performed` |

When the stage keeps the unknown marker in place of the approvals or the review, the property is `could_not_decide`
with the reason `not_supplied_by_the_server`. So is a commit review the stage did not keep. When the stage keeps the
`not_read_by_the_stage` marker, the property is `not_assessed` with the reason `not_read_by_the_stage`.

`check_after_deployment` is `claimed_by_record` with the reason `reported_by_pipeline` when the record has a post-verify
stage. Without one, it is `not_assessed` with the reason `stage_pending` while the record is not built, and
`not_performed` with the reason `stage_not_reported` once it is. When the stage is out of scope, it is `not_assessed`,
and the reason says why: `project_config` (the project left it out), `environment_policy` (the run does not expect it)
or `not_supported` (the IaC tool cannot read its resources back). For a record whose kind of work has no post-verify
stage, such as an image build, the reason is `not_in_activity`.

#### Scanner reports property

`scanner_reports` says whether the scanner results in the record follow from the files its stages kept, and who ran
the scanners. The CLI takes the first result in this order that holds for the record.

1. `failed`, with one of the reasons below: the run statement lists the record as refused because Iltero Platform could
   not count its scanner results. All the reasons apply to the plan stage of an IaC change. The three reasons that start
   `kept_file_` also apply to the plan stage of an image build, and `server_could_not_check_kept_files` to the
   pre-deploy stage of an image deployment.

   | Reason | Meaning |
   | --- | --- |
   | `no_kept_files_for_scanner_results` | The record states results a scanner decided, and lists no kept files. |
   | `kept_file_holds_a_hidden_value` | A kept file holds a value the redaction policy says must be hidden. |
   | `kept_file_differs_from_the_record` | A file sent with the record does not match the record. |
   | `kept_file_missing_or_unreadable` | A kept file was not sent, was over its size limit, or could not be read in the format required. |
   | `server_could_not_check_kept_files` | Iltero Platform could not check the kept files, so it did not count the record's scanner results. Running the job again later can succeed. |
   | `scanner_results_differ_from_the_server` | The scanner results in the record differ from the ones the kept files give. |
   | `served_exceptions_differ_from_the_server` | The exceptions the kept files hold differ from the ones Iltero Platform served. |

2. `failed`, `kept_files_do_not_give_the_verdicts`: a scanner result in the record does not follow from the files its
   stage kept. The detail names the first problem and counts the rest. The CLI checks this as part of the record's
   integrity, and `record verify` runs the same check. So a record that fails it fails `record verify` (exit `9`), and
   its report gives `integrity` `failed` and every other property `could_not_decide`. Another verifier may report this
   result itself.
3. `not_performed`, `scanner_requirement_not_met`: every scanner of a required group left a gap for a check, so no
   scanner of the group decided it. The detail names the stage and the group, as in "in the plan stage, the required
   group of checkov, trivy gave only gaps for a check".
4. `claimed_by_record`, `ran_by_pipeline`: the pipeline ran the scanner of at least one report the stages read. This
   is the pipeline's own word.
5. `claimed_by_record`, `ran_by_iltero_cli`: the record says the Iltero CLI ran the scanner of every report the stages
   read. This is the record's own word. The CLI runs the scanners itself only at the plan stage of a tracked run.
6. `not_assessed`, `not_in_activity`: the record's kind of work has no scanner results at any stage. A scanner result is
   a result a scanner decides for a check. An image build or an image deployment has none.
7. `not_assessed`, `no_scanner_report`: no stage read a scanner report.

When a run statement that holds for the record says something different from the record about the counting of its
scanner results, and the result has not failed, the result depends on the statement's scanner pins:

- When the statement holds no scanner pin that the record names, the result is `claimed_by_record` with the reason
  `scanner_results_entry_does_not_match_the_record`. The record's own word is then not confirmed.
- When the statement holds a scanner pin that the record names, the result keeps its reason, such as
  `ran_by_iltero_cli`. Its detail says the difference, in the form "The run statement says X for this record's scanner
  results, but the record gives Y".

### Examples

```bash
iltero record verify ./assurance/units/root/car-<uuid>
iltero record verify --format json ./assurance/units/root/car-<uuid> > report.json
iltero record verify --signing-keys-file ../signing-keys.json ./assurance/units/root/car-<uuid>
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The record is consistent with its files, and no run statement given fails it. The Verdict line reports whether assertions passed. |
| `2` | `--statement` names a path that does not exist, or a folder. Or the signing keys file is not kept apart from the record, or in CI is inside the repository. |
| `5` | The target is not a record this version can read. This includes a record package whose `MANIFEST.json` has no `unpackaged_paths`, or names more than 20000 paths there. Also a run statement file whose content is not a run statement, that is a link or not a regular file, or that is larger than 16 MiB. This holds for `run-statement.json` beside a record package too. Also an evaluation or resolution file of a runtime check that the record lists, and that is there but cannot be opened or read. The message names the file. A file that is replaced while the CLI opens it exits 5, and the record is not verified. Also a record whose evidence register lists one path more than once, unless the record was taken from a record package, which may list a path twice. Also a signing keys file that is refused. No report is printed. |
| `9` | Something does not hold, or the verification is not decided because a signing key, or files of a runtime check that the record lists, are not given. The CLI lists each missing file with its digest on stderr. This also includes a run statement that does not hold or whose signature was not checked, that lists the record as refused or as received but not checked, or that is for another run. |

## `iltero record report`

`record report` verifies a record as `record verify` does, then writes a report for a person to read. The report answers
five questions: what change was evaluated, what was checked, what happened, whether the evidence matches, and what
remains uncertain. A record whose plan stage postponed checks also answers which checks were postponed until after the
deployment.

The report opens with a notice that evidence integrity is not deployment authorization. When a run statement that
holds lists the record, the notice says that the statement vouches for what the server held the run to and accepted,
and that what the runner reported is still only the runner's word. Otherwise it says that the record is not signed, so
verification shows only that its files agree with each other. When the run statement given does not hold, the notice
also says that the record failed verification. When the statement lists the record as refused, or as received but not
checked, the notice gives the trust level's sentence instead.

The verdict line names the record's verdict in words, and says what it means at the stage that decided it, for example
"Verdict: checks not met. At the plan stage, a required check failed." A verdict with a reason is worded by that
reason, as in "Verdict: checks incomplete. At the plan stage, the stage did not run every required check." When the
evidence has gaps, it adds "The evidence has gaps:" with the leading cause. Checks still postponed until after the
deployment are said on their own: "N checks are postponed until after the deployment, with no result so far." Once
post-verify has run, the line says what post-verify found of them instead, for example "1 check was postponed until
after the deployment. At post-verify: 1 met." The line also names the
[checks only a server can decide](#checks-only-a-server-can-decide) that a local plan stage left open: "The plan stage
could not decide 1 check, because it requires a value that only a server supplies. Assertion: ASSERTION." No later stage
decides them.

The report has these sections:

| Section | What it lists |
| --- | --- |
| What change was evaluated? | The change, its environment and the record's retention row ("The record does not say how long it is kept."). Production reads "yes" or "no". Allowed pipeline definitions lists each entry as "REPOSITORY PATH at commit SHA" or "REPOSITORY PATH at REF", or reads "none listed". Two rows name the pre-deploy job's pipeline definition and the one the run started from, as "REPOSITORY PATH at REF (commit SHA)". Each row reads "unknown: the server did not supply it" when the fact is missing in a tracked run, and "unknown: no server opened the run" otherwise. For an IaC change, each resource the checked plan changes with its planned action, at most 50, and a count of the rest. For an image build, the Image and Build lines that `record verify` prints. For an image deployment, the image, the build run accepted for the environment or none, and each kept workload file with its digest as given and as kept. In a local run, the digest as given reads "Not recorded". For an external image scan, an Image row and a Scan row. For a runtime check, the drift check as the pipeline states it, where its readings and the applied identities document differ, and the addresses of each kind of difference, at most 10 per row, with a count of the rest. |
| What was checked? | Each scanner report a stage read, with how many values the CLI hid and why. A table that counts how each stage's checks ended: Met, Not met, Undecided, Does not apply, Not checked and Evaluator failed. Each scanner check mapping the stage applied, such as "Plan stage: scanner check mapping ILT.SCANNER_CHECKS.STARTER 1.0.0 (shipped with Iltero), mapping N assertions". The project's exceptions file the stage applied, by path and digest. For a stage that kept the exceptions of the run, the copy's digest and how many failed results they cover, then one line for each excepted failure, such as "Plan stage: exception EXC-1 covers the failure of ACME.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED 1.0.0 for aws_s3_bucket.logs (Checkov)". A scanner that a group of one names is marked " (required)". A scanner that only larger groups name is marked " (required, one of a group)". A group none of whose scanners decided an assertion in the record gets a line that says so. For an image build or external image scan, each vulnerability scan of the plan stage, such as "Plan stage: Grype 0.122.1 scan of platform image sha256:…". For an image deployment, each scan of the accepted build. For a runtime check, the findings are the evaluations that failed or were not decided that the record lists itself, at most 2,000. When the record lists fewer than the rows count, a sentence after the list says "The record lists X of the Y evaluations that failed or were not decided. The evaluation files hold the rest." |
| Which checks were postponed until after the deployment? | Only when the plan stage postponed checks. One row for each postponed check: the assertion and its version, the resource, the field the check read, its result at post-verify or "not checked yet", and the digest of the input post-verify was given. A postponed check is not listed among the plan stage's findings. |
| What happened? | A table of the stages, with each stage's verdict and whether its step `passed` or `failed`. It says when advisory mode let a stage's step pass although its checks failed or were undecided, and when the checks that advisory mode never waives kept it from passing. It names a stage that was required to evaluate no assertion. It also lists the approvals and shows the Commit review line that `record verify` prints. For an image deployment, it shows the Deployment and Drift check lines. For an infrastructure change, it lists the changes the apply log reports. After a post-verify stage, it also says what the two readings found and what they cannot see. It lists the resources that changed, were deleted, or differed in a way that does not count as drift, at most 50 of each, and counts the rest. Unless the pre-deploy stage lists approvals, it says that the record does not show who allowed the deployment to go ahead. |
| Does the evidence match? | Whether the evidence matches, with yes or no. Who signed the run statement, if anyone, and what the statement says. That the assertions are not evaluated again (`iltero record replay` does that). Whether each program was compiled from its assertion. Whether the applied plan is the checked plan. In a local run whose plan stage was given no `--saved-plan`, that answer reads "Yes, in every value the record keeps", and says that hidden values were not compared. For a deployment, whether the deployed image is the checked image. The Trust level, Signature and Run statement rows show the lines that `record verify` prints. |
| What remains uncertain? | The subjects in scope that no assertion applied to, the values redaction hid, and each gap in the evidence, with what it counts. An assertion a stage left out gets a sentence, such as "At the plan stage, 1 assertion was left out because a run of this kind of change does not evaluate it: ACME.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN." A scanner report the stage could not read in full gets a sentence, such as "The plan stage could not read the checkov report in full. It holds 2 results the stage could not read." The commit review, when a commit was not reviewed or the review is missing or undecided. The apply job's details, when the record does not show them. When the check after deployment failed, the reason in words. For a deployment, that the record shows only by when the pipeline reported the deployment, and does not show that the cluster and the workload belong to the record's environment. For a runtime check that lists only some of the evaluations that failed or were not decided, a sentence such as "The record lists 2000 of the 2500 evaluations that failed or were not decided. The evaluation files hold the rest." It always ends with "A record says what was checked and how it came out; it never establishes compliance with a framework." |

A gap where an evaluator could not decide counts how many times that happened, for example "Trivy could not decide an
assertion about a resource 3 times." The sentence for its reason follows. With a count of one, it reads "… a resource
once."

The line "Notes on the vulnerability scans:" lists the notes that apply to an image build, an image deployment or an
external image scan:

- The age of the oldest vulnerability database the scans matched against, for example "The oldest vulnerability
  database, the Trivy Java database, had an age at the check, in whole days, of 2."
- The age limit. In a local run, the limit is this run's own setting.
- Each scan whose report names another image than the platform image it was given for.
- In a local run, each Trivy report from a scanner the pipeline ran. Such a report does not show the settings Trivy ran
  with, so the CLI did not check them.

At the pre-deploy stage of a deployment of an accepted build, in a tracked run, a failed
`ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_DEPLOY` or
`ILT.IMAGE.CHANGE.VULNERABILITIES.NO_FIXABLE_CRITICAL_OR_HIGH` also lists the findings it fails on. Markdown
and HTML show them as items under the check, with each value as code. SARIF adds them to the result's message:

- First, each finding no exception covers, for example "Vulnerability CVE-2024-0001 in openssl 3.0.1 (linux/amd64): not
  met, no exception covers it." When an exception about that finding did not cover it, a sentence after the finding
  says why, for example because the exception had expired or is for another environment.
- Then, each finding an exception covers, with the exception and the time it expires.
- Last, when the list does not explain the result alone, a sentence says why.

`record verify`, `audit package` and the report of a local run show no such list. The report shows no scan lines
and no notes for a record that does not verify.

When verification fails, the Trust level row reads "Not established, because verification failed." The notes `record
verify` prints on stderr are listed below the rows. The row "Signing keys file each stage says it used" gives the
digest of each stage's file, as the record states it. It says which stages name another file than the one given, which
is not a failure. When no stage ran a served bundle, it reads "None. No stage ran a bundle served by a server." When no
signature of a run statement verified, a "Signing keys file" row describes the file given, or reads "none given". The
"Verified at" row gives the time of the verification.

When verification fails, the CLI still writes a Markdown or HTML report. Its title starts with `UNVERIFIED:`, and it
opens by saying that nothing in it is established.

When the verification is not decided because a signing key or files of a runtime check are not given, the title also
starts with `UNVERIFIED:`. A signing key is also not given when the signing keys file does not list it. The report opens
by saying that the record could not be verified and that it shows what the record says. The verdict line ends by saying
that integrity could not be decided, so the verdict is only what the record says. The Trust level row shows the trust
level and its reason. For a signing key, "Does the evidence match?" says that the signature was not checked. For files,
it and "What remains uncertain?" list each missing file with its digest. When the CLI cannot list them, they say "Files
of a runtime check are not given." and name the first one instead. "What remains uncertain?" opens with "Verification
could not be decided." This holds with or without `--exit-with-record`, and the command exits `9`.

With `--format sarif`, the report is one SARIF 2.1.0 document for a code-scanning service, such as GitHub code
scanning. SARIF (Static Analysis Results Interchange Format) is a standard JSON format for analysis results. See
[SARIF output](#sarif-output).

The command exits with the verification's code, as `record verify` does. With `--exit-with-record`, it also takes the
record's own result into account.

With `--summary` or `--format sarif`, the notes `record verify` prints, and the notes on the signing keys file, go to
stderr. In SARIF, the `properties` of each run also hold `trust_level`, `trust_level_reason` and, when a signing keys
file was given, `signing_keys_file_digest`.

### Usage

```text
iltero record report <target> [options]
```

`<target>` is a record package directory, a unit directory under `--out`, or a `car.json` with its cited files
beside it.

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--format <markdown\|html\|sarif>` | `markdown`, `html` for one self-contained page, or `sarif` for a code-scanning service. | `markdown` |
| `--out <path>` | Write the report to `record-report.md`, `record-report.html` or `record-report.sarif` in this directory, replacing an earlier one. When the target is a record package, the directory must be outside it. | Print to stdout |
| `--summary` | Write a short Markdown summary instead of the report. See [Summary](#summary). Markdown only: with `--format html` or `--format sarif`, the command exits `2`. With `--out`, the summary goes to `record-summary.md`. | off |
| `--config <path>` | The project configuration file. Only `--format sarif` reads it, to find the unit's code. Use it to run the command outside the project. | `.iltero/config.yml`, found from the current directory |
| `--exit-with-record` | Exit with the record's own code when it outranks the verification's. Works with every format. | off |
| `--statement <file>` | The run statement Iltero Platform signed when the record's run ended. `record report` reads no statement beside a record package. See [Run statement](#run-statement). | No statement |
| `--signing-keys-file <path>` | The server's [signing keys file](#signing-keys-file). As for [`record verify`](#iltero-record-verify). | `ILTERO_SIGNING_KEYS_FILE`, otherwise none |

The report is UTF-8, whatever the terminal's encoding. The HTML page runs no script and loads nothing. It follows the
reader's light or dark setting. Text from the record cannot add a link, a mention or markup to the report.

A report printed to stdout cannot start a CI command: the CLI breaks up a line that starts with `::`, and `##[`
anywhere. A report written with `--out` keeps the record's text as it is, so use `--out` for a report that a tool
reads.

### Examples

```bash
iltero record report ./assurance/units/root/car-<uuid> > report.md
iltero record report --format html --out ./reports ./assurance/units/root/car-<uuid>
iltero record report --format sarif --out ./reports ./assurance/units/root/car-<uuid>
iltero record report --format sarif --config ./infra/.iltero/config.yml --out ./reports ./assurance/units/root
iltero record report --exit-with-record --out ./reports ./assurance/units/root
```

### Summary

`--summary` writes a short Markdown summary of the record, for a CI job summary or a pull request comment. The CLI
verifies the record first, as for the full report, and exits with the same codes. The summary holds, in this order:

1. Whether the record passed verification. When it failed, the reason why, such as a run statement that does not
   hold for the record.
2. The record's title.
3. The record's verdict. When checks were postponed until after the deployment, it says how many. When a
   local plan stage left [checks only a server can decide](#checks-only-a-server-can-decide) open, it names their
   assertions. When settings were paired with a resource by index or key, a line gives their number.
4. How many checks were not met, could not be decided and were met. As in the full report's table, each check of one
   resource counts once. Postponed checks are not counted as undecided.
5. Each check not met, then each check that could not be decided, with its stage, assertion and resource. A check
   that could not be decided also gives the reason. Each list has one item for each check it counts.
6. The notice that evidence integrity is not deployment authorization.
7. A line that says the summary is plain text, not evidence, and that `iltero record verify` checks the record.
8. A line that points to the full report.

Text from the record cannot add a link, a mention or HTML to the summary. The summary is at most 60,000 characters long.
When the lists would make it longer, the CLI cuts them between whole items and adds a line that says how many more
are in the full report. It never cuts any other part.

To show the summary in a CI job, append it to the file the CI system shows as the job's summary. In GitHub Actions,
for example:

```bash
iltero record report ./assurance/units/root --summary >> "$GITHUB_STEP_SUMMARY"
```

### SARIF output

The SARIF report lists the evaluations that did not pass, the same ones the other formats list. An evaluation that
failed is a result at level `error`. An evaluation that could not be decided is a result at level `warning`. Each
assertion is a rule, with its title and, when the assertion has one, its suggested action.

Each message is made of plain sentences. It says what happened, to which resource and at which stage, then why. It
does not repeat the assertion's title or id, because the code-scanning service shows them beside the message.

Each result points at the file and line that declare its resource, as a path relative to the repository root. The CLI
searches the unit's Terraform files for the `resource` or `data` block. It follows a module whose source is a local
folder inside the repository. A resource of a module from any other source points at the `module` block that calls
it. The search reads only regular `.tf` files, up to a size and a file count. When the CLI cannot find the line, the
result points at the folder that holds the unit's code. In a project without `.iltero/units.json`, that folder is
the project root. Otherwise it is the unit's `working_directory`. Each result also names its resource as a logical
location. No line of code declares the subject of an image build or an image deployment, so each of their results
points at the unit's folder.

The document holds one run for each stage. Each run is its own category:

```text
iltero/<folder>/<unit>/<environment>/<stage>/
```

`<unit>` is percent-encoded. `<environment>` is the record's environment, or `-` when the record names none.
`<stage>` is `plan`, `pre_deploy`, `post_deploy` or `post_verify`. So one upload never replaces the results of another
unit, environment or stage.

Each result carries a partial fingerprint (`partialFingerprints`), a digest of the unit's folder and name, the
environment, the stage, the assertion and the resource. A code-scanning service uses it to follow the result from
one upload to the next. It does not include the line, so moving code does not open new alerts.

| Stage in the record | Run in the document | Earlier alerts of that stage |
| --- | --- | --- |
| The stage ran. | A run with the stage's results. | The service closes each one the run no longer lists. |
| The record leaves the stage out of scope, for any reason but the IaC tool not supporting it. | A run with one `note` result, rule `iltero/out-of-scope`. | The service closes them. The note gives the record's reason. It names the file that declares the scope, when there is one, and says the alerts close because the stage is not checked, not because they were fixed. An IaC record of a local run always has such a run for the pre-deploy stage. |
| The IaC tool does not support the stage. | An empty run. | The service closes them. |
| The stage has not run. | No run. | They stay open. |

A code-scanning service closes every earlier alert that an upload no longer lists, and shows it as fixed. An assertion
that was not evaluated has no result, so its earlier alert closes too. So the report also lists each reason the record
did not re-check everything, as a result at level `error` at the unit's folder. That result stays open while the reason
lasts. It says that the alerts this upload closes may not be fixed.

| Rule id | Listed when |
| --- | --- |
| `iltero/coverage-gap` | A stage did not run every required check: a required assertion has no evaluation, a required check was not evaluated, or the state after the apply was not read. Two kinds of check are listed under the next two rules instead: a check that only a scanner can decide and that the run required no scanner result for, and a [check only a server can decide](#checks-only-a-server-can-decide) that a local plan stage left open. The message gives the cause. |
| `iltero/stage-evidence-has-gaps` | A stage's evidence has gaps for a reason no other rule names, such as no required assertion with a subject in scope, or an evaluator error that another evaluator's verdict outweighed. The message gives each reason. A plan that does not say it is complete is listed under `iltero/coverage-gaps-named` instead. |
| `iltero/coverage-gaps-named` | The record names gaps in its coverage at a stage, or only a sample of the resources was checked. A plan that cannot be applied is not such a gap, and neither are settings paired with a resource by index or key. |
| `iltero/partial-list` | A runtime check's record lists only some of the evaluations that failed or were not decided. The run gets one `error` result that says how many it lists. It stays open while the list is partial. The rest are in the record's evaluation files. |
| `iltero/stage-missing` | An expected stage has no record, although a later stage is recorded. The run of the next recorded stage lists it. |

A stage that has not run, with no later stage recorded, is not missing. That is the normal state of a record in the
middle of a pipeline. So a record that stopped before its last expected stage gets no `iltero/stage-missing` result.
To tell a final record from a partial one, read `all_expected_stages_reported` in the run properties, or run
`iltero record verify`.

Each run also carries properties for a person reading the file. A code-scanning service does not act on them. They
are `stage`, `all_expected_stages_reported`, `evidence_status`, `evidence_gap_reasons` (the code of every reason the
record's evidence has gaps, the leading one first), `record_verdict` and `record_verdict_reason`. For a stage that
ran, they add `stage_verdict`, `stage_verdict_reason`, `enforcement_mode`, `required_assertion_digest` and
`assertions_origin`. A verdict reason is `null` unless the verdict is `incomplete`.

Only the project's configuration says where a unit's code is. So `--format sarif` runs inside the project the record
belongs to, or names the project's configuration with `--config`. The project must be in a git repository. Its
`.iltero/units.json` must be the same file the record names, and it must list the record's unit. Otherwise the
command exits `2` and writes no report.

The CLI writes no SARIF report for a record that fails verification or whose verification is not decided. It exits `9`
and says to run `iltero record verify` to see why.

### Code scanning on GitHub

Upload the file with the `github/codeql-action/upload-sarif` action. The job needs the `security-events: write`
permission.

```yaml
permissions:
  contents: read
  security-events: write

steps:
  # Check out the code and write tfplan.json first.
  - run: iltero iac check --stage plan --plan tfplan.json --out ./assurance
  - if: ${{ !cancelled() }}
    run: iltero record report ./assurance/units/root --format sarif --out ./reports
  - if: ${{ !cancelled() }}
    uses: github/codeql-action/upload-sarif@v4
    with:
      sarif_file: reports/record-report.sarif
```

`!cancelled()` runs the report and the upload even when `iac check` fails, so the failed checks reach code scanning.

To block a pull request on these results, add the "Require code scanning results" rule to a repository ruleset. Name
the tool `iltero` and set the alerts threshold to errors. Code scanning gives visibility. The gate is the exit code of
`iac check`.

### Exit codes

Without `--exit-with-record`, the command exits with the verification's code. That is `0` when the record is
consistent with its files, and `9` when something does not hold, including a run statement given that fails the
record. The record's own result does not change it.

With `--exit-with-record`, the CLI writes the report first. It then exits with the code that comes first in the
precedence order of the exit-code table, among these:

- the verification's code;
- each stage's code, after the waiver its enforcement mode allows;
- `6`, when the record did not re-check everything.

A stage's enforcement mode is advisory when `iac check` ran with `--advisory`, or, in a tracked run, when the run
sets that enforcement mode. An advisory plan or pre-deploy stage counts `1` and `3` as `0`, except when a
check the stage lists under `checks_enforced_in_advisory_mode` ended other than `pass` or `not_applicable` (see
[Pre-deploy stage](#pre-deploy-stage)). The reasons the record did not re-check everything are the `iltero/` error
rules of the SARIF report. Such a reason turns a `1`, `3` or `4` into `6`. A `9` from verification still wins.

| Code | Meaning |
| --- | --- |
| `0` | The record is consistent with its files. With `--exit-with-record`, the record's own code is also `0`, and the record re-checked everything. |
| `2` | The target is a record package and `--out` is inside it. Or `--format sarif` runs neither inside the record's project nor with its `--config`, the project is in no git repository, or its units file does not match the record or does not list its unit. Or `--statement` names a path that does not exist, or a folder. Or the signing keys file is not kept apart from the record, or in CI is inside the repository. No report is written. |
| `5` | The target is not a record this version can read, an evaluation or resolution file of a runtime check that the record lists cannot be opened or read, or the CLI refuses the run statement file or the signing keys file, as for `record verify`. No report is written. |
| `6` | With `--exit-with-record` only: a stage exited `6`, or the record did not re-check everything. |
| `7` | The report could not be written. |
| `9` | Something does not hold, the run statement given was not checked, or the verification is not decided because a signing key or files of a runtime check are not given. A Markdown or HTML report is written and says so. A SARIF report is not written. |

With `--exit-with-record`, the command can also exit with any other code a stage of the record exited with.

## `iltero record replay`

`record replay` evaluates a record's assertions again from the record itself and compares every result with the one the
record carries. `record verify` shows that the files are the ones the record names. `record replay` shows that the
record's results follow from its evidence. Replay needs the pinned evaluator and fetches nothing.

### Usage

```text
iltero record replay <target> [options]
```

`<target>` is a record package directory, a unit directory, or a `car.json`.

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--format <text\|json>` | `text` for a person, `json` for a script. The JSON carries `same_evaluator`. It also carries `results_accepted`, the number of evaluations a scanner's report decided. | `text` |
| `--allow-different-evaluator` | Replay under a different evaluator than the record names, and report it. | off |
| `--signing-keys-file <path>` | The server's [signing keys file](#signing-keys-file). A record of a tracked run needs it. Keep it [apart from the record](#where-to-keep-the-file). | `ILTERO_SIGNING_KEYS_FILE`, otherwise none |

Replay first verifies the record as `record verify` does. It then compiles every rule again from the kept assertion and
refuses the record if the result differs. For a stage that ran a bundle Iltero Platform served, it evaluates with the
kept bundle. It checks that bundle's digest again before it reads each assertion's module from it, and each program it
compiled again must be the bundle's module for that assertion. It compares the local evaluator with the one the record
names, evaluates each assertion again over the exact input and limits the record used, and
compares each result.

Replay also compares each evaluation input with the record. These are differences:

- a part that the record also holds, such as the image, the change, the deployment or the reading after it, that
  differs or is missing in the input
- an input the record does not keep
- an input the contract refuses (field `input`, with up to ten problems and where each one is)
- a pre-deploy input whose approvals, commit review or, for an infrastructure change, apply job's details differ from
  the ones the record's pre-deploy stage keeps
- for an infrastructure-as-code change, a post-deploy input whose deployment or checked plan digest differs from the
  record's, or a post-verify input whose deployment or reading of the deployed resources (`drift_check`) differs
- a check that post-verify settled for the plan stage, when the inputs about one resource read different values, or
  values that do not match the digest in the post-verify stage's `resource_redaction`
- a plan stage whose coverage lists other gaps of the plan than the kept plan gives (field `coverage.gaps`)
- a record of an activity this version of the CLI does not know

Evaluations that never ran, evaluations a scanner decided, and assertions with no resource to check cannot be run
again. Replay counts them separately.
The verification that comes first still checks what the record claims about them. With
`--allow-different-evaluator`, the report says the evaluator is a different one than the record names.

### Examples

```bash
iltero record replay ./assurance/units/root/car-<uuid>
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Every recorded result was reproduced. |
| `2` | A bad option, such as an unknown `--format`. Or the scratch directory is inside the working tree and `--allow-scratch-in-working-tree` was not given. Or the signing keys file is not kept apart from the record, or in CI is inside the repository. |
| `4` | No pinned evaluator on this machine. |
| `5` | The record cannot be read, names no evaluator or an unknown tool, or its evaluations ran under different limits. This includes the cases `record verify` exits `5` for, such as a signing keys file that is refused. |
| `6` | Nothing differed, but some evaluations could not be run again, or the record carries no evaluation to run. |
| `9` | The record or a kept program does not hold, or was compiled by another compiler version. This includes a plan stage that lacks an evaluation of a resource in the kept plan. Also a record whose files of a runtime check are not given: nothing is run, and the message on stderr says how many files are missing, names the first and says to run `record verify` to list them all. Also a record of a tracked run when no signing keys file is given, or the file does not list the key of a stage's bundle: nothing is run. Also an evaluator that timed out, ran out of memory or crashed during the replay, which says nothing about the recorded result. |
| `10` | A result differs, an evaluation is missing that `record verify` does not look for, an evaluation input does not match the record, or the evaluator differs without `--allow-different-evaluator`. |

## `iltero record scope`

`record scope` says whether a stage is in the scope of a unit's record. The scope is the stages the record expects.
They come from the run in a tracked run, and otherwise from the project's
`stages.out_of_scope`. An IaC record of a local run never expects the pre-deploy stage. See
[Stages](#stages). The command verifies the record first, as `record verify` does, and then
answers from the record. A pipeline can use the exit code to decide whether to run a stage.

### Usage

```text
iltero record scope <target> --stage <stage> [options]
```

`<target>` is a record package directory, a unit directory under `--out`, or a `car.json` with its cited files
beside it.

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--stage <stage>` | The stage to ask about: `plan`, `pre_deploy`, `post_deploy`, `post_verify` or `runtime`. | Required |
| `--run-id <uuid>` | Exit `9` unless the record belongs to this run. The CLI checks it after the record verifies, and compares it in lower case. A value that is not a UUID is a usage error (exit `2`). | |
| `--format <text\|json>` | `text` prints one line that names the unit and the run id. When the stage is out of scope, the line also says why. `json` prints `unit`, `run_id`, `stage` and `in_scope`. | `text` |
| `--signing-keys-file <path>` | The server's [signing keys file](#signing-keys-file). A record of a tracked run needs it. Keep it [apart from the record](#where-to-keep-the-file). | `ILTERO_SIGNING_KEYS_FILE`, otherwise none |

### Examples

```bash
iltero record scope ./assurance/units/app --stage post_verify
```

```text
The post-verify stage is out of scope for unit app (run 99b4f87b-c9e7-5eeb-a02b-9849b7f6a5fb): left out by the project (.iltero/config.yml).
```

```bash
iltero record scope ./assurance/units/app --stage pre_deploy --format json
```

### Exit codes

This command has its own exit codes. An error never exits `0` or `3`.

| Code | Meaning |
| --- | --- |
| `0` | The stage is in scope. |
| `2` | A bad option, such as an unknown stage or a `--run-id` that is not a UUID. Or the signing keys file is not kept apart from the record, or in CI is inside the repository. |
| `3` | The stage is out of scope. |
| `5` | There is no record to read at the target, or the record or the signing keys file cannot be read, as for `record verify`. Nothing is printed on standard output. |
| `9` | The record does not verify, its verification is not decided because a signing key or files of a runtime check are not given, or it belongs to another run than `--run-id` names. Nothing is printed on standard output. When the record does not verify, or something was not given, run `record verify` to see why or to list the missing files. |

## `iltero audit package`

`audit package` checks an audit package. An audit package is an archive that holds the run statements and the
records of the runs that ended in one audit period. Its first file is the package statement, which lists every other
file in the archive with its size and digest. The command needs no network.

Iltero Platform signs a package statement, so a signed package is Iltero Platform's word for the list of its files. A
package can also be unsigned. Its statement is JSON that no key signs. `--unsigned` reads an unsigned package. Without
`--unsigned`, the command reads only a signed package. See [Unsigned packages](#unsigned-packages).

The command needs the server's [signing keys file](#signing-keys-file), also with `--unsigned`. It never downloads the
file, and exits `2` before it reads the package when none is given. The package does not hold the file. Get it from the
server's operator, apart from the package.

The command checks that:

- the package statement is signed by a key that the signing keys file lists
- the archive holds exactly the files the package statement lists, each with its listed size and digest
- each run's statement verifies, and the run ended inside the package's period and belongs to the package's server and
  organization
- each unit folder holds the record the run statement names for that unit
- each file a record cites, when the package holds it or `--cited-files` supplies it, is the file the record names
- each record verifies with its run statement, as `record verify` checks it, when its run holds and every file it cites
  is held (see [Cited files](#cited-files))
- the package's runs are the runs Iltero Platform listed for each month of the period, when the package or
  `--run-list` supplies the run lists (see [Run lists](#run-lists))

The command prints a result for each run and for each record, and then a period report that counts the records. It
prints no single overall answer.

A run holds when its run statement verified and the command found no problem in its folder. The command checks and
counts only the records of a run that holds.

- The command does not verify or count any record of another run. It still compares each record with its run statement
  and its cited files, so the record may show the state `cited_files_differ` or `differs_from_statement`.
- When the check of a record does not finish, the run has the problem `run_check_did_not_finish`. The command counts
  no record of that run. Each record keeps its state and what was found, with the problem that it is not counted. A
  record that verified has the state `not_counted` instead.
- The command never opens the files cited by a record that fails its own integrity check. That includes a record that
  cites a path outside its unit folder or lists one path twice. In a run that holds, the command verifies the record,
  and it is listed among the records with a problem.
- When a run statement is refused or the check of a run stops, the command names the run's unit folders and gives no
  result for their records.

The command prints the package's server, organization and period as the package states them. It does not compare them
with anything outside the package, so check that they name the audit you asked for.

### Cited files

A record cites files, such as the plan it read. The package may leave out a file that a record cites. Give those
files with `--cited-files <dir>`. The folder holds one folder for each run, named by the run id. Inside it, each file
is in a folder named by the SHA-256 digest of its content, as 64 lowercase hexadecimal digits, at the path the record
cites it by:

```text
<dir>/<run id>/<sha256 hex>/<path as the record names it>
```

A record is at `<dir>/<run id>/<sha256 hex>/car.json`. The CLI matches names exactly. It does not use a file under
the right digest but at another path.

`iac check` and `image check` store files with `--store` in the same layout.
[`storage fetch`](#iltero-storage-fetch) fetches the files of every run in the package from that storage, and checks
each one. A run's folder can also be copied as it is. This example copies one run's folder from Amazon S3:

```bash
aws s3 sync s3://<bucket>/<run folder> ./cited-files/<run id>
```

`<bucket>` is the storage's bucket, `<run folder>` is the run's folder in it, and `<run id>` is the name of the run's
folder in the package. Repeat the command for each run, then check the package:

```bash
iltero audit package --cited-files ./cited-files ./audit-package-2026-10.tar.gz
```

When the package holds a cited file, the command always uses the package's own copy. It never reads the given one.

The command refuses the folder with exit `5` when:

- the folder, or anything in it, is a link
- it holds something that is neither a file nor a folder
- a folder in it is more than 7 levels below `<dir>`: the run folder, the digest folder and at most 5 folders of a cited
  path
- it holds more than 60,000 files
- it holds more folders than the CLI's own folder limit, 480,000
- the command would read or copy more than about 2 GiB from it, counting a file each time it is read or copied
- a file it needs from the folder changed during the check, or cannot be read

The command prints how many given files nothing in the package uses, and the names of up to 20 of them. Unused files
never change the exit code.

When a cited file is neither in the package nor given, the command lists it by path, digest and size, and gives the
record no trust level. The command then exits `6`, unless another result ranks higher. To finish the check, give the
missing files with `--cited-files`, or check that one record with `record verify`:

1. Make an empty folder and extract the same package file into it with `tar`. Extract only a package whose archive
   `audit package` accepted. The extracted files take up to 2 GiB.
2. Put each file the package leaves out at `runs/<run>/<path>` inside that folder: the files you gave with
   `--cited-files` and the ones still missing. This is not the layout of the `--cited-files` folder. `<run>` is the
   run's folder name. `<path>` is the path the record cites the file by. The unit's `car.json` lists the path and
   digest of each cited file under `evidence_refs`.
3. From that folder, run the `record verify` command the output suggests.

```bash
mkdir audit-2026-10
tar -xzf audit-package-2026-10.tar.gz -C audit-2026-10
cd audit-2026-10
iltero record verify --statement runs/<run>/run-statement.json \
  --signing-keys-file /secure/signing-keys.json runs/<run>/units/<unit>
```

### Other records of a unit

A unit can have several records in one run. Each later stage writes a record that holds the earlier stages, and a
stage can be uploaded more than once. A later attempt is a later run of the same pipeline stage. It can replace a
record Iltero Platform accepted earlier. The command compares each record with every other record the run statement
accepts for its unit. These are the record that counts at each stage and the records a later attempt replaced.

The records must agree on each stage they both hold, and on each part of the change that a stage states first. They
must also agree on the parts of a record that never change between stages, such as its run and its unit. A later
record keeps every entry of an earlier record's `evidence_refs`, unchanged, and may add entries. The command compares the
other records themselves. It does not check the files they cite.

A package can hold these other records, in each run's folder:

```text
runs/<run id>/other-records/<unit>/<sha256>.json
```

When the package lacks an accepted record, the command looks in the `--cited-files` folder. When the record is in
neither, the record is self-attested with `other_records_not_given` and the command exits `6`.

`<sha256>` is the SHA-256 digest of the file's content, as 64 lowercase hexadecimal digits. A package that holds every
other accepted record needs no folder for these records. The command never reads a given copy of a record the package
holds.

`--store` keeps each record at `<sha256 hex>/car.json` in the run's folder, so a run's folder copied as in
[Cited files](#cited-files) holds its records at `<dir>/<run id>/<sha256 hex>/car.json`. Beside the package, the command
reads a record only there.

The command compares a record only when:

- its run holds
- the record passes its own integrity check and matches its run statement
- every file it cites is held

A record that disagrees with a record that counts at another stage does not verify. Its state is `does_not_verify`,
its trust level reason is `records_of_the_unit_disagree`, and the command exits `9`. A record also does not verify
when a part that never changes between stages, such as its run, its unit or its subject, differs from a replaced
record. The text output starts the record's result with `Verification failed:` and a line for each disagreement. The
JSON output lists the compared records and the disagreements in `verification.unit_records`. Each compared record
carries `counts_at_a_stage`, which is `false` for a record a later attempt replaced, and
`listed_by_the_run_statement`, which is `true` for a record the run statement accepts.

Any other disagreement with a replaced record does not fail the record. A replaced record may hold different stages,
change or evidence. The text output shows the disagreement and says that it does not fail the record. The same holds
for a disagreement between two other records.

An accepted record that the command cannot compare changes the exit code and the trust level reason, as the next table
shows. A record for which a wrong file was given does not verify. Its state is `does_not_verify` and the command exits
`9`. A record that is in neither the package nor the folder, or is left unread, leaves the state `verified`. Its trust level
is `self_attested`, and the command exits `6`.

| Case | Exit code | Trust level reason |
| --- | --- | --- |
| An accepted record is not in the package, and no folder was given or the `--cited-files` folder does not hold it. | `6` | `other_records_not_given` |
| The file given for an accepted record is not that record. | `9` | `other_record_wrong_file` |
| The command has already compared 64 other records of the unit. It leaves the other accepted records unread. | `6` | `other_records_not_given` |

A file given with `--cited-files` for an accepted record is not that record when one of these holds:

| Reason in the JSON output | When |
| --- | --- |
| `other_record_too_large` | The file is larger than 5 MiB. |
| `other_record_not_a_record` | The file cannot be read as a record, or it is not in canonical form. |
| `other_record_fails_its_integrity_checks` | The file holds a record that fails a record's own integrity checks. |
| `other_record_is_another_record` | The file holds another record, or its digest is not the one the run statement lists. |

The command does not compare a record it found a wrong file for. A wrong file in the package is reported only as the run
problem `other_record_wrong_file_in_the_package`. The run then does not hold, and the command neither compares nor
counts its records.

A run has one of these problems, with the exit code `9`, when a file named `<sha256>.json` under `other-records` in its
folder is not the accepted record its path names:

| Reason | When |
| --- | --- |
| `other_record_not_named_by_its_digest` | The file is not named by the SHA-256 digest of its own content. |
| `other_record_not_listed_as_accepted` | The run statement does not list the file's record as accepted for its unit. |
| `other_record_is_the_unit_subject` | The file holds the record the run statement names as the unit's subject. The package keeps that record only in the unit folder. |
| `other_record_wrong_file_in_the_package` | The file is not the record its name gives, because it is larger than 5 MiB, cannot be read as a record, breaks one of a record's own integrity checks, or holds a different record from the one its digest names. |

The text output of a record that is not fully compared starts with one of two lines:

- For `other_records_not_given`: "The run statement accepts this record, but not every record it accepts for this unit
  was compared with it, so the record is self-attested."
- For `other_record_wrong_file`: "Verification failed:" and the sentence of the trust level reason. The line that
  names the run statement still says that the statement holds.

Under the record's claims, the output names each accepted record that was not compared, with its stage and digest. For
a record in neither the package nor the folder, the sentence is "This accepted record of the unit is in neither the
package nor the --cited-files folder, so the CLI did not compare it:" followed by the record. When no folder was given,
it is "This accepted record of the unit is not in the package:" followed by the record and "No folder was given with
--cited-files, so the CLI did not compare it." For a wrong file, the output shows the sentence that says why the file is
not that record. The last sentence is "This unit fails for the reasons given with it." when the unit exits `9`.
Otherwise it is "This unit is not fully checked, because an accepted record of the unit was not compared."

The command does not compare an upload that conflicted with a record that counts, and the upload does not count. A note
gives how many such uploads the run statement lists for the unit.

The command compares at most 64 other records of a unit. It reads the records that count first, then the replaced
records. It leaves the others unread, and the output names each of them with its stage and digest.

When a unit has a case with exit `6` and one with exit `9`, or its own record fails, the command exits `9`.

The trust level reason `other_records_not_given` applies when no other reason of the [trust level
table](#run-statement) comes first. The record is `self_attested`, never `policy_enforced`. It has no problem, so the
population table and the period report still count it. A record with the reason `other_record_wrong_file` has a
problem, so they do not count it.

Each unit in the JSON output has an `other_records` key. Its value is `null` when one of the conditions above does
not hold, so the command did not compare the unit's record. Otherwise it is an object:

| Key | Meaning |
| --- | --- |
| `other_accepted_records` | How many other records the run statement accepts for the unit. The record being checked is not counted. |
| `compared` | How many of them the command compared. |
| `conflicting_uploads` | How many uploads the run statement lists for the unit as conflicting with a record that counts. The command does not compare them. Always present, and `0` when there are none. |
| `not_given` | Each accepted record that is in neither the package nor the folder, as `stage` and `digest`. |
| `wrong_files` | Each accepted record whose given file is not that record, as `stage`, `digest` and `reason`. |
| `not_read` | Each accepted record left unread because of the limit, as `stage` and `digest`. |
| `notes` | The sentences the text output shows for these records and for what they do to the unit. |
| `disagreements_that_do_not_fail` | Each disagreement that does not fail the record, as `record`, `reference`, `reason` and `why`. The `why` is the sentence the text output shows under the disagreement. |

The `stage` is the first stage at which the run statement lists the record as accepted.

In the JSON output, `verification.unit_records` also holds `accepted_records_not_given`,
`accepted_records_with_a_wrong_file` and `accepted_records_not_read`, each as a list of `stage` and `digest`.

### Usage

```text
iltero [--scratch-dir <path>] audit package <package> [options]
```

`<package>` is an audit package archive, a `.tar.gz` file. It must be a regular file, not a link.

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--run-list <file>` | A run list to compare the package's runs with, beside the run lists the package holds. Repeat the option for more files. See [`audit runs`](#iltero-audit-runs) for what a run list is. | |
| `--cited-files <dir>` | A folder of files the package lacks, laid out as `<dir>/<run id>/<sha256 hex>/<path as the record names it>`, with records at `<dir>/<run id>/<sha256 hex>/car.json`: the files the records cite and the other accepted records of a unit that the package does not hold. See [Cited files](#cited-files) and [Other records of a unit](#other-records-of-a-unit). | |
| `--unsigned` | Read an unsigned audit package. Without it, the command reads only a signed package. A signed archive given with `--unsigned` is refused with exit `5`, and an unsigned archive given without it is refused with exit `9`. See [Unsigned packages](#unsigned-packages). | read a signed package |
| `--out <dir>` | A folder to write the population table and the period report to, as `<dir>/<YYYY-MM-DD>/population.csv` and `<dir>/<YYYY-MM-DD>/period-report.json`. For an unsigned package the files are `unsigned-population.csv` and `unsigned-period-report.json`. See [Files the audit package command writes](#files-the-audit-package-command-writes). | no files written |
| `--format <text\|json>` | `text` for a person. `json` prints one JSON object on stdout, including for a refused archive. | `text` |
| `--signing-keys-file <path>` | The server's [signing keys file](#signing-keys-file). Required, by this option or by the variable. Keep it out of `--cited-files` and `--out`, and out of the folders that hold `<package>` and the `--run-list` files. | `ILTERO_SIGNING_KEYS_FILE` |

The command writes each run's files to a private folder under the scratch directory, and removes the folder when it
ends. The scratch directory needs as much free space as the run files take, which is at most 2 GiB. When it has less,
the command stops with exit `7` before it writes anything. The command also copies the files it uses from
`--cited-files` there, and stops with exit `7` when one does not fit or the disk fails. Use the global option
`--scratch-dir` to choose another directory. A scratch directory inside the working tree is refused unless the global
option `--allow-scratch-in-working-tree` is given. See [Global options](#global-options).

### Output

The text output starts with the package: its id, its server, its organization, its period, when it was issued, the
digest of its package statement, and who signed it. That sentence names the key and the signing keys file that lists
it: its server, its operator, when it was issued and its digest. A "Checked by" line names the CLI version, the contract
version (the version of `iltero-schemas`) and the time of the check. When no signature verified, a "Signing keys file"
line describes the file instead.

A note says when the signing keys file has expired, has no expiry date, or was issued before a document it checks was
signed. A note never changes the exit code. When the file does not list the key a document names, the output says that
the signature was not checked, and the command exits `9`. Do not rely on that document. Ask the server's operator for
the current file, and whether the key is theirs.

When the package statement says that the package replaces an earlier one, a sentence names the earlier package's
statement digest and key, and the reason the package statement gives. It also says what the command checked of this
claim and what it did not. The command does not compare the two packages.

Next it prints each file Iltero Platform added to the package, with its digest and size. The command checks only the
digest and size of those files. Then it prints each run by the name of its folder, who signed its run statement, and
each unit's result. The sentence about who signed a run statement takes the form of the Signed by line that
`record verify` prints. Each unit's result also says how many of its cited files came from the package and how many
from the given folder.

A storage is attested when Iltero Platform has checked that it keeps files where they cannot be deleted before their
retention period ends. When a run's statement says that the storage for the run's kept files was not attested, or that
the organization had connected none, the run shows a note. The note says why Iltero cannot show the files were kept
that way. A copy of a kept file can still be checked against the digest its record names. The text output prints the note
under the run's signer and problems. A run whose check did not finish shows it too. The command shows the note only
when the run's statement verified and names the run of its folder.

Above the records of a run that does not hold, the text output says that the command checked and counted none of them,
and shows what it found without checking them. For a run whose only problem is `run_check_did_not_finish`, it says
that no record is counted because a check did not finish, and shows what was found.

After the runs, the output names the folder given with `--cited-files`, if any, and prints how many files it holds, how
many were compared with a record and how many were not read. The unused files follow, and then the
[run lists](#run-lists).

The "Period report" section comes next. It shows:

- the server and the period, and how many runs and records the package holds
- how many records were counted. A record is counted when the command checked it, found no problem, and its run holds.
- those records counted by verdict, evidence status and trust level
- the exceptions those records used
- each kind of gap found, or a sentence that says none was found

The section lists up to 20 entries of each kind. The JSON output lists all of them.

With `--out`, a "Files written" section names each file with its SHA-256 digest. The output ends with what verifying
checks, and what the package and the period report do not show.

The JSON output has these fields:

| Field | Meaning |
| --- | --- |
| `package` | `path`, `package_id`, `server`, `organization_id`, `period_start`, `period_end`, `issued_at`, `statement_digest`, `signed`, `signed_by` and `replaces`. `signed` is `true` for a signed package and `false` for an unsigned one. `signed_by` holds `key_id` and the `sentence` printed. `replaces` is `null`, or the earlier package's statement `digest`, its `key_id`, the `reason` the package statement gives (see the format in [`iltero-schemas`](https://github.com/ilterohq/iltero-schemas)) and the `sentence` printed. |
| `refusal` | `null` when the CLI accepted the archive. For a refused archive it holds `reason`, `message`, `read_as` (`signed` or `unsigned`, the kind of package the command was reading) and `missing_files`, each with `path`, `digest` and `size`. The output then has only `package.path`, `signing_keys_file`, `signing_keys_file_notes` and `refusal`. |
| `signing_keys_file` | The signing keys file used: its `operator`, `server`, `issued_at`, `expires_at` (`null` when it has no expiry date) and `digest`. |
| `signing_keys_file_notes` | The notes printed about the age of that file. Empty when there are none. |
| `checked_by` | `cli_version`, `contract_version` (the version of `iltero-schemas`, or `unknown`) and `checked_at`, the UTC time of the check. |
| `server_files` | Each file Iltero Platform added, with its `path`, `digest`, `size` and the `sentence` printed after it. |
| `no_run` | The sentence for a package that holds no run, or `null`. |
| `runs` | Each run, with its `folder`, `refusal` (why its run statement was refused or why the run could not be checked, as `reason` and `message`, or `null`), `signed_by` (the fields of `package.signed_by`, with the run statement's sentence, or `null`), `statement_digest` (or `null`), `problems` (each with `reason` and `problem`), `kept_file_storage_note`, `folder_holds`, `folder_sentence`, `unit_folders` and `units`. `unit_folders` names every unit folder. `units` is empty when `refusal` is set, and leaves out a record that could not be read. |
| `runs[].kept_file_storage_note` | A sentence, or `null`. It is set when the run's statement verified, names the run of its folder, and says the storage for the run's kept files was not attested when the run opened, or that the organization had connected none. The text output prints the same sentence under the run's signer and problems, also for a run whose check did not finish. |
| `runs[].folder_holds` | `true` when the run statement verified and the run has no problem. `null` when the only thing known is that the run statement's signature was not checked. |
| `runs[].folder_sentence` | The sentence the text output prints above the records of a run that does not hold, or `null`. |
| `runs[].units` | Each unit's result, with the keys of the `units` table. |
| `given_files` | The folder given with `--cited-files`, or `null` when none was given. It has the keys of the `given_files` table. |
| `population` | The comparison with the run lists. It has the keys of the `population` table. |
| `period_report` | The period report, as `period-report.json` holds it. It is present without `--out` too. See [Period report file](#period-report-file). |
| `records_counted` | How many records the period report counts. A record is counted when the command checked it, found no problem, and its run holds. A record whose trust level reason is `other_records_not_given` is still counted. |
| `files_written` | Each file written to `--out`, with its `path` and its `sha256` as 64 hexadecimal digits. Empty without `--out`. |
| `files_not_written` | The sentence that says why a file was not written to `--out` and which files were, or `null`. |
| `checks`, `does_not_show` | The sentence on what verifying checks, and the sentences on what it does not show. |
| `period_report_does_not_show` | The sentences on what the period report does not show. |
| `coverage_gap_causes` | `null` for a signed package. For an unsigned package, the list of the causes particular to it, `unsigned` and `month_not_checked`. Other coverage gaps appear in their own fields. |

Each entry of `units` has these keys:

| Key | Meaning |
| --- | --- |
| `folder` | The unit's folder name. |
| `state` | One of the states in the table of states. |
| `sentence` | The sentence printed about the record's cited files, or `null`. It is `null` in the states `cited_files_differ`, `check_did_not_finish`, `run_does_not_hold` and `not_counted`. In the states `differs_from_statement` and `cited_files_not_held`, it is set only when a cited file is neither in the package nor given and the run statement names the record. In the states `verified` and `does_not_verify`, it is set only when every cited file is held and the record passes its own integrity check. |
| `problems` | The reasons for the state: the cited files that differ, the differences from the run statement, or why the check of the record stopped. The problems that verifying the record finds are in `record_problems`. |
| `differences_from_statement` | Each difference found between the record and its run statement, in any state. |
| `files_not_held` | Each cited file that is neither in the package nor given, as its path, digest and size. It is empty for a record that fails its own integrity check, because the command never looks up its cited files. |
| `cited_file_problems` | Each cited file that is not the file the record names, with its `reason`, and the `path`, `digest` and `size` the record names. `reason` is `cited_file_differs` for a file in the package and `given_file_differs` for a given one. |
| `cited_file_sources` | For the path of each cited file that is the file the record names, `package` or `given`. |
| `given_files_placement_note` | A note that the given files must be put at their paths before `record_verify_command` is run, or `null`. |
| `record_verify_command` | The `record verify` command for this record, or `null`. When the signing keys file does not list a key the record names, the command holds `CURRENT_SIGNING_KEYS_FILE`. Replace it with the path of a file that lists the key. |
| `verification` | The report `record verify --format json` prints, in any state. It is `null` when the command did not check the record or the check did not finish. It is also `null` in the state `not_counted`. |
| `record_problems` | The problems found while the record was verified. |
| `notes` | The notes printed about the record. |

The `given_files` object has these keys:

| Key | Meaning |
| --- | --- |
| `folder` | The folder, as given on the command line. |
| `given_count` | How many files the folder holds. |
| `compared_count` | How many of them the command read to check a record: the files a record cites and the stored records read for [Other records of a unit](#other-records-of-a-unit). |
| `not_read_count` | How many of them a record or run statement in the package names, but the command did not read. For example, the package holds its own copy. |
| `not_used_count` | How many of them nothing in the package names. |
| `not_used` | The path inside the folder of every file nothing in the package names. |
| `sentence` | The sentence printed about the unused files, or `null` when there are none. |

The `population` object has these keys:

| Key | Meaning |
| --- | --- |
| `run_lists` | Each run list read, with its `path`, `verified`, `refusal` (`reason` and `message`, or `null`), `failed`, `read_only_to_compare`, `month`, `content_digest`, `payload_digest` and `signed_by`. `failed` is `true` for a run list that is refused. `read_only_to_compare` is `true` for a given run list signed with a revoked key. `month`, `content_digest` and `payload_digest` are `null` for a file that could not be read. `signed_by` is the sentence printed about who signed it, or `null` for a run list that did not verify. |
| `months_checked` | The months whose run list the package's runs were compared with, as the labels the text output prints. |
| `months_not_checked` | Each month not compared, with its `month`, its `reason` (`no_run_list_held` or `too_many_runs_to_list`) and the `sentence` printed. |
| `runs_without_a_statement` | Each run the run list shows as ended in the period with no run statement in the package, with its `run_id`, `ended_at`, the `reason` the run list gives and the `sentence` printed. |
| `runs_open_after_the_period` | `null`, or the `month`, the `count` of runs of it that were still open when the period ended or ended after it, and the `sentence` printed. |
| `problems`, `notes` | Each with a `reason` and a `problem`. |
| `does_not_show` | The sentences on what a run list does not show. It is empty when no month was compared. |

With `--format json`, the command prints a document for an accepted archive and for a refused one. It prints none when
it fails before it reads the archive, such as exit `2`, or exit `5` for a package that is a link. It also prints none
for a refused `--cited-files` folder, or for exit `4` or `7`. The one exception is a file that cannot be written to
`--out` after the check: the document is then printed, and `files_not_written` is set.

A unit's `state` is one of these:

| State | Meaning |
| --- | --- |
| `verified` | The record verified with its run statement, in a run that holds. A record whose trust level reason is `other_records_not_given` has this state, with the exit code `6`. |
| `run_does_not_hold` | The record's run does not hold, such as a run with no run statement, and nothing was found to differ in the record. The command does not verify or count the record, and it has no trust level. The text output says: "This record is not checked or counted, because its run failed its checks." For a record that fails its own integrity check, it adds the problem "The record fails its own integrity check." The run's problem gives exit `9`. |
| `does_not_verify` | The record was checked and does not verify, or it cites files that are neither in the package nor given and the signing keys file lists the key of a stage's bundle as revoked. A record that fails its own integrity check in a run that holds has this state, and its problems name the integrity failures. So does a record whose comparison with its run statement failed, which `population.csv` and the period report treat as a check that did not finish, and a record with the reason `records_of_the_unit_disagree` or `other_record_wrong_file`. |
| `could_not_decide` | No problem was found, but a signing key or a file needed to check the record was not given. The record's own lines say what. When cited files are not held and the signing keys file does not list a key, the lines say to give both, and name the `record verify` command to run then. The command exits `9`. |
| `cited_files_not_held` | A file the record cites is neither in the package nor given, in a run that holds. The record gets no trust level. When the signing keys file also does not list the key of a stage's bundle, the state is `could_not_decide`. When it lists that key as revoked, the state is `does_not_verify`. |
| `cited_files_differ` | A file the record cites is in the package or given, but it is not the file the record names. The command also lists the cited files that are not held and the differences from the run statement. It shows the trust level the record's own check gave, if that check finished. The text output says "The file \<path\> in the package is not the file the record names, which has the digest \<digest\> and is \<size\> bytes.", or "given beside the package" in place of "in the package" for a given file. |
| `differs_from_statement` | The record differs from what its run statement says. The command prints each difference, and the trust level the record's own check gave, if that check was made and finished. When files the record cites are neither in the package nor given, a sentence after the differences says that the comparisons that need them were not made. It names the missing files and the `record verify` command that finishes the check. |
| `check_did_not_finish` | An error stopped the check of the record, or a given file could not be put at the path the record cites it by. `problems` says why. The record gets no trust level. |
| `not_counted` | The check of the record finished and passed, but the check of another record of its run did not finish. The text output says: "This record is not counted, because the check of another record of its run did not finish." |

### Unsigned packages

An unsigned package holds only `runs/` and `run-lists/`, while a signed one can also hold files Iltero Platform added.
No key signs the list of its files. Nothing the package says of itself is Iltero Platform's word. Its id, server,
organization, period, issue time and list of files are the word of whoever holds it, so files could have been left out.
The command still verifies each run statement and run list in it with the signing keys file, and each record keeps
its own trust level.

- With `--unsigned`, a signed archive is refused with exit `5`. The message says to drop `--unsigned`.
- Without `--unsigned`, an unsigned archive is refused with exit `9`. The message says that the package is not signed
  and that `--unsigned` reads it without Iltero Platform's word for the package.
- A refusal says which kind of package the command was reading. The text says "The command was reading a signed audit
  package." or "The command was reading an unsigned audit package.", and `refusal.read_as` of the JSON output is
  `signed` or `unsigned`.

The text output of an unsigned package starts with the "Audit package \<path\>" line, then the sentence that the
package is not signed. The "Checked by" line and the statement digest follow, and the digest is marked "not signed".
Then come the package's server, organization, period and issue time, each marked as the holder's word, not signed by
Iltero Platform. Before the first run, the output prints what reading checks, then the compliance sentence and the
sentences about an unsigned package. When nothing in the package verified, the nothing-signed sentence follows them.
The output prints no sentence about who signed the package, and no replaced package. A month counts as compared only
when its run list is in the package or given with `--run-list`.

An unsigned package never exits `0`. It exits `6` when nothing fails, whatever was compared, because its list of files
is not Iltero Platform's word. A failure still exits `9`, and the other codes rank as the
[precedence order](#exit-codes-27) says. No option lowers this.

The text output says why in one sentence. It reads "This package has a coverage gap because it is unsigned." or, when a
month was not compared, "This package has a coverage gap because it is unsigned and one or more months of its period
were not compared with a run list." When the command exits `9`, the sentence follows the failure and reads "This
package also has a coverage gap because…". The JSON output lists the causes in `coverage_gap_causes`, which are
`unsigned` and `month_not_checked`. These are the only two causes particular to an unsigned package. Other coverage
gaps appear in their own fields.

A month that had not ended when the package says it was issued is a month not compared, because no run list for it
existed. Give its run list with `--run-list` once Iltero Platform has issued it. A given run list issued after the
package is not a problem. A run list the package holds that says it was issued after the package is, with exit `9`.

The JSON output of every package has `package.signed`, `true` or `false`. For an unsigned package,
`package.signed_by`, `package.replaces` and `server_files` are `null`. `checks` holds what reading an unsigned package
checks. `does_not_show` lists what the package does not show, starting with the sentences about an unsigned
package. It also holds the nothing-signed sentence when nothing in the package verified. With
`--format json`, the command also prints a warning on stderr that the package is not signed.

### Run lists

A run list is Iltero Platform's signed list of every run it opened for one organization in one month. The command
checks each run list the package holds and each one given with `--run-list`. It then compares the package's runs with
the runs listed for each month of the period, in both directions. The text output has a "Run lists" section that
says:

- who signed each run list, or why a run list is refused
- the months whose run list the package's runs were compared with
- each month that was not compared, and why: no run list for that month is held or given, or the run list names no
  runs because the month had more runs than a run list names
- each run the run list shows as ended in the period with no run statement, with the reason the run list gives, when
  the package holds no run statement for it
- how many runs of the last month were still open when the period ended, or ended after it
- each problem, such as a run the run list lists and the package lacks, or a run list that does not hold
- each note

Each run list is shown with its month, content digest and payload digest. A refusal is printed before what the refused
run list says.

A run list the package holds that is signed with a revoked key is refused. A run list given with `--run-list` that is
signed with a revoked key is read only to compare it with the run list that replaces it, and the command relies on
nothing in it. It is refused unless a verified run list given beside it replaces it.

The comparison shows only that the package's runs are the runs the server listed. It does not show that the list is
complete. The section ends with the sentences on what a run list does not show.

### Files the audit package command writes

With `--out <dir>`, the command writes two files to a folder named by the UTC date of the check:

```text
<dir>/<YYYY-MM-DD>/population.csv
<dir>/<YYYY-MM-DD>/period-report.json
```

For an unsigned package, the files are `<dir>/<YYYY-MM-DD>/unsigned-population.csv` and
`<dir>/<YYYY-MM-DD>/unsigned-period-report.json`. Their contents are the same kind, and each says that the package is
not signed: `package_signed` is `false` in the table, and `signed` is `false` in the report.

- The command writes both files whatever the result of the check. It writes none for a refused archive, or when it
  stops before the check ends.
- Only you can read the files. On Windows, the folder's own permissions apply.
- The CLI never replaces a file. When the day's folder already holds either file, the command stops with exit `7`
  before it reads the package. For a second check on the same day, give another `--out`.
- When a write fails, a file already written stays. The command still prints the result of the check, and says which
  file was not written: on stderr in text output, and in `files_not_written` in JSON output. When a file is there after
  its write failed, the message says so. Check that file before you use it.

Keep the `--format json` output with the two files. It names the package, the CLI and contract versions, the time of
the check, the given files, and the SHA-256 digest of both files. The two files do not hold all of these.

#### Population table

`population.csv` has a header row, then one row for each run and unit, sorted by run id and then unit. A package that
holds no run, and whose run lists show no run that ended in the period, has one row that holds only the package's
columns, with an empty `run_id`, so the table still names its package:

- When a run in the package holds, it has one row for each unit its run statement names or its folder holds. The run's
  columns repeat in each row. A run with no unit has one row with an empty `unit`.
- When a run in the package does not hold, it has one row for each unit folder in the package. When its run statement
  verified and names the same run as its folder, the run also has a row for each unit that statement names. Its run
  columns come from a compared run list that lists the run, and are empty otherwise. The `kept_file_storage_` and
  `when_kept_file_storage_` columns, its `accepted_stages` and its `deploy_` columns are empty.
- A run that a compared run list shows as ended in the period, and that is not in the package, has one row with an
  empty `unit`.

The file is comma-separated UTF-8 text that starts with a byte order mark. Every line, the last included, ends in a
carriage return and a line feed. Cells are written as follows:

| Cell | Written as |
| --- | --- |
| Does not apply, or not known | An empty cell. |
| True or false | `true` or `false`. |
| List | A JSON array of strings, such as `["plan","pre_deploy"]`. `[]` is an empty list. |
| Text that starts with `=`, `+`, `-`, `@`, `"`, a tab or a carriage return | A JSON string, in double quotes, so a spreadsheet does not read it as a formula. |
| Holds a comma, a semicolon, a double quote, a carriage return or a line feed | In double quotes, with each double quote inside doubled. This applies after the other rules. |

The columns, in order:

| Column | Meaning |
| --- | --- |
| `package_id` | The package's id. It is the same in every row. |
| `package_statement_digest` | The digest of the package statement's signed payload, written `sha256:<hex>`. For an unsigned package, it is the digest of the unsigned statement. It is the same in every row. It is the same value as `package.statement_digest` in `period-report.json` and in the JSON output, and the digest the text output prints. It names the exact package, including one issued again with the same id. |
| `package_signed` | `true` for a signed package and `false` for an unsigned one. It is the same in every row. |
| `period_start` | The start of the package's period, as the package states it. It is the same in every row. |
| `period_end` | The end of the package's period, as the package states it. It is the same in every row. |
| `months_not_checked` | List of the months of the period not compared with a run list, each as `<YYYY-MM>:<reason>`. The reasons are `no_run_list_held`, `too_many_runs_to_list` and `month_not_ended_when_issued` (the package says it was issued before the month ended, so no run list for the month existed then). It is the same in every row. |
| `run_id` | The run's id. |
| `held_in_package` | Whether the package holds a folder for the run. |
| `run_list_listing` | `listed_with_an_end`: a compared run list shows the run as ended in the period. `not_listed`: the run lists do not show it so. `month_not_checked`: a month was not compared, so neither can be said. |
| `run_statement` | `verified`, `refused`, `missing` (the run's folder holds none, or it could not be read), `none_issued` (the run list says the run has none) or `not_in_package` (the package does not hold the run). |
| `run_statement_reason` | Why the run statement was refused, or the reason the run list gives for a run that has none: `contract_cannot_state_the_run`, `integrity_check_failed`, `no_valid_signing_key`, `signing_failed` or `statement_not_decided_at_the_cut`. |
| `run_statement_digest` | The digest of the verified run statement. |
| `run_problems` | List of the reasons of the run's problems, as in `runs[].problems` of the JSON output, such as `run_statement_missing` or `run_check_did_not_finish`. The reasons for a file under `other-records` are in [Other records of a unit](#other-records-of-a-unit). Empty cell for a run not in the package. |
| `activity` | The run's kind of work: `iac_change`, `iac_runtime_check`, `image_build`, `image_deploy` or `external_image_scan`. This column and the next six come from the verified run statement of a run that holds, or else from the run list. |
| `environment` | The run's environment. Empty for a run without one, such as an image build. |
| `production` | Whether the environment is production. |
| `opened_at` | When the run opened. |
| `ended_at` | When the run ended. |
| `ending` | `closed` or `abandoned`. |
| `ending_reason` | For `closed`: `completed` or `pipeline_succeeded`. For `abandoned`: `idle`, `too_old`, `bundle_key_revoked`, `attempt_superseded` or `environment_became_production`. |
| `kept_file_storage_when_opened` | The state of the storage for the run's kept files when the run opened: `attested` (Iltero Platform had checked that the storage keeps files where they cannot be deleted before their retention period ends), `not_attested` (the organization connected a storage and that check does not hold) or `no_storage` (the organization had connected none). This column and the next four come from the verified run statement of a run that holds, and are empty otherwise. |
| `kept_file_storage_problem_when_opened` | Why the storage was not attested. Empty unless the state is `not_attested`. `storage_switched_off`: the organization turned it off. `never_attested`: it was never checked. `last_attestation_failed`: its latest check failed. `last_attestation_too_old`: its latest check is older than Iltero Platform allows. `checked_with_older_checks`: its latest check ran fewer checks than Iltero Platform runs now. `lock_period_too_short`: files in it can be deleted before the shortest retention period Iltero Platform requires ends. |
| `when_kept_file_storage_is_not_attested` | What the run's settings say to do when the storage is not attested or none is connected: `run_refused` or `run_opened`. |
| `when_kept_file_storage_is_not_attested_source` | Where that setting came from: `server_default`, `build_policy` or `environment_policy`. |
| `when_kept_file_storage_is_not_attested_policy_version` | The id of the policy version that set it. Empty when the server's default set it. |
| `unit` | The unit's name. |
| `record_check` | What became of the unit's record. See the `record_check` table. |
| `record_digest` | The digest of the record file the package holds, or of the accepted record it lacks. |
| `record_id` | The id the record gives itself. Filled for every record that could be read. |
| `accepted_stages` | List of the stages at which the run statement accepted a record of the unit: `plan`, `pre_deploy`, `post_deploy`, `post_verify` or `runtime`. |
| `trust_level` | `policy_enforced` or `self_attested` for a checked record, and `not_assigned` for a record in the package that was not checked, which includes every record of a run that does not hold. |
| `trust_level_reason` | The reason for the trust level. See [Run statement](#run-statement). |
| `verdict` | The record's verdict: `met`, `not_met`, `undecided` or `incomplete`. This column and the others that hold what the record says of itself are filled only for a record that was checked and had no problem. They are `verdict` to `approvers`, `commit_review`, `served_exceptions_used` and `project_exceptions_files`. |
| `verdict_reason` | `not_evaluated` or `evaluator_failed` for `incomplete`, `every_failure_excepted` for a `not_met` verdict whose every failure an exception covers, or empty. |
| `evidence_status` | `whole` or `has_gaps`. |
| `approvals_kept` | `kept`, `not_supplied_by_the_server`, `not_read_by_the_stage`, or `not_applicable` when no stage of the record carries approvals. The next five columns are filled only for `kept`. |
| `approvals` | How many different approvals the record keeps. |
| `independent_approvals` | How many of them are by someone other than who started the run or the attempt. It counts approvals, not people. |
| `independent_approver_accounts` | List of the accounts that gave those approvals, each once, as `<provider>:<id>`. |
| `approvals_by_neither_a_starter_nor_an_author` | How many approvals are by someone who neither started the run or the attempt nor is an author of the change. It counts approvals, not people. |
| `approvers` | List with one item for each approval, as `<provider>:<id> <independence> <authorship> <authority>`. An id may hold spaces, so split each item from the right. See the `approvers` table. |
| `approval_identity` | The state of the `approval_identity` property that `record verify` reports. Filled for every checked record. See [Approvals, exceptions and the commit review](#approvals-exceptions-and-the-commit-review). |
| `commit_review` | The outcome of the commit review: `reviewed`, `not_reviewed`, `too_many_commits`, `no_review_starting_point`, `review_starting_point_not_in_history`, `head_commit_before_review_starting_point`, `source_commit_not_verified_commit` or `build_commit_not_verified_commit`. With no outcome, `not_supplied_by_the_server`, `not_read_by_the_stage` or empty. |
| `commit_review_check` | The state of the `commit_review` property that `record verify` reports. Filled for every checked record. |
| `served_exceptions_used` | List of the ids of the exceptions Iltero Platform served that covered a failed result. Empty cell when no stage applied served exceptions. |
| `project_exceptions_files` | List of the digests of the project's exceptions files the record's stages applied. Empty cell when no stage ran scanners. |
| `deploy_ci_system` | The CI system of the job that ran the unit's pre-deploy stage, such as `github_actions`. This column and those after it come from the verified run statement of a run that holds, and are empty for a unit with no pre-deploy stage. |
| `deploy_ci_instance` | The CI system's host, such as `github.com`. |
| `deploy_repository` | The job's repository. |
| `deploy_repository_id` | The repository's id in the CI system. |
| `deploy_commit` | The job's commit. |
| `deploy_ci_run_id` | The CI run's id. |
| `deploy_ci_run_attempt` | The attempt number of the CI run. |
| `deploy_ci_job_id` | The job's id. Empty when the CI system names none. |
| `deploy_attempt_started_by` | Who started the attempt, as `<provider>:<id>`, or `named_nobody`, `could_not_read` or `account_of_another_kind`. |
| `deploy_window_start` | When the unit's pre-deploy stage received its run token. |
| `deploy_window_end` | When the run ended. The change could have been deployed at any time between the two, so the window is not the time of the apply. |

`record_check` is one of these, or empty in a row with no unit:

| Value | Meaning |
| --- | --- |
| `checked` | The record was checked. `trust_level` and `trust_level_reason` give the result. |
| `record_not_read` | The record file could not be read as a record. |
| `cited_files_not_held` | A file the record cites is neither in the package nor given, in a run that holds. The unit's `state` can then be `could_not_decide` or `does_not_verify`. |
| `run_not_checked` | The run does not hold, or its run statement was refused or could not be read, so the record was not checked. |
| `check_did_not_finish` | The check of the record, or of another record of its run, did not finish. |
| `accepted_not_in_package` | The run statement names an accepted record of the unit, and the package holds no record of the unit. |
| `no_record_accepted` | The run statement names no accepted record of the unit, and the package holds none. |

Each item of `approvers` ends with these three words:

| Part | Values |
| --- | --- |
| `<independence>` | `independent`, `self_permitted_by_policy` (the approver started the run or the attempt, and the policy permits it) or `could_not_tell`. |
| `<authorship>` | `not_an_author`, `author_permitted_by_policy` (the approver is an author of the change, and the policy permits it) or `could_not_tell`. |
| `<authority>` | `named_reviewer`, `not_a_named_reviewer`, `group_membership_not_read` (the environment names a group, and its members were not read), `no_reviewers_required` or `configuration_not_read`. |

#### Period report file

`period-report.json` is one JSON object on one line, in canonical form (RFC 8785), so its keys are sorted. Every key is
always present:

| Field | Meaning |
| --- | --- |
| `package` | `package_id`, `server`, `organization_id`, `period_start`, `period_end`, `issued_at`, `statement_digest` and `signed` (`false` for an unsigned package). |
| `nothing_signed` | `true` for an unsigned package when no run statement in it verified and no run list verified for any month of the period, so the report rests only on the word of whoever holds the package. |
| `totals` | `runs_in_package`, `records_in_package`, `records_read`, `runs_listed_ended_in_the_period` and `months_checked`, the list of months compared with a run list. |
| `counts` | How many `records` have each combination of `verdict`, `evidence_status`, `trust_level` and `trust_level_reason`. It counts only records that were checked and had no problem, in runs that hold. A record whose trust level reason is `other_records_not_given` is still counted. |
| `exceptions_used` | What the counted records used. Records that are not counted may have used exceptions this list leaves out. `served` lists each exception Iltero Platform served, with its `exception_id`, `excepted_failures` (how many failed results it covered) and `records`. `project_exceptions_files` lists each file's `digest` and `records`. Each record is a `run_id` and a `unit`. |
| `gaps` | A list for each kind of gap. See the table of gaps. |
| `disclaimers` | The names of the sentences on what the report does not show. The JSON output holds the sentences in `does_not_show` and `period_report_does_not_show`. |

This table shows which rows of `population.csv` give each count. Count each `run_id` once where the table says runs.

| Count | Rows of `population.csv` |
| --- | --- |
| `totals.runs_in_package` | Runs with `held_in_package` `true`. |
| `totals.records_in_package` | Rows with `record_check` `checked`, `record_not_read`, `cited_files_not_held`, `run_not_checked` or `check_did_not_finish`. |
| `totals.records_read` | Rows with a `record_id`. |
| `totals.runs_listed_ended_in_the_period` | Runs with `run_list_listing` `listed_with_an_end`. |
| `counts` | Rows with a `verdict`, grouped by `verdict`, `evidence_status`, `trust_level` and `trust_level_reason`. |
| `exceptions_used` | Rows whose `served_exceptions_used` or `project_exceptions_files` holds the id or digest. The table does not hold `excepted_failures`. |

The gaps:

| Gap | Meaning | Keys of each entry | Rows of `population.csv` |
| --- | --- | --- | --- |
| `runs_listed_without_a_statement` | Runs a run list shows as ended in the period with no run statement. | `run_id`, `ended_at`, `reason` | Runs with `run_statement` `none_issued`. |
| `runs_listed_not_in_package` | Runs a run list shows as ended in the period with a run statement, that the package lacks. | `run_id`, `ended_at` | Runs with `run_statement` `not_in_package`. |
| `runs_in_package_not_listed` | Runs in the package that no run list shows as ended in the period. | `run_id`, `ended_at` (`null` for a run that does not hold) | Runs with `run_list_listing` `not_listed`. |
| `months_not_checked` | Months not compared with a run list. The reason is `no_run_list_held`, `too_many_runs_to_list` or `month_not_ended_when_issued`. | `month`, `reason` | None. |
| `runs_open_after_the_period` | How many runs were still open when the period ended, or ended after it. At most one entry. | `month`, `count`, `reason`. When the last month was not compared, `count` is `null` and `reason` is `month_not_checked`. | None. |
| `runs_with_problems` | Runs in the package with a problem, a refused run statement or a check that did not finish. | `run_id`, `reasons` | Runs whose `run_problems` is not `[]`, or with `run_statement` `refused`. A run with `none_issued` whose only problem is `run_statement_missing` is left out. |
| `records_not_checked` | Records in the package that were not checked. | `run_id`, `unit`, `reason`, `files_not_held` (how many cited files are neither in the package nor given; `0` for a record that fails its own integrity check) | Rows with `record_check` `record_not_read`, `cited_files_not_held`, `run_not_checked` or `check_did_not_finish`. |
| `records_with_a_problem` | Records of a run that holds that failed a check, or that Iltero Platform refused or could not check. A record that fails its own integrity check is one of them. | `run_id`, `unit`, `reason` | Rows with `record_check` `checked` and no `verdict`. `trust_level_reason` is the reason. |
| `units_without_an_accepted_record` | Units of a run that holds with no record that the run statement accepted. | `run_id`, `unit` | Rows with `accepted_stages` `[]`. |
| `run_list_problems` | Problems of the run lists that no other gap lists, such as `run_list_issued_after_the_package`. | `reason`, `count` | None. |

### Examples

The examples take the signing keys file from the environment variable:

```bash
export ILTERO_SIGNING_KEYS_FILE=/secure/signing-keys.json
iltero audit package ./audit-package-2026-10.tar.gz
iltero audit package --run-list ./run-list-2026-10.json ./audit-package-2026-10.tar.gz
iltero audit package --format json ./audit-package-2026-10.tar.gz > result.json
iltero audit package --cited-files ./cited-files --out ./audit-results ./audit-package-2026-10.tar.gz
iltero audit package --unsigned --run-list ./run-list-2026-10.json ./audit-package-2026-10.tar.gz
```

### Exit codes

This command never exits `1`, `3`, `8` or `10`. When a package holds several results, the command exits with the
code that comes first in the [precedence order](#exit-codes-27). A failed write to `--out` therefore gives exit `7`
when the check alone gives `0` or `6`, and exit `9` when the check gives `9`. In both cases the output says which file
was not written.

| Code | Meaning |
| --- | --- |
| `0` | A signed package: the archive holds exactly the files its package statement lists, no run, record or cited file fails, every file a record cites is in the package or given, and every month of the period was compared with a run list. An unsigned package never exits `0`. |
| `2` | `<package>` or a `--run-list` file names a path that does not exist, or a folder. Or `--cited-files` names a path that does not exist, or a file. Or `--out` names a file. Or the `--cited-files` or `--out` folder overlaps the scratch directory: one contains the other. Or the scratch directory is inside the working tree and `--allow-scratch-in-working-tree` was not given. Or no signing keys file is given, or it is inside `--cited-files` or `--out`, in the folder that holds `<package>` or a `--run-list` file, or in CI inside the repository. |
| `4` | An unexpected internal error. |
| `5` | `<package>` is a link or not a regular file. Or, with `--unsigned`, the archive is a signed package. Or the package statement, the archive's first file, is not a statement of the kind being read, or not one this version reads: it is not JSON, not a signed envelope (for a signed package), another kind of document, or not canonical, or its period touches more than 120 calendar months. Or, for an unsigned package, the statement lists a file outside `runs/` and `run-lists/`, or lists a statement file, or is too large. Nothing is checked of the package's other files. Or a file given with `--run-list` is not a run list: it is not JSON, not a signed envelope, another kind of document, not canonical, too large, or cannot be read. Or the CLI refuses the `--cited-files` folder: it holds a link, a folder inside a run folder, something that is not a file or a folder, or too many entries or bytes, or a file in it cannot be read or changed during the check. Or the signing keys file is refused. |
| `6` | The package is unsigned and nothing ranks higher. Or a file a record cites is neither in the package nor given with `--cited-files`. Or an accepted record of a unit, other than the record being checked, is not in the package, and no folder was given or the `--cited-files` folder does not hold it. Or the command leaves an accepted record unread because it has already compared 64 other records of the unit. Or a month of the package's period was not compared with a run list: no run list for it is held or given, or its run list names no runs because the month had too many, or the package says it was issued before the month ended. The package's other results are unchanged. |
| `7` | The CLI could not write the package's run files to the scratch directory, or the disk failed while it copied a file from `--cited-files`. Or the scratch directory has too little free space for these files, or stdout closed before the result was written. Or, before the CLI reads the package, the day's folder under `--out` already holds `population.csv` or `period-report.json` (`unsigned-population.csv` or `unsigned-period-report.json` for an unsigned package), is a link, or is not a folder. Or, after the check, a file could not be written to `--out`. |
| `9` | The package statement does not hold, for example because the signing keys file does not list its key or its signature does not verify. Or the archive is an unsigned package and `--unsigned` was not given. Or the CLI refuses the archive: it is not a gzip archive, its first file is not the package statement, it holds a file the statement does not list, a file with another size or digest, or a path twice, or it leaves a listed file out. The CLI lists each missing file on stderr, or in `refusal.missing_files` with `--format json`. Or the package is more than the CLI unpacks, or a run statement is refused, a run has a problem, a cited file, in the package or given, is not the file its record names, a record differs from its run statement, a record does not verify or could not be decided (also a record with cited files not held whose bundle key the signing keys file does not list), a record disagrees with another record of its unit that the run statement accepts, the file given for another record the run statement accepts for the unit is not that record, a file named `<sha256>.json` under `other-records` in a run's folder is not the accepted record its path names, or the check of a run or a record did not finish. Or the run lists do not hold with the package: a run a run list lists is missing from the package, a run of the package is not in the run list of its month, a run list the package holds says it was issued after the package, or a run list does not hold, including a run list the package holds that is signed with a revoked key. |

## `iltero audit runs`

`audit runs` checks run lists. A run list is Iltero Platform's signed list of every run it opened for one
organization in one month. Each run list names the run list of the month before it, so the lists form a chain. The
command needs no network. It needs the server's [signing keys file](#signing-keys-file), never downloads it, and exits
`2` when none is given.

The command checks that:

- each run list is signed by a key that the signing keys file lists
- each run list is of the organization given with `--organization`, and the run lists are of one server
- every month between the earliest and the latest run list is held
- each run list names the run list before it by its content digest
- the evidence ledger heads the run lists name do not contradict each other
- a run that was open at a month's end, or opened before it, is listed in the month next to it
- each run statement given with `--run-statement` agrees with the run list of its month
- each record given with `--record` agrees with the run list of its month

A run statement or record is compared with the run list of the month it belongs to. When no run list can be used for
that month, the command says so and exits `6`. The output has a line for each run statement and record that says which
run list it was compared with, or that it was not compared and why.

A run list signed with a revoked key is read only to compare it with the run list that replaces it. The command relies
on nothing in it. The command refuses it unless a verified run list given beside it replaces it. The output prints the
warning before what the run list says, and labels the run list as read only to compare.

The command is given the organization but not the server. It takes the server from the organization's earliest run
list, and says so. It does not compare the server with anything outside the run lists.

### Usage

```text
iltero audit runs <run-list>... --organization <id> [options]
```

Each `<run-list>` is a run list file. The command takes one or more. A file that cannot be used is shown with its
reason and does not stop the others.

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--organization <id>` | The id of the organization the run lists are checked for, written as a UUID. A run list of another organization is a problem. | Required |
| `--run-statement <file>` | A run statement to check against the run lists. The file must exist. Repeat the option for more files. | |
| `--record <path>` | A record to check against the run lists: a record package directory, a unit directory or a `car.json`. The path must exist. Repeat the option for more paths. The CLI checks the record as `record verify` does before it uses it. | |
| `--format <text\|json>` | `text` for a person. `json` prints one JSON object on stdout. | `text` |
| `--signing-keys-file <path>` | The server's [signing keys file](#signing-keys-file). Required, by this option or by the variable. Keep it outside the records given with `--record`, and in another folder than the run list and run statement files. | `ILTERO_SIGNING_KEYS_FILE` |

### Output

The text output starts with the organization the run lists are checked for. A server line follows. It says that the
server is taken from the run lists and was not given. It is left out when no run list of the organization is held. When
no run list verified, a "Signing keys file" line describes the file used. The notes about that file's age follow, as in
[`audit package`](#output-4).

For each run list that was read, the text output prints:

- the file, the server and the organization
- the month, with the time it starts and the time it ends, which the month does not include
- when Iltero Platform read the statements, and when it issued the run list
- the content digest and the payload digest
- who signed it
- the previous run list, or a sentence that this is the first run list
- the run list it replaces, when it replaces one
- how many runs it lists, how many ended with a run statement, how many were still open at the month's end, and, for
  each reason, how many ended with no run statement

A run list for a month with more runs than a run list names lists no runs. The output then says how many runs the
server counted.

Next the output prints each run statement or record that is refused. Then it prints one line for each run statement and
record that was used. The line says that it was compared with the run list for a month, or that it was not compared
with a run list and why:

- the CLI was given no run list for that month

- the month's run list names no runs, because the server counted more runs than a run list can name
- the server did not open the run, so no run list lists it (records only)
- the record holds no time from the server, so the CLI cannot choose a month (records only)

Last it prints each problem and each note, and ends with what verifying checks and
the sentences on what a run list does not show.

The JSON output has these fields:

| Field | Meaning |
| --- | --- |
| `organization_id` | The organization the run lists were checked for. |
| `signing_keys_file`, `signing_keys_file_notes`, `checked_by` | The signing keys file used, the notes on its age, and the CLI version, contract version and time of the check, as in [`audit package`](#output-4). |
| `server` | The server of the organization's earliest run list, or `null` when no run list of the organization is held. |
| `server_taken_from_the_run_lists` | `true` when `server` is set. The command is never given a server. |
| `run_lists` | Each file given, with `path`, `verified`, `refusal` (`reason` and `message`, or `null`), `read_only_to_compare`, `failed` and `signed_by`. `signed_by` is `null` for a run list that did not verify, or holds `key_id` and the `sentence` printed. A file that was read also has `server`, `organization_id`, `period_start`, `period_end`, `statements_read_at`, `issued_at`, `content_digest`, `payload_digest`, `listing`, `run_count`, `previous` (`null`, or `period_start` and `content_digest`), `replaces` (the sentence printed, or `null`), `ended_with_a_statement`, `still_open` and `ended_with_no_statement` (for each reason, a `count` and the `sentence` printed). |
| `refused_inputs` | Each run statement or record that cannot be used, with its `path`, `reason` and `message`. |
| `inputs` | Each run statement and record that was used, with its `path`, its `kind` (`run statement` or `record`), `compared_with_the_run_list_for` (the months it was compared with) and `not_compared`. Each entry of `not_compared` has a `month` (`null` when no month applies), a `reason` and the `sentence` printed. The reasons are `no_run_list_held`, `too_many_runs_to_list`, `run_not_opened_by_the_server` and `record_holds_no_time_from_the_server`. |
| `problems` | Each way the run lists do not hold together, or a run statement or record disagrees with them, as `reason` and `problem`. |
| `notes` | What the comparison of run statements says that is not a problem, as `reason` and `problem`. |
| `checks`, `does_not_show` | The sentence on what verifying checks, and the sentences on what it does not show. |

### Examples

The examples take the signing keys file from the environment variable:

```bash
export ILTERO_SIGNING_KEYS_FILE=/secure/signing-keys.json
iltero audit runs --organization 2f5c1c0e-7d0a-4a52-9c1b-3a1f6d9e8b21 ./run-list-2026-09.json ./run-list-2026-10.json
iltero audit runs --organization 2f5c1c0e-7d0a-4a52-9c1b-3a1f6d9e8b21 ./run-list-2026-10.json \
  --run-statement ./run-statement.json --record ./assurance/units/app
iltero audit runs --organization 2f5c1c0e-7d0a-4a52-9c1b-3a1f6d9e8b21 --format json ./run-list-2026-10.json > result.json
```

### Exit codes

This command never exits `1`, `3`, `8` or `10`. When several things fail, the command exits with the code that
comes first in the [precedence order](#exit-codes-27).

| Code | Meaning |
| --- | --- |
| `0` | Every run list verifies, and every run statement and record given was compared with a run list and agrees with it. |
| `2` | A file or path does not exist, no run list was given, or `--organization` is missing or is not a UUID. Or no signing keys file is given, or it is inside a record given with `--record` or in the folder of a file the command reads, or in CI inside the repository. |
| `5` | A run list file is not a run list: it is not JSON, not a signed envelope, another kind of document, not canonical, too large, or cannot be read. Or a run statement or record given cannot be read. Or the signing keys file is refused. |
| `6` | A run statement or record was not compared with a run list, for a reason the output gives. |
| `9` | A run list does not hold, for example because the signing keys file does not list its key, its signature does not verify or its key is revoked and no run list of that month that verifies is given. Or the run lists do not hold together: a month is missing, a run list does not name the digest of the one before it, or a run list is of another organization than `--organization` or of another server than the organization's earliest run list. Or a run statement or record given disagrees with the run lists, or does not hold itself. |

## `iltero storage fetch`

`storage fetch` reads back the records and files that [`--store`](#storing-the-record-and-its-files) kept in your own
storage. It writes them in the folder layout that [`audit package --cited-files`](#cited-files) reads. It uses your own
cloud credentials, and it never talks to Iltero Platform.

Before it reads the storage, the command checks the audit package or record it was given. When a check fails, it fetches
nothing. It then fetches each file by its exact name and compares its size and SHA-256 digest with the ones the package
or record names. It writes a file only when they match. A problem with one file does not stop the others.

A fetch shows only that the storage holds the bytes the package or record names. It does not verify a record. To check
the records after a fetch, run `audit package --cited-files`. `record verify` does not read this folder layout, and it
still needs `--statement` to compare a record with its run statement.

With `--package`, the command checks signatures with the server's [signing keys file](#signing-keys-file). It never
downloads the file, and exits `2` when none is given. `--record` needs none.

### Usage

```text
iltero [--scratch-dir <path>] storage fetch --from <location> (--package <file> | --record <file>) --out <dir> [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--from <location>` | Where the run folders are. On Amazon S3, `s3://<bucket>/<folder>/`, with at least one folder and a `/` at the end. Leave out the run folder itself. | Required |
| `--package <file>` | An audit package, a `.tar.gz` file. The command fetches the files its records cite and the records its run statements name, for every run. It fetches them even when the package holds a copy. | |
| `--record <file>` | A record's `car.json`, as `iac check` or `image check` wrote it. The command fetches the files it cites and the record itself. The `car.json` of a [record package](#iltero-record-build) is refused, because its paths were rewritten. | |
| `--out <dir>` | The folder to write the files to. It must not exist, or must be empty. | Required |
| `--bucket-owner <account>` | The 12-digit id of the AWS account that must own the bucket. Give it when the bucket is in another account than your credentials. | the account of your credentials |
| `--unsigned` | Read an [unsigned audit package](#unsigned-packages). Only with `--package`. Unlike `audit package --unsigned`, the command can exit `0`. | read a signed package |
| `--format <text\|json>` | `text` for a person. `json` prints one JSON object on stdout. | `text` |
| `--signing-keys-file <path>` | The server's [signing keys file](#signing-keys-file). Required with `--package`, by this option or by the variable. The option is refused with `--record` (exit `2`). Keep the file out of the folder that holds the package or the record. | `ILTERO_SIGNING_KEYS_FILE` |

Give exactly one of `--package` and `--record`.

The command takes the location only from `--from`. `iac check --store` and `image check --store` print the run's folder
when they store a record. The location is that folder without the run id at its end. It usually ends with the id of your
organization.

### Credentials and permissions

Reading from Amazon S3 needs the AWS client. Install it with `pip install 'iltero-cli[aws]'`. The CLI reads your
credentials from the standard AWS credential chain. It ignores the `endpoint_url` setting of an AWS configuration file
and the `AWS_ENDPOINT_URL` environment variables. The credentials need these permissions:

| Permission | Resource | Used to |
| --- | --- | --- |
| `s3:GetObject` | Objects under the location | Read each file |
| `s3:ListBucket` | The bucket | Tell a missing file from a refused one. Without it, S3 refuses the request for a missing file. The command then reports the file as not read, and says that it may be missing. The command never lists the bucket. |
| `s3:ListBucketVersions` | The bucket | List the versions of one file, when its most recent version does not match or was deleted |
| `s3:GetObjectVersion` | Objects under the location | Read an older version of a file |
| `kms:Decrypt` | The bucket's KMS key | Read files encrypted with your own AWS KMS (Key Management Service) key. Not needed otherwise. |

### Output

The files are written as `<dir>/<run id>/<sha256 hex>/<path as the record names it>`, and a record as
`<dir>/<run id>/<sha256 hex>/car.json`. The command prints one outcome for each file:

| Text output | `outcome` in JSON | Meaning | Exit code |
| --- | --- | --- | --- |
| fetched | `fetched` | The file matches and was written. | `0` |
| not in storage | `missing` | The storage holds no file of that name. | `6` |
| not read | `not_read` | The file could not be read, for example because access was refused. Also a file larger than the CLI reads, when it is expected only as a refused upload, an upload over the budget or a document never accepted. The reason follows. | `7` |
| not written | `not_written` | The file matches but could not be written to `--out`. | `7` |
| differs, not written | `differs` | The storage holds other bytes under that name. Also a file whose latest version was deleted, when no older version matches. | `9` |
| too large, not written | `too_large` | The stored file is larger than the file can be: larger than the size the package or record names, or than a record may be. | `9` |
| not fetched, size limit reached | `limit_reached` | The files came to more than about 2.1 GiB. This file was not written, and the ones after it were not looked at. | `5` |

When the most recent version of a file does not match or was deleted, the command looks for a matching version among up
to 20 versions of that file. A match is fetched, and the output says that the latest version differs or is a deletion.
This does not change the exit code.

The text output also shows:

- the digest of the record or of the package statement, and who signed a signed package
- with `--package`, each run's statement digest and who signed the statement. A line follows when the statement says
  that the run's storage was not attested, or that the organization had connected none. See
  [Run statement](#run-statement)
- what each file is expected as, such as an accepted record or a cited file. A missing file that Iltero Platform never
  accepted has a note that nothing shows it was ever stored
- how many files had each outcome, how many in storage are not the files the package or record names, and how many have
  a latest version that differs or is a deletion
- a hint to check `--from`, when no file is in storage and none was deleted from it
- the signing keys file, when one was given and no signature verified, and the notes on its age. With `--record`, a
  given file is reported as "given, not used"
- a "Checked by" line with the CLI version, the contract version (the version of `iltero-schemas`) and the UTC time

No signed document names the location that was read, and the output says so. With `--package`, the output does not list
files cited only by records the package does not hold, or refused documents whose path is not known. It also says that a
run statement does not say which files were stored.

A refused package prints what [`audit package`](#output-4) prints for it, as text or as JSON. With `--format json`, any
other error before the fetch prints only a message on stderr. Otherwise the object has these keys:

| Key | Meaning |
| --- | --- |
| `source` | The storage's `provider` and `location`. |
| `location_note` | The sentence that says no signed document names the location, or `null` when the package has no runs. |
| `signing_keys_file`, `signing_keys_file_notes` | The signing keys file used, or `null` when none was given with `--record`, and the notes on its age, as in [`audit package`](#output-4). |
| `out` | The folder given with `--out`, as a full path. |
| `input` | What was given: its `kind` (`package` or `record`), `path`, `signed` (`true` or `false` for a package, `null` for a record), `record_digest` (`null` for a package), `statement_digest` (the package statement's digest, `null` for a record) and `signed_by` (the fields of `package.signed_by` in `audit package`, or `null` for a record or an unsigned package). |
| `runs` | For a package, each run's `run_id`, `statement_digest`, `signed_by` and `kept_file_storage_when_opened`, which is what its run statement says of its storage: `state`, `problem`, `latest_check_id` and `latest_check_at`. Empty for a record. |
| `files` | Each file. See the next table. |
| `counts` | How many files had each outcome. |
| `latest_versions` | How many files have a latest version that `differs`, and how many have one that is a deletion (`deleted`). |
| `files_not_as_named` | How many files have the outcome `differs` or `too_large`. |
| `size_limit` | `limit_bytes`, whether the limit was `reached`, and a `note`, which is `null` when it was not. |
| `stored_note` | The sentence that says a run statement does not say which files were stored. `null` for a record or a package with no runs. |
| `not_listed` | For a package, the sentence about the files that are not listed. `null` for a record. |
| `exit_code` | The exit code the results give. |
| `shows_only` | What the fetch shows, in one sentence. |
| `compliance` | The sentence that says a record does not establish compliance. |
| `checked_by` | `cli_version`, `contract_version` and `checked_at`, as in `audit package`. |

Each entry of `files` has these keys:

| Key | Meaning |
| --- | --- |
| `key` | The file's path below the location and below `--out`. |
| `digest` | The digest the file must have. |
| `expected_as` | Why the file is expected, as a list of `accepted_record`, `conflicting_upload`, `refused_record`, `refused_upload`, `record_not_checked`, `upload_over_budget`, `document_never_accepted`, `cited_file` or `given_record` (the record given with `--record`). |
| `named_sizes`, `cap` | The sizes the package or record names for the file, which can be empty, and the most bytes the CLI reads for it. |
| `outcome`, `reason` | The outcome, and why, or `null`. |
| `size`, `version_id` | The size and version of the bytes that matched, or `null`. |
| `latest` | `differs` or `deleted` when the latest version is known not to be the file, or `null`. |
| `latest_version` | A latest version that is not the file or was too large to compare, as `version_id`, `digest`, `size` and `over_cap` (`true` when it is larger than `cap`), or `null`. |
| `rejected_version` | One older version that is not the file, with the same keys, when the latest version is a deletion and the outcome is `differs`. Otherwise `null`. |

### Examples

Fetch the files of every run in an audit package. `ILTERO_SIGNING_KEYS_FILE` names the signing keys file:

```bash
iltero storage fetch --from s3://acme-evidence/iltero/artifacts/7f3c1f0e-5a3b-4a56-9d0f-2f7c5a0f3c11/ \
  --package ./audit-package-2026-10.tar.gz --out ./cited-files
```

Then check the package with the fetched files:

```bash
iltero audit package --cited-files ./cited-files ./audit-package-2026-10.tar.gz
```

Fetch the files of one record:

```bash
iltero storage fetch --from s3://acme-evidence/iltero/artifacts/7f3c1f0e-5a3b-4a56-9d0f-2f7c5a0f3c11/ \
  --record ./assurance/units/root/car.json --out ./record-files
```

### Exit codes

When files have several outcomes, the command exits with the code that comes first in the
[precedence order](#exit-codes-27).

Exit `5` ranks before exit `9`, so when the size limit is reached, exit `5` can hide a file that differs. Look for the
outcomes `differs` and `too_large` in the output, or at `files_not_as_named` in the JSON output. The files after the
limit were not looked at. Fetch them one record at a time with `--record`.

| Code | Meaning |
| --- | --- |
| `0` | Every file was fetched, or the package has no runs. This also holds for an unsigned package. |
| `2` | Usage error, such as neither or both of `--package` and `--record`, a file that does not exist, a location the CLI does not accept, a location that is the folder of a run to fetch, a `--bucket-owner` that is not 12 digits, or `--unsigned` or `--signing-keys-file` with `--record`. Or no signing keys file is given with `--package`, or the file is in the folder that holds the package or the record, or in CI inside the repository. Or `--out` is not empty, is a link or a file, or overlaps the scratch directory. With `--package`, also a scratch directory inside the working tree without `--allow-scratch-in-working-tree`. |
| `4` | The AWS client is not installed. Also an unexpected internal error. |
| `5` | The CLI refuses the audit package or the record, for example because it is not a file of that kind, or is a signed package given with `--unsigned`. Or the CLI refuses the signing keys file. Or it names more than 60,000 files, files of more than about 2.1 GiB together, counting those the package already holds, or two files whose names a file system could take for one. Or the fetched files came to more than about 2.1 GiB. |
| `6` | A file is not in the storage. |
| `7` | A file could not be read or written, or the bucket could not be reached. Or `--out` could not be created, the scratch directory has too little free space for the package, or stdout closed before the result was written. |
| `9` | A stored file differs or is too large. Or the input does not hold, and nothing was fetched: the record fails its integrity checks, the package is refused, or a run or a record in the package does not hold or could not be checked. An unsigned package given without `--unsigned` is refused with this code. |

## `iltero evidence collect`

`evidence collect` keeps a scanner's report as evidence, with what it says about the resources of a plan. It evaluates
nothing and runs offline. To let a report decide assertions, give it to `iac check --stage plan` with `--scanner` and
`--scanner-report` instead.

### Usage

```text
iltero evidence collect <tool> <report> --plan <path> --out <path>
```

`<tool>` is `checkov` or `trivy`. `<report>` is the report file as the scanner wrote it.

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--plan <path>` | The plan the scanner read, as JSON from `terraform show -json PLANFILE`. | Required |
| `--out <path>` | The directory to keep the plan, the report and the results under. | Required |

The command hides sensitive values in the plan and the report, and keeps both under `<out>/units/root/artifacts/`, each
named by its digest. It keeps only the parts of the report the CLI reads, as the plan stage does (see [Scanner
reports](#scanner-reports)). It applies the redaction policy to the kept report as the plan stage does. The report's
reader refuses it when a redaction marker stands where the reader expects an object, a list or a count (exit `5`). When
the command keeps a report that hides values, it prints a warning. A result with a hidden value in a field the reader
needs is counted in `malformed_results` or `redacted_results`, as at the plan stage. The command reads the scanner's
results from the kept copy of the report, matches each result to a resource of the plan, and writes them to
`<out>/units/root/plan/<tool>-observations.json`. It prints how many results it read, and how many of them are about a
resource of the plan. The redaction settings come from `.iltero/config.yml`, found from the current directory, or the
defaults when there is none. The command keeps the redaction policy it used as
`<out>/units/root/plan/redaction-policy.json`.

It also writes a manifest, `<out>/units/root/plan/evidence-manifest.json`, with `apiVersion: iltero.com/v1` and
`kind: EvidenceCollection`. The manifest says when the evidence was collected and by which version of the CLI. It lists
each kept file: the plan, the report, the results and the redaction policy. For the plan, the report and the results,
it gives the name of the file it came from, with `null` as that file's digest, because the command keeps the file only
redacted. For each one, it also gives when it was collected and the redaction policy that hid values in it.

When the report's results name resources, and none of them is a resource of the plan, the scanner almost certainly
read another plan. The command then stops with exit `5` and says "Give the report the scanner wrote for this plan."
It checks this before it writes anything, so nothing is left under `--out`. When no result of the report names a
resource, such as in a report with no result at all or in Trivy's list of passed checks, nothing in it shows which
plan the scanner read. The command then prints a warning, "The report names no resource, so nothing in it shows that
the scanner read this plan.", and still keeps the report.

The command refuses an `--out` that already holds a run or collected evidence, with the message "already holds a run or
collected evidence. Give a new folder with --out." (exit `2`). This keeps it from replacing files that are already
there. It also refuses a plan or report whose file name a record cannot hold, as `iac check` does (exit `2`).

### Examples

```bash
terraform show -json tfplan > tfplan.json
iltero evidence collect checkov checkov.json --plan tfplan.json --out ./evidence
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The plan and the report were kept, and the results written. |
| `2` | The CLI does not read reports of that scanner, a required option is missing, a file name a record cannot hold, or an `--out` that already holds a run or collected evidence. |
| `5` | The plan or the report cannot be read, the report is not that scanner's output, or none of its results is about a resource of the plan. |

## `iltero identity extract`

`identity extract` writes, for each managed resource in a state, which cloud resource it is, or why that cannot be
said. Use it to get that list outside a record.

### Usage

```text
iltero identity extract --state <path> --out <path> [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--state <path>` | The state as JSON, from `terraform show -json`. | Required |
| `--out <path>` | The directory to write the resource identities document under. | Required |
| `--unit <name>` | The unit the state belongs to. Nothing in the state confirms it. | `root` |

The command writes `units/<unit>/resource-identities.json`. The document lists each resource under `resolved`, with
its Amazon Resource Name (ARN) as the state holds it, or under `unresolved`, with a reason. In this release the CLI
binds five AWS resource types: S3 buckets, security groups, IAM roles, KMS keys and RDS database instances (not
Aurora cluster members). The CLI never contacts the cloud
provider and never keeps the state. The document holds no timestamp, so the same state always gives the same document.
Its `sources.read_from` is `state_file`. The resource identities document that the post-verify stage keeps says
`refresh_plan` instead. The document names the state as a local run does, by the digest of the state as the
project's redaction policy leaves it, with `digest_version` `redacted-1` (see [Digests](#digests)). Without
a project, the CLI uses the built-in redaction rules alone. The document does not name the policy.

### Examples

```bash
terraform show -json > state.json
iltero identity extract --state state.json --out ./assurance
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The document was written. |
| `2` | `--unit` is not a valid unit name or not one the units file lists, or `--out` overlaps the scratch directory. |
| `5` | The state cannot be read, the file is a plan, or the CLI cannot redact the state (see [Digests](#digests)). |
| `7` | The document cannot be written, including when one already exists. |

## `iltero assertions`

The `assertions` commands work on assertion files. They evaluate nothing, so exit `0` means the files are valid, not
that any rule held. [Writing an assertion][writing] in the `iltero-schemas` documentation describes the language.

[writing]: https://docs.iltero.com/schemas/documents/common/assertion/assertion-language/overview

### Usage

```text
iltero assertions validate <paths>... [--format text|json]
iltero assertions digest <paths>... [--format text|json]
iltero assertions compile <paths>... --out <path> [--format text|json]
```

| Subcommand | Purpose |
| --- | --- |
| `validate` | Check that every file is a valid assertion, and list every problem found. |
| `digest` | Print two digests for each assertion. The source digest covers the rule's logic. The document digest covers everything the document says. |
| `compile` | Compile each assertion to its Rego module under `<out>/assertions/`, with `compiled.json` describing the run. Nothing is written if a file is invalid. |

Each path is a YAML file or a directory. In a directory, the CLI reads `*.yaml` and `*.yml` files recursively, in name
order. The limits are 1000 files, 8 directory levels and 256 KiB per file. Problems are reported one per line on stderr,
naming the file and key. Two files must not define the same assertion id.

Every assertion file starts with `apiVersion: iltero.com/v1` and `kind: TechnicalAssertion`. A file with any other
pair is not a valid assertion. Every assertion sets `spec.change_type`, to `iac_change`, to `image_release`, or to
`null` for an assertion about any change. A file without it is not a valid assertion.

An assertion that only scanners decide has no rule (`spec.assert: null`) and names its stages under
`spec.evidence.stages`. It may name `plan` and `runtime`. `iac check` reads scanner results only at the `plan` stage,
and `iac runtime check` at the `runtime` stage.
Another stage, such as `post_verify`, is reported under the key `spec.evidence.stages`. `iac check` and `image check`
refuse such a file when they load the assertions (exit `5`).

### Assertion ids

An assertion id is made of segments joined by dots. Each segment has a fixed place, so the id says what kind of check
the assertion is:

```text
NAMESPACE.CHANGE_TYPE.TARGET.SCOPE.CHECK
```

| Segment | Value |
| --- | --- |
| `NAMESPACE` | `ILT` for the assertions Iltero ships. Your organisation's own name, such as `ACME`, for your own. |
| `CHANGE_TYPE` | `IAC` for `change_type: iac_change`, `IMAGE` for `image_release`, or `COMMON` for `null`. |
| `TARGET` | The target kind in upper case: `RESOURCE`, `CHANGE`, `DEPLOYMENT`, `ARTIFACT` or `ASSURANCE`. |
| `SCOPE` | For a resource, two segments: the provider, such as `AWS`, and the service, such as `S3`. For any other target, one segment that names the area it checks, such as `APPROVAL`. |
| `CHECK` | What the assertion checks, in plain words. |

For example, `ACME.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED` is a project's own check of an S3 bucket in an IaC
change, and `ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED` is a check Iltero ships about any change. An id is at most 72
characters, and each segment at most 48. No segment may be a name Windows reserves for a device, such as `CON`, `NUL`
or `COM1`. The CLI refuses such a segment on every platform, not only on Windows. An assertion's version is at most
18 characters. An assertion whose id does not match its own `spec` is not valid.

The `ILT` namespace is kept for the assertions Iltero ships. A project's own assertion must use another namespace,
one that does not start with `ILT`, so `ILTX` is refused too. The CLI reports such a file and exits `5`. Only an
unchanged copy of a built-in assertion keeps its id. A built-in assertion is one a stage always evaluates, such as
`ILT.IAC.DEPLOYMENT.DRIFT.NO_DRIFT`. A changed copy is reported.

A hand-written policy (`--custom-policy`) is a directory of Rego files and a `manifest.yaml`. The manifest has
`apiVersion: iltero.com/v1` and `kind: PolicySource`, a `metadata.name` the project chooses, and one entry under
`spec.policies` for each policy. Each entry names the assertion id the policy decides, under the same rules. The
policy's kind of change is read from that id, so a run evaluates only the policies about its own kind of change or
about any change. The [PolicySource][policy-source] format describes every field.

[policy-source]: https://docs.iltero.com/schemas/documents/common/assertion/policy-source-manifest

### Related resources

An assertion about a resource can read `resource.related`, the list of the other planned resources that refer to it. For
an S3 bucket, the list holds its public access block. Two fields of each entry say how the entry is tied to the
resource:

- `via` lists where the reference is written: the arguments that hold it, such as `bucket`, or a place such as
  `depends_on` or `for_each`.
- `tool_data.match` says how sure the link is.

| `tool_data.match` | Meaning |
| --- | --- |
| `instance` | The plan shows that the entry refers to this resource. An expression that mentions only this resource, such as its name with a suffix, also counts until the plan shows the value. |
| `inferred_instance` | The plan does not show which instance the entry refers to. The CLI paired the two by their index or key. |
| `{"__unknown": true, "reason": "referenced_resource_not_shown"}` | The plan does not show whether the entry refers to this resource or to another. A condition that reads this value is unknown. |

An `inferred_instance` match can be wrong. Terraform writes `count.index + 1` in the plan the same way as `count.index`,
so the CLI pairs both by the same index. When the two resources have different numbers of instances, the index was
probably changed. The match with every instance is then unknown, unless only one instance is left or the plan shows the
link in another way. This applies to `count.index` only.

An index read from `each.value`, such as `aws_s3_bucket.b[each.value]`, can name any instance, because a `for_each` map
can give an instance the key of another one. The match is then unknown, unless the plan shows the link in another way.
For a `for_each` over a set, write `each.key` instead. In a set, the key and the value are the same.

The CLI does not follow a `local` value or a data source. When an argument chooses between one of them and a planned
resource, such as `var.central ? local.central_id : aws_s3_bucket.a.id`, the match is `instance` for that resource, and
it can be wrong.

A change can move a public access block or a server-side encryption configuration from one S3 bucket to another. When
the plan shows the name of the bucket it leaves, the setting is also listed for that bucket, with `resource.after` set
to `null`. When the plan shows the name such a setting holds, but the bucket's own name is known only after the
deployment, the setting is not linked to that bucket by its `bucket` argument. It can still be listed by another place,
such as `depends_on`. A setting the change removes is judged by the names before the change, so it stays linked.

An assertion that reads `resource.related` should require the argument in `via` and read `tool_data.match`. Otherwise, a
setting of another bucket can decide the check. These conditions go under `where`:

```yaml
- path: item.via
  contains: bucket
- path: item.tool_data.match
  in: [instance, inferred_instance]
```

To accept only links the plan shows, list only `instance`.

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--out <path>` | `compile` only. The directory to write the compiled modules under. | Required for `compile` |
| `--format <text\|json>` | `text` for a person, `json` for a script. | `text` |

### Examples

```bash
iltero assertions validate assertions
iltero assertions digest assertions/s3-public-access-blocked.yaml
iltero assertions compile assertions --out ./build
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Every file is a valid assertion. For `compile`, every module was also written. |
| `2` | Bad options. For `compile`, also a missing `--out` or one that overlaps the scratch directory. |
| `4` | `compile` only. The installed `iltero-schemas` has no package metadata. |
| `5` | A path cannot be used, a file is not a valid assertion, or no assertion file was found. |
| `7` | `compile` could not write under `--out`. |
| `9` | `compile` only. A file of the installed `iltero-schemas` fails its digest check. |

## `iltero init`

`init` writes the project configuration file, `.iltero/config.yml`, from the values passed and nothing else. It never
overwrites an existing file. See [Configuration file](#configuration-file).

`init` leaves the post-verify stage out of scope unless `--expect-post-verify` is given, because that stage needs
two readings of the deployed resources. It then prints how to add the stage back: remove `post_verify` from
`stages.out_of_scope` once the pipeline takes the readings.

### Usage

```text
iltero init (--assertions <path> | --include-starter-assertions) --environment <name> --git-ref <rule> [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--assertions <path>` | Where the project's assertions are, relative to the project. Repeatable. | Required unless `--include-starter-assertions` |
| `--include-starter-assertions` | Also evaluate the starter assertions shipped with `iltero-schemas`, in local runs. Sets `assertions.include_starter_assertions: true`. | Off |
| `--environment <name>` | An environment name, as the [configuration file](#configuration-file) allows it. Repeatable, paired in order with `--git-ref`. | Required |
| `--git-ref <rule>` | What selects the environment: `branch:main`, `tag:v1` or `pattern:feature/.*`. | Required |
| `--expect-post-verify` | Keep the post-verify stage in scope. `init` then writes `stages.out_of_scope: []`. Without it, `init` writes `stages.out_of_scope: [post_verify]`. Use it when the pipeline reads the deployed resources back twice after the apply. | Off |
| `--iac-tool <name>` | For a project that checks IaC changes: the infrastructure-as-code tool whose files its checks read. Sets `iac_tool`. Only `terraform` is accepted. Leave it out for a project that checks only images. | none |
| `--project-dir <path>` | The project directory to write the file in. In a repository that holds several stacks, this is the stack's folder. | The current directory |

### Examples

```bash
iltero init --assertions assertions --environment production --git-ref branch:main
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The file was written. It does not mean the assertions it points at are valid. |
| `2` | An invalid value, a missing required option, an unknown option, an `--iac-tool` this version cannot read, `--project-dir` not a directory, a `.iltero` folder that is a link or a file, or a configuration already present. |

## `iltero units list`

`units list` prints the project's units in deploy order. Each unit comes after the units it depends on. Units that
could go in either order are sorted by name. The units come from the [units file](#units-file). A project without
one has a single unit, `root`, whose directory is the project itself (`.`).

### Usage

```text
iltero units list [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--config <path>` | The project configuration file. The units file is read from the same directory. | `.iltero/config.yml`, found from the current directory |
| `--format <text\|json>` | `text` prints a table. `json` prints only a JSON array with one object per unit: `name`, `depends_on` and `working_directory`. | `text` |

### Examples

```bash
iltero units list
iltero units list --format json
```

```json
[
  {"name": "network", "depends_on": [], "working_directory": "units/network"},
  {"name": "app", "depends_on": ["network"], "working_directory": "units/app"}
]
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The units were printed. |
| `2` | The configuration or the units file is invalid. |

## `iltero state check`

`state check` reports where Terraform keeps a unit's state, and fails unless the state is kept outside the working
directory. A state kept inside it is lost when the directory is removed, as a CI job's directory is when the job ends.
Run it after `terraform init` and before you deploy.

The command reads only the backend record that `terraform init` writes, `.terraform/terraform.tfstate`. When
`TF_DATA_DIR` is set, it reads the record from that directory instead, relative to `--working-directory` when the path
is relative. Run it with the same `TF_DATA_DIR` as `terraform init`. It never runs Terraform and never prints the
backend's settings.

It passes only for these backends: `azurerm`, `cloud` (recorded for a `cloud` block), `consul`, `cos`, `gcs`, `http`,
`kubernetes`, `oci`, `oss`, `pg`, `remote` and `s3`.

### Usage

```text
iltero state check --working-directory <path>
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--working-directory <path>` | The unit's working directory, after `terraform init`. Required. | |

### Examples

```bash
terraform -chdir=units/app init
iltero state check --working-directory units/app
```

```text
units/app: Terraform keeps this unit's state outside the working directory (the s3 backend).
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | One of the listed backends is recorded. The state is kept outside the working directory. |
| `2` | `--working-directory` is missing, does not exist, or is not a directory. |
| `5` | No backend is recorded, or the `local`, `inmem` or an unlisted backend is. Also when the record cannot be read, or is a link or a directory. |

## `iltero config show`

`config show` prints whether the project is linked to Iltero Platform, and which configuration file says so. It uses the
same file search and checks as every other command, so a pipeline can choose between a tracked run and a local run
without reading the file itself.

### Usage

```text
iltero config show [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--config <path>` | The project configuration file. | `.iltero/config.yml`, found from the current directory |
| `--format <text\|json>` | `text` prints a summary. `json` prints only one JSON object: `linked`, `organization_id`, `stack_id` and `config` (`path`, `digest`). `organization_id` and `stack_id` are `null` when the project is not linked. | `text` |

### Examples

```bash
iltero config show --format json
```

```json
{
  "linked": true,
  "organization_id": "3f1c9a2e-7b4d-4e58-9c21-0a6d5e8b7f43",
  "stack_id": "8d2b6c4a-1e9f-4a73-b5c0-6e7f2d3a9b18",
  "config": {"path": ".iltero/config.yml", "digest": "sha256:…"}
}
```

`ILTERO_API_URL` and `platform.api_url` must name the same server, or a command that talks to Iltero Platform refuses to
run (exit `2`). The JSON leaves out `platform.api_url`.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The configuration was printed. |
| `2` | No configuration was found, or it is invalid. Nothing is printed on standard output. |

## `iltero environment detect`

`environment detect` resolves the target environment by matching a git ref against the environment rules in
`.iltero/config.yml`.

### Usage

```text
iltero environment detect [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--config <path>` | The project configuration file. | `.iltero/config.yml`, found from the current directory |
| `--current-git-ref <ref>` | The git ref the job runs on, when the CI system does not say: `refs/heads/NAME`, `refs/tags/NAME` or a bare name, which matches a branch or tag rule. | The GitHub Actions ref |
| `--format <text\|json\|github-actions>` | `text` prints the name. `json` prints `environment`, the rule it matched (`rule`), the current git ref (`current_git_ref`, with its `name`, `type` and `source`) and the configuration's `path` and `digest` (`config`). `github-actions` appends `environment=NAME` to `$GITHUB_OUTPUT`. | `text` |

Without `--current-git-ref`, the CLI uses the GitHub Actions ref: the base branch on a pull request, and the triggering
ref on a push, release or manual run. On other events and outside GitHub Actions there is no ref, and you must pass
`--current-git-ref`.

### Examples

```bash
iltero environment detect --current-git-ref refs/heads/main
iltero environment detect --format github-actions
```

### Exit codes

This command has its own exit codes.

| Code | Meaning |
| --- | --- |
| `0` | One environment matched. |
| `2` | No configuration, an invalid configuration, no ref or an invalid one, a ref that matches the rules of several environments, or the output could not be written. Nothing is printed on standard output. |
| `3` | No rule matched the ref. |

## `iltero doctor`

`doctor` reports whether the machine can evaluate assertions. Run it when you set up a runner, or when `iac check`
exits `4`. When the machine is not ready, `doctor` also prints each reason on stderr, as a line that starts with
`Error: Not ready:`. On Linux, a data-segment hard limit (`ulimit -Hd`) below 128 MiB makes the machine not ready.

### Usage

```text
iltero doctor [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--format <text\|json>` | `text` for a person, `json` for a script. | `text` |

`doctor` reports the pinned evaluator release, whether the evaluator present has the pinned digest and version, the
`git` binary, the installed `iltero-schemas` package and its digest, the filesystem protection level, whether the CLI
refuses untrusted programs, whether the evaluator's memory limit can be enforced, whether the CLI isolates the programs
it starts, and the scratch directory.

On Linux, the CLI isolates the programs it starts from other processes, where the kernel supports it. Where a Linux
system does not support it, the CLI warns when it runs a pinned scanner.

When it refuses untrusted programs, the CLI refuses a `git` outside a trusted location instead of warning. It also
refuses the evaluator or a pinned scanner that other users could replace. The message reads "NAME at PATH can be
replaced by other users. Install it where only this user and root can change it." The CLI refuses these programs always
in CI, and elsewhere when `ILTERO_REFUSE_UNTRUSTED_PROGRAMS=1`. Otherwise it warns. The Python the CLI runs on, which
also runs the pinned Checkov, is not held to this check. It is still held to its digest. On Windows, the CLI does not
make this check.

In JSON output, `ready` is `true` when the exit code is `0`. `evaluator.problem` and `schemas.problem` explain why
the evaluator or `iltero-schemas` cannot be used. `filesystem_hardening` is the filesystem protection level,
`program_isolation` says whether the CLI isolates the programs it starts, `refuse_untrusted_programs` says whether
untrusted programs are refused, and `evaluator.memory_limit` says whether the evaluator's memory limit can be enforced.

### Examples

```bash
iltero doctor
iltero doctor --format json
```

### Exit codes

This command has its own exit codes.

| Code | Meaning |
| --- | --- |
| `0` | Ready. The evaluator is verified, `git` was found, and `iltero-schemas` was identified. |
| `4` | Not ready. The evaluator is missing or reports the wrong version, the host's memory limit is too low, `git` is missing, or `iltero-schemas` has no package metadata. |
| `9` | The evaluator fails its digest check, or a file of `iltero-schemas` fails its digest check. |

## `iltero evaluator pin`

`evaluator pin` prints the evaluator release that the installed `iltero-schemas` pins for one platform: the release
tag, the name of the release asset and the asset's SHA-256 digest. A pipeline can use it to download the evaluator and
check the download.

Before it prints anything, the CLI checks the installed `iltero-schemas` against its own file list, and checks the
shape of each field. The release tag has the form `vX.Y.Z`, the asset name is a plain lowercase file name, and the
digest is 64 lowercase hexadecimal characters.

### Usage

```text
iltero evaluator pin [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--platform <name>` | The platform, as the pin names it: `darwin-aarch64`, `darwin-x86_64`, `linux-aarch64`, `linux-x86_64` or `windows-x86_64`. | This machine's platform |
| `--format <text\|json>` | `text` prints one line with three fields, separated by spaces: the release tag, the asset name and the digest. `json` prints `platform`, `release_tag`, `asset` and `sha256`. | `text` |

### Examples

```bash
iltero evaluator pin --platform linux-x86_64
iltero evaluator pin --format json
```

The text output has this form:

```text
<release tag> <asset name> <sha256 digest>
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The pin was printed. |
| `2` | The pin names no such platform, or, without `--platform`, no release for this machine. The message lists the platforms the pin names. Nothing is printed on standard output. |
| `4` | `iltero-schemas` has no package metadata. Nothing is printed on standard output. |
| `9` | A file of `iltero-schemas` differs from its file list, or a field of the pin has an unexpected shape. Nothing is printed on standard output. |

## `iltero scanners install`

`scanners install` puts in the cache folder the pinned scanners that the CLI runs itself at one stage. `--change-type`
and `--stage` name the stage. Two stages run pinned scanners, when the tracked run requires them:

| Stage | Scanners installed | See |
| --- | --- | --- |
| The plan stage of `iac check` | Checkov and Trivy | [Scanner requirements](#scanner-requirements) |
| The plan stage of `image check`, for a build | Grype and Trivy | [Vulnerability scans in a build run](#vulnerability-scans-in-a-build-run) |

Both stages take the scanners only from the cache, and never install one. At every other stage the command installs
nothing, says so and exits `0` without using the cache folder. Run `scanners install` in a setup step of the job, before
the stage.

The scanner pin is the list of scanner releases that the installed `iltero-schemas` names. For each scanner the stage
needs that is not in the cache yet, the command downloads its release files and checks each file against the SHA-256
digest that the pin gives. It then installs the scanner in the cache. A scanner already in the cache is checked against
the pin and is not downloaded again. The command needs no token and never talks to Iltero Platform. It prints no
digest.

Every download uses HTTPS, and so does every redirect. The CLI sends no credential and no cookie. The proxy and
certificate variables in [Environment variables](#environment-variables) apply.

Checkov runs under the Python interpreter that runs the CLI, and its copy in the cache is for that interpreter only.
Run `scanners install` with the same installation of the CLI that runs `iac check`.

The cache folder is `ILTERO_CACHE_DIR`, or `~/.iltero/cache` (`%LOCALAPPDATA%\iltero\cache` on Windows). The CLI
creates it, readable only by you. When `ILTERO_CACHE_DIR` is set, the folder that holds it must already exist. The CLI
refuses a cache folder inside the git repository that holds the current folder. Outside a repository, any folder is
accepted. On macOS and Windows, this comparison ignores case. On Windows, the cache folder must be under the user
profile. Give `iac check` and `image check` the same `ILTERO_CACHE_DIR` as `scanners install`.

### Usage

```text
iltero scanners install --change-type <iac|image> --stage <stage> [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--change-type <iac\|image>` | Required. The change type of the run: `iac` for `iac check`, `image` for `image check`. Any other value exits `2`. | |
| `--stage <plan\|pre_deploy\|post_deploy\|post_verify\|runtime>` | Required. The stage the scanners are for. Any other value exits `2`. A stage the change type does not have exits `2`, with a message such as "A change of type image has no runtime stage." | |
| `--format <text\|json>` | `text` prints one line for each scanner, then the cache folder. `json` prints `cache_dir` and `scanners`, a list that gives the `tool` and `version` of each scanner. At a stage that runs no pinned scanner, `cache_dir` is `null` and `scanners` is empty. | `text` |

### Examples

```bash
iltero scanners install --change-type iac --stage plan
iltero scanners install --change-type image --stage plan
ILTERO_CACHE_DIR="$RUNNER_TEMP/iltero-cache" iltero scanners install --change-type iac --stage plan --format json
```

At the plan stage of `iac`, the text output has this form:

```text
The pinned checkov <version> is installed and matches the pin.
The pinned trivy <version> is installed and matches the pin.
Cache folder: <path>
```

At the plan stage of `image`, the first line names `grype` instead of `checkov`.

At a stage that runs no pinned scanner, the text output has this form:

```text
The CLI runs no pinned scanner at the pre-deploy stage of an IaC change. It installs nothing.
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Every scanner the stage needs is in the cache and matches the pin, or the stage runs no pinned scanner. |
| `2` | The CLI cannot use the cache folder: it is inside the git repository that holds the current folder, it is outside the user profile on Windows, or the folder that holds it does not exist. Also an invalid proxy or certificate variable, a missing `--change-type` or `--stage`, an unknown change type or stage, or a stage the change type does not have. A stage that runs no pinned scanner never uses the cache folder, so a cache folder problem does not stop it. |
| `4` | A download or the install failed, or the pin has no release for this machine, such as no Checkov for this Python version. |
| `7` | The CLI could not write to the cache. |
| `9` | A downloaded file, or a copy already in the cache, differs from the pin. Also a cache folder that is a link, or a folder in the cache that another user can change. The CLI never repairs or removes such a copy. Find out what changed it, remove it, and run the command again. |

## `iltero keys fetch`

`keys fetch` downloads the [signing keys file](#signing-keys-file) of the server the project is linked to, and writes it
to a path you choose. Commands that check signatures read the file from there. Run it before the apply, so the stages
that follow the apply need no download.

The command needs a linked project, and `ILTERO_API_URL` must name the server the project is linked to (exit `2`
otherwise). It sends no token. It writes exactly the bytes it received, to a new file that only you can read and write.
It never replaces a file, and a failed download or write leaves no file. A file that has expired is written too, with a
warning.

### Usage

```text
iltero keys fetch --file <path> [options]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--file <path>` | Where to write the file. Nothing may be there, its folder must exist, and no other user may be able to replace a file in that folder. In CI, the path must be outside the git repository that holds the current folder, and the one that holds the `--config` file. | Required |
| `--config <path>` | The project configuration file. | `.iltero/config.yml`, found from the current directory |
| `--format <text\|json>` | `text` for a person. `json` prints one JSON object on stdout. | `text` |

### Output

```text
Wrote the signing keys file to /secure/signing-keys.json.
  Downloaded from: https://iltero.example.com/v1
  Server: iltero.example.com
  Operator: Example Operations
  Issued at: 2026-12-01T09:00:00.000Z
  Expires at: 2027-06-01T09:00:00.000Z
  Digest: sha256:…
```

`Expires at` reads "no expiry date" when the file has none. The JSON object has the keys `path`, `downloaded_from`,
`server`, `operator`, `issued_at`, `expires_at` (`null` when the file has no expiry date), `digest` and `exit_code`.

### Examples

In a GitHub Actions job, download the file outside the repository and name it for the later steps:

```bash
iltero keys fetch --file "$RUNNER_TEMP/signing-keys.json"
echo "ILTERO_SIGNING_KEYS_FILE=$RUNNER_TEMP/signing-keys.json" >> "$GITHUB_ENV"
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The file was written. |
| `2` | The project is not linked, `ILTERO_API_URL` is unset or names another server than `platform.api_url`, `ILTERO_SIGNING_KEYS_FILE` is set but empty, or `--file` cannot be used: something is there already, its folder does not exist or can be changed by another user, or in CI it is inside the repository. Nothing was sent. |
| `4` | The answer is not a signing keys file the CLI accepts. Nothing was written. |
| `7` | The server could not be reached, was too busy, refused the request or publishes no signing keys file. Or the file could not be written, or stdout closed before the result was written. |

## `iltero run close`

`run close` closes a tracked run: a run that deploys the stack, a runtime check run, a build run or an image deploy run.
Iltero Platform answers with what was required of each unit of the run and never accepted. The command prints the run's
totals, then one line for each unit with its own counts:

- The unit's required assertions that never got an accepted result. An assertion required at two stages counts once
  for each stage where it has no accepted result.
- The unit's required documents of a stage, other than its record, of which Iltero Platform accepted no copy. These are
  the resource identities document after the deployment, the list of unresolved resources of a runtime check (the
  resources it found that belong to no unit), and the image index of a build pushed for several platforms.
- The unit's stages that accepted no record. The line ends "N stages with no record."

A run that never named a unit has one line, for "The whole run (it named no unit)". Then the command lists the
assertions, unit by unit, each with its version, stage, reason and the id of the result Iltero Platform stored. It lists
at most the first 1,000 assertions and says how many more there are. The reason is one of:

| Reason | Printed as | Meaning |
| --- | --- | --- |
| `stage_not_run` | the run never reached its stage | No job of that stage ran. |
| `results_not_evaluated` | every result accepted for it says it was not evaluated | The stage ran, and every result accepted for the assertion said it was not evaluated. |
| `scanner_not_run` | no result for it arrived | The stage ran, and its record holds no result of the assertion. |

Next, it lists every missing document, unit by unit. Each line is one sentence that names the document and its stage,
and says why Iltero Platform accepted no copy:

- "The image index of the plan stage was sent, and the server refused every copy." The pipeline sent the document, and
  Iltero Platform refused every copy. In `close.json`, the reason is `refused`.
- "The server kept no copy of the image index of the plan stage that it could tie to the unit." Iltero Platform kept
  no copy it could tie to the unit and the stage. This does not show that the pipeline sent nothing. In `close.json`,
  the reason is `not_received`.

Then it lists every stage that accepted no record, unit by unit, under "Stages the server accepted no record for:".
Under each stage, one line names each record or upload Iltero Platform refused, by its digest (its content's
fingerprint) and the reason code Iltero Platform gave. A line also names each record that Iltero Platform received but
could not check, with the reason: "its check did not finish" or "the run ended before its check". A stage with no such
line prints "No record of it arrived, or the unit never reached it." A stage a unit never reached is listed here, and
its assertions are listed in the list of assertions, with the reason `stage_not_run`.

In a run that holds units, some refusals and unchecked records name no unit. The command lists them once for each
stage, under "Uploads that named no unit:". They belong to every unit's gap at that stage. They do
not count as a stage gap of their own, so the run's total of stages counts only the units' stages.

If the run received more uploads than Iltero Platform accepts, the command prints one more sentence, after the stages.
It names the stage, the unit when there is one, and the time of that upload. It says the refusals listed may be
incomplete.

Iltero Platform may answer that the run is closed, but that it will not state what the run never received. The command
then prints one sentence: "Run `<id>` is closed. The server does not state what it never received for this
run." It lists nothing else, writes no `close.json`, and exits `7`. With `--format json`, it prints that answer as one
JSON object and still exits `7`.

Closing again gives the same answer.

With `--out`, the command keeps Iltero Platform's answer in `close.json`, as canonical JSON. Its `units` list gives each
unit once, with its `not_evaluated_count`, `missing_documents_count` and `stage_gaps_count`. The run's own
`not_evaluated_count` is its full total, and `not_evaluated` holds the listed assertions, each with its `unit`, `stage`
and `reason`. An assertion a unit owes at two stages is listed, and counted, once for each stage where it has no
accepted result. The other fields are:

| Field | Holds |
| --- | --- |
| `missing_documents` | Every missing document, with its `unit`, `stage`, `document` and `reason`. `document` is `resource_identities`, `image_index` or `unresolved_resources`. |
| `missing_documents_count` | How many missing documents there are. |
| `stage_gaps` | Every stage that accepted no record, with its `unit`, `stage` and three lists. A gap with a `null` unit holds the entries that named no unit. |
| `stage_gaps_count` | How many stage gaps there are, not counting a gap with a `null` unit in a run that holds units. |
| `type` | Always `runtime_check`. Only the answer for a runtime check run has this field. |
| `upload_budget_exceeded` | `null`, or the `stage`, the `unit` (`null` when none) and the `received_at` time of the upload that went over the limit. |

In a stage gap, `refused_records` and `refused_uploads` each hold entries with a `digest` and a `reason`. At the plan
stage of an IaC change, the `reason` of a refused record can also be one of the seven reasons listed under
[Scanner reports property](#scanner-reports-property).
The text output prints each refused record's digest and reason. For those seven reasons, and for
`policy_results_differ_from_the_server`, `evaluation_input_does_not_hold`, `assertion_not_in_the_served_bundle` and
`policy_evaluation_exceeded_the_server_budget`, it adds a sentence that says why the record was refused.
`records_not_checked` holds entries with a `digest` and a `reason` of `check_did_not_finish` or
`run_ended_before_check`.

The command refuses an answer in which a missing document has no `reason`, or a reason other than `refused` and
`not_received`, and any answer of the wrong shape (exit `4`). The command creates the `--out` folder before it asks
Iltero Platform to close the run, and prints the answer before it writes `close.json`.

With `--format json`, the command prints Iltero Platform's answer as one JSON object on stdout, with the same keys as
`close.json`, in place of the lines above. A command that stops before Iltero Platform answers prints nothing on
stdout, and its error is on stderr.

Iltero Platform may close a run on its own, so the command is optional. Run it to close the run at once, or to get the
list of what was required of each unit and never accepted. Run it once, from a job that runs after every other job of
the pipeline, and only when they all succeeded. The closing job must not run a check itself, or Iltero Platform refuses
to close the run (exit `7`). Two kinds of run are exceptions. An image build may close its run from the job that records
it. A [runtime check run](#close-a-runtime-check-run) may be closed from any job after the check, also when the check
failed. If Iltero Platform has already closed the run, the command returns the closed run's answer. A pipeline that
failed stays open, so its failed jobs can be re-run. Once the run has ended, re-run the pipeline from the plan job.

The command gets the job's identity token as `iac check` does in a tracked run. See [In a tracked
run](#in-a-tracked-run).

With `--environment` alone, the command closes the latest run of the job's pipeline run that deploys the project's stack
(`platform.stack_id`) to that environment. With `--runtime-check` as well, it closes the latest runtime check run of
that stack and environment instead. With `--application` alone, it closes the latest build run of the job's pipeline run
for that application. With `--application` and `--environment`, it closes the latest image deploy run of the job's
pipeline run for that application and environment. It reads the project configuration named by `--config`, or found from
the current directory. A project that is not linked to Iltero Platform is refused (exit `2`).

### Close a runtime check run

After [`iac runtime check`](#iltero-iac-runtime-check), run `run close --runtime-check --environment <name>` from a later
job. Close the run after a failed check too. Do not close it while the output of the check says that a record has no
answer, because a record not yet checked when the run closes is not accepted.

The answer covers the `runtime` stage only. The command refuses an answer that does not say the closed run is a runtime
check run (exit `9`), or that lists another stage (exit `4`).

### Usage

```text
iltero run close --environment <name> [--config <path>] [--out <path>] [--format <text|json>]
iltero run close --runtime-check --environment <name> [--config <path>] [--out <path>] [--format <text|json>]
iltero run close --application <key> [--config <path>] [--out <path>] [--format <text|json>]
iltero run close --application <key> --environment <name> [--config <path>] [--out <path>] [--format <text|json>]
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `--environment <name>` | The environment that a run of the stack or an image deploy run deploys to, or that a runtime check read. | At least one of `--environment` and `--application` is required (exit `2`) |
| `--application <key>` | The application a build run or an image deploy run is about. | |
| `--runtime-check` | Close the run of `iac runtime check` for the stack in `--environment`. Requires `--environment`, and refuses `--application` (exit `2`). | off |
| `--config <path>` | The project configuration file. Its `platform.stack_id` names the stack. | `.iltero/config.yml`, found from the current directory |
| `--out <path>` | Keep Iltero Platform's answer in this directory, as `close.json`. | |
| `--format <text\|json>` | `text` for a person. `json` prints Iltero Platform's answer as one JSON object. | `text` |

Give `id-token: write` only to the jobs that run `iltero`, never to lint, test or other third-party jobs: any job
of the pipeline run that can get an identity token and runs no check can close the run.

### Examples

```bash
iltero run close --environment production --out ./assurance
iltero run close --runtime-check --environment production
iltero run close --application api
iltero run close --application api --environment production
iltero run close --environment production --format json > close-answer.json
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The run is closed. What was required of each unit and never accepted, and each stage that accepted no record, is counted and listed. |
| `2` | No project configuration, or one with no `platform` section, neither `--environment` nor `--application`, `--runtime-check` without `--environment` or with `--application`, a value Iltero Platform cannot accept, no identity token, `ILTERO_API_URL` unset, or `ILTERO_API_URL` naming another server than `platform.api_url`. Nothing was sent. |
| `4` | Iltero Platform could not read the request, or its answer is malformed. |
| `7` | `--out` could not be created or is reached through a link, and nothing was sent. Or Iltero Platform or the CI system's token service refused the request, could not be reached, or stayed busy. Or the run is closed and Iltero Platform will not state what it never received for it. |
| `9` | Iltero Platform closed another run than the one asked for, such as a run of another stack, environment or application, or a runtime check run when `--runtime-check` was not given. Or `--runtime-check` was given, and the answer does not say that the closed run is a runtime check run. |

## Configuration file

Each project keeps its settings in `.iltero/config.yml` in its own folder. That folder is the repository's root, or
the stack's folder when the repository holds several stacks. `iltero init` writes the file. The CLI reads it strictly
and refuses an invalid file (exit `2`).

```yaml
version: 1
iac_tool: terraform
assertions:
  paths: [./assertions]
  include_starter_assertions: false
  custom_policies: []
  scanner_check_mapping: null
  iac_scanner_requirements: []
  image_scanner_requirements: []
  local_exceptions: null
  values_known_after_deployment: postpone
redaction:
  additional_paths: []
  exempt_paths: []
environments:
  production: {git_ref: {type: branch, name: main}}
  release: {git_ref: {type: tag, name: v1}}
  preview: {git_ref: {type: pattern, name: "feature/.*"}}
stages:
  out_of_scope: [post_verify]
platform:
  api_url: https://iltero.example.com
  organization_id: 3f1c9a2e-7b4d-4e58-9c21-0a6d5e8b7f43
  stack_id: 8d2b6c4a-1e9f-4a73-b5c0-6e7f2d3a9b18
```

| Key | Description |
| --- | --- |
| `version` | The file format version. Must be `1`. |
| `iac_tool` | Only in a project that checks IaC changes: the infrastructure-as-code tool whose files its IaC checks read. Only `terraform` is accepted. `iltero init --iac-tool` writes it. A project that checks only images leaves it out. `iac check` refuses a project whose configuration file names none (exit `2`). Without a configuration file, `iac check` reads `terraform`. |
| `assertions.paths` | Directories of assertion files. Overridden by `--assertions`. May be empty when `include_starter_assertions` is `true` or `platform` is set. |
| `assertions.include_starter_assertions` | `true` adds the starter assertions shipped with `iltero-schemas` to every local run, such as a pull-request preview. The set covers AWS RDS, S3, EC2 security groups, IAM, CloudTrail and Config, the pre-deploy approval, the review of a change's commits, the job that applies the change, drift after the apply, and image releases (`ILT.IMAGE.*`), which `iac check` leaves out and `image check` evaluates. A project that copies a starter file into its own paths is refused (exit `5`). A plan stage with no paths, no starter assertions and no custom policy exits `2`. |
| `assertions.custom_policies` | Directories of hand-written Rego policy, each with a `manifest.yaml`. Overridden by `--custom-policy`. |
| `assertions.scanner_check_mapping` | The project's own scanner check mapping, a document that says which checks of which scanner decide which of the project's own assertions, at which stage. Overridden by `--scanner-check-mapping`. See [Scanner reports](#scanner-reports). |
| `assertions.iac_scanner_requirements` | The groups of scanners every plan stage requires, one scanner of each group, as `- any_of: [checkov, trivy]`. A group of one requires that scanner. The CLI refuses the same group listed twice, in any order, or a group that names a scanner twice (exit `2`). A group whose scanners gave no usable report leaves a gap. `--require-scanner` adds to it. See [Scanner requirements](#scanner-requirements). |
| `assertions.image_scanner_requirements` | The groups of image scanners a local `image check` of a build and an `image scan` require, one scanner of each group, as `- any_of: [grype, trivy]`. The names are `grype` and `trivy`. A scanner may be in several groups. The CLI refuses the same group listed twice, in any order, or a group that names a scanner twice (exit `2`). `iltero init` writes `[]`. A build run ignores this key. See [Vulnerability scans in a local run](#vulnerability-scans-in-a-local-run). |
| `assertions.local_exceptions` | The project's own exceptions file, or `null`. Overridden by `--local-exceptions`. See [The project's own exceptions](#the-projects-own-exceptions). |
| `assertions.values_known_after_deployment` | What the plan stage does with a check that reads a value known only after the deployment: `postpone` it until post-verify, or `block` on it. `iltero init` writes `postpone`. See [Values known after the deployment](#values-known-after-the-deployment). |
| `redaction.additional_paths` | Additional values to hide. For a resource, a path is read from its attributes, such as `tags.owner` or `ingress[*].cidr_blocks`. It is also read from the `identity` of the resource's `import` block. The `id` of an `import` block stays visible. For a kept scanner report, a path is read from the report's root, such as `results.failed_checks[*].check_name`, or from each item of a report that is a list. See [Scanner reports](#scanner-reports). |
| `redaction.exempt_paths` | Attributes to keep visible. Each entry has a `path` and a `reason`. A path is read as for `additional_paths`. An exempt path never lets through a value the plan marks as sensitive. In a tracked run, every stage refuses a list that is not empty (exit `2`). |
| `environments.<name>.git_ref` | The rule that selects the environment. See [Environment rules](#environment-rules). |
| `stages.out_of_scope` | Stages the project's records leave out on purpose. See [Stages](#stages). |
| `platform.api_url` | The Iltero Platform the project is linked to. Must start with `https://`. A command that talks to Iltero Platform refuses to run when `ILTERO_API_URL` names another server (exit `2`). |
| `platform.organization_id` | The Iltero Platform organization, as a UUID. |
| `platform.stack_id` | The project's stack in Iltero Platform, as a UUID. Each tracked run is for this stack. |

Iltero Platform is Iltero's server, hosted by Iltero or by you. `iltero config show` prints whether a project is linked
to it.

The CLI enforces these rules:

- Every section except `platform` is required. A `platform` section needs all three of its keys. Unknown keys,
  duplicate keys, and YAML anchors and aliases are refused.
- The file is at most 256 KiB.
- A path is relative to the project, uses `/` and stays inside the project. Absolute paths, `~`, `..` and backslashes
  are refused.
- An environment name holds only lowercase letters, digits, `_` and `-`, starts with a letter or a digit, and is at
  most 50 characters. The CLI does not change its case, so `Prod` is refused. The same rule applies to `--environment`
  on `init`, `iac check`, `iac runtime check`, `image check` and `run close` (exit `2` otherwise).

The CLI always hides sensitive values before it checks or stores anything. There is no option to turn redaction off.
The `redaction` keys add to the hidden values or keep a value visible with a stated reason.

Redaction hides values, never object keys. So the CLI refuses an input that has an object key shaped like a
credential, such as a key that holds an access key or a `NAME=value` assignment (exit `5`). This covers every input
the CLI redacts, including the plan and each scanner report. The message names the input and the object that holds
the key, for example "the plan: an object key at tags is shaped like a credential, and no marker can stand for a key.
Remove it, then run the stage again".

A record uses one redaction policy for all its stages. The plan stage keeps the policy itself as
`units/<unit>/plan/redaction-policy.json`, and the record lists it among its evidence. Its digest is the policy digest
every stage names. `car.json` also writes the policy out in full, in `redaction_policy`: its `id`, its `version`, its
`additional_paths`, and its `exempt_paths`, each with its reason. Each list is sorted and names each path once. A later
stage refuses a policy that differs from the plan stage's (exit `5`). In `car.json`, each
file that redaction touched names the policy as `redaction_policy: {id, version, digest}`. These files include the
evaluation inputs, the redacted plan and the refusal notes. The field is `null` for a file that redaction did not touch.

### Stages

A change passes through up to four stages:

| Stage | When |
| --- | --- |
| `plan` | Before the apply, against the plan |
| `pre_deploy` | The approval step just before the apply |
| `post_deploy` | After the apply |
| `post_verify` | After the post-deploy stage, against two readings of the deployed resources |

[`iac runtime check`](#iltero-iac-runtime-check) has one stage of its own, `runtime`. It is not a stage of a change, and
`out_of_scope` does not affect it.

A record has every expected stage when every stage in its scope has run. `car.json` says so in
`all_expected_stages_reported`. A project expects all four stages unless `out_of_scope` lists `post_verify`, the only
stage a project can leave out. A project whose pipeline does not read the deployed resources back lists it.
`iltero init` lists `post_verify` unless given `--expect-post-verify`. `out_of_scope: []` expects all four stages.
Every command that reads the configuration file refuses any other entry, such as `pre_deploy` (exit `2`).

- In a tracked run, the run sets which stages are in scope. `iac check` refuses a project that leaves out a stage the
  run expects (exit `2`). See [In a tracked run](#in-a-tracked-run).
- In a local run, the record always leaves `pre_deploy` out of scope with the reason `needs_the_server`.
- Each stage refuses a project that has assertions for a stage `out_of_scope` lists (exit `2`). A project that leaves
  `post_verify` out cannot run that stage.
- In a local run, the plan stage prints a note when the project has assertions or hand-written policies of its own for
  `pre_deploy`. The note says that they run only in a tracked run, and that this run leaves `pre_deploy` out of scope.
  The assertions Iltero ships do not cause the note.
- In a tracked run, when the run leaves out a stage the project has assertions for, the plan stage prints a note that
  the assertions for that stage are not evaluated in this run.
- The first stage of a run fixes the scope. A later stage refuses a project whose scope changed (exit `5`).
- The record names this file and its digest. Git on Windows may convert line endings and change the digest. Add
  `.iltero/** text eol=lf` to `.gitattributes` to prevent this.
- A record with every expected stage does not mean the assertions passed or that anyone approved the change.

### Environment rules

Each environment names one `git_ref` rule:

| `type` | Matches |
| --- | --- |
| `branch` | Exactly that branch (`refs/heads/NAME`) |
| `tag` | Exactly that tag (`refs/tags/NAME`) |
| `pattern` | A branch or tag whose whole name matches the pattern |

A pattern is a regular expression of at most 256 characters. It may use plain characters, character classes such as
`[a-z]`, `.`, `*`, `+`, `?`, `|`, and groups `(...)` or `(?:...)`. Counted repetition, backreferences and other
`(?...)` forms are refused. Matching is time-limited, and a timeout is an error.

A project has at most 64 environments. The rules of several environments may match the same ref, so one branch can
deploy to several environments, for example `main` to `staging` and then to `production`. A ref that exactly one rule
matches selects that environment. When several rules match, the CLI does not choose one. `environment detect` exits
`2` and lists the matching environments. `iac check` exits `2` unless you name the environment with `--environment`.
A bare name given to `environment detect --current-git-ref` matches both a `branch` and a `tag` rule of that name, so
two such rules are several matches for it.

### File discovery

Without `--config`, the CLI searches the current directory and each parent for `.iltero/config.yml`. The search stops
at the repository root, the home directory, the filesystem root or a filesystem boundary. `--config` must name a path
ending in `.iltero/config.yml`.

A project is one stack. A repository can hold several projects, each in its own folder with its own
`.iltero/config.yml`:

```text
infra/payments/.iltero/config.yml
infra/network/.iltero/config.yml
```

Run each check in its stack's folder, or name the stack's file with `--config`.

A check attributes its record to the commit of the nearest git repository that holds the project folder. When the folder
is in no git repository, the repository has no commit, or the commit does not hold the project folder, the check exits
`8`. A repository in a folder every user may write to is refused (exit `2`). The record names the project's folder by
its path from the repository's root, as `subject.project_directory`. The value is `infra/payments` in the example above,
or `.` for a project at the repository's root.

The record also names git's tree of the project folder at the record's commit, as `subject.project_tree`. Two records of
the same repository and project folder that name the same tree come from commits whose project files are the same, even
when other folders of the repository changed. For a project at the repository's root, the tree is the whole
repository's. The tree covers only the files committed in the project folder. It says nothing about the files on disk
when the check ran, uncommitted or ignored files, files outside the folder, variables, state or tool versions, and it
does not make two changes the same. A submodule inside the folder is covered only by the commit it points at. A project
folder that the commit does not hold as a folder, such as a submodule that is not checked out, is refused (exit `8`). A
project inside a checked-out submodule is attributed to the submodule's own repository.

A check refuses a project that sits inside another project's folder, with "A project cannot hold another one, so give
each project its own folder." (exit `2`). It also refuses a unit whose `working_directory` is in another project's
folder (exit `2`). A later stage refuses a record whose `subject.project_directory` is not the folder it runs in (exit
`9`).

Each path in the configuration file must be one a record can name. No part of it is made only of dots and spaces, and no
part holds a character that looks like a separator or a colon. The CLI refuses any other path (exit `2`).

On Linux and macOS, a file found outside any repository is refused (exit `2`) when another user owns it or its
`.iltero` directory, when every user can write to either, or when every user can write to a project directory that is
not sticky. A file owned by root, or writable by your group, is accepted. To use a refused file, move the project into
a repository or pass `--config`.

## Signing keys file

Iltero Platform signs the assertions it serves, the statement of a run, its run lists and its audit packages. A signing
keys file lists the public keys one server signs with. It names the server, the server's operator, when the file was
issued and when it expires. The CLI holds no keys of its own, so it needs this file to check a signature.

### Get and give the file

In a linked project, download the file with [`keys fetch`](#iltero-keys-fetch). Without a linked project, get it from
the server's operator, or save it unchanged from the server's address `/v1/signing/keys`, for example with
`curl --fail -o /secure/signing-keys.json https://iltero.example.com/v1/signing/keys`.

Give the file with `ILTERO_SIGNING_KEYS_FILE`, or with `--signing-keys-file` on the commands that have it. The option
takes precedence over the variable. `iac check`, `iac runtime check` and `image check` read only the variable.

The following table lists the commands that use the file:

| Command | When no file is given | When the file has expired |
| --- | --- | --- |
| `iac check` and `image check` in a tracked run | Download it for this stage only | Refuse it at the plan and pre-deploy stages (exit `5`). Print a warning and go on at the post-deploy and post-verify stages. |
| `iac runtime check` | Download it for this command only | Refuse it (exit `5`) |
| `image statement` | Download it for this command only | Refuse it (exit `5`) |
| `image admission check` | Stop (exit `2`) | Refuse it (exit `5`) |
| `audit package`, `audit runs`, and `storage fetch` with `--package` | Stop (exit `2`) | Go on, and say so |
| `record verify`, `record report`, `record scope` and `record replay` | Go on. A record of a tracked run cannot be verified (exit `9`). | Go on, and say so |

A check in a local run needs no file and never reads one. When a file is given, the CLI uses it and downloads
nothing, even when it refuses the file.

### Where to keep the file

Keep the file outside the repository, and apart from records, run folders and audit packages. The CLI refuses a file:

- inside the git repository that holds the current folder, or the one that holds the `--config` file, in CI, in a
  tracked run and with `image statement` (exit `2`)
- inside a record's folder, `--cited-files` or `--out` (exit `2`)
- in the same folder as a record, run statement, run list, audit package, manifest or expectations file the command
  reads (exit `2`)
- that is missing, is a link, cannot be read, or is not a signing keys file (exit `5`)
- that another user could replace, because of who owns the file or its folder, or who can write to them (exit `5`)

### When the file does not list a key

When a document names a key the file does not list, its signature is not checked and the command does not accept the
document. The commands exit `9`, and `image admission check` exits `1`. The file may be another server's or an earlier
issue, or the document may not be the server's. Get the current file from the server's operator.

### When a key is revoked

A revoked key is one the server's operator has withdrawn. A signature it made is not accepted, and the command says
that the key is revoked. Do not rely on the document it signed, and ask the server's operator what to do.

A file issued before a key was revoked still lists that key as one that may sign. Get the server's current file before
you rely on a check.

When a downloaded file has expired, the message gives its address. Ask the server's operator to publish a current file.

### Check the file's digest

A downloaded file is only as trustworthy as the server and the address it came from. To check it independently, ask the
server's operator for the file's digest, compare the two, and give the file by its path. `keys fetch` prints the digest.
It is the SHA-256 digest of the file's exact bytes, which you can also compute yourself:

```bash
shasum -a 256 /secure/signing-keys.json
```

On Windows, in PowerShell:

```powershell
(Get-FileHash -Algorithm SHA256 C:\secure\signing-keys.json).Hash
```

The CLI prints the digest as `sha256:` and 64 characters. Compare the characters after `sha256:`. Upper and lower case
do not matter.

When the digests differ, first check that the file was not changed when it was copied. A lost final newline changes the
digest.

## Environment variables

| Variable | Description |
| --- | --- |
| `ILTERO_SCRATCH_DIR` | The scratch directory. Default `~/.iltero/scratch`, or `%LOCALAPPDATA%\iltero\scratch` on Windows. `--scratch-dir` takes precedence. |
| `ILTERO_OPA_PATH` | An evaluator to use instead of the bundled one. Accepted only if its digest matches the pin. See [Installation](01-installation.md#supply-your-own-evaluator). |
| `ILTERO_CACHE_DIR` | The cache folder that holds the pinned scanners. Default `~/.iltero/cache`, or `%LOCALAPPDATA%\iltero\cache` on Windows. A folder inside the git repository that holds the current folder is refused (exit `2`), and on Windows one outside the user profile. A cache folder that is a link is refused (exit `9`). See [`iltero scanners install`](#iltero-scanners-install). |
| `ILTERO_REFUSE_UNTRUSTED_PROGRAMS` | Set to `1` to refuse untrusted programs outside CI, as the CLI always does in CI. See [`iltero doctor`](#iltero-doctor). |
| `ILTERO_API_URL` | The Iltero Platform API, including its version path, for example `https://api.iltero.com/v1`. Must use HTTPS. `iac check` and `image check` warn when it is set and the project is not linked. |
| `ILTERO_ID_TOKEN` | The job's identity token, on a CI system the CLI cannot ask for one. Refused when the job can ask its CI system. `iac runtime check` accepts it only in a run of one unit. |
| `ILTERO_SIGNING_KEYS_FILE` | The path of the server's [signing keys file](#signing-keys-file). `--signing-keys-file` takes precedence. When it is set but empty, `iac check` and `image check` in a tracked run, `iac runtime check`, `image statement` and `keys fetch` stop (exit `2`). |
| `HTTPS_PROXY`, `NO_PROXY` | The proxy for Iltero Platform, for the downloads of `scanners install` and for the vulnerability databases of a build run, and the hosts reached without it. Lowercase names work too. Only `http://` and `https://` proxies are accepted. |
| `HTTP_PROXY` | The proxy for plain HTTP requests. The CLI makes none itself. In a build run, it passes the proxy to Trivy, which downloads its own vulnerability databases. The lowercase name works too. Only `http://` and `https://` proxies are accepted. |
| `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` | A file of trusted certificate authorities that replaces the default ones. If both are set, they must name the same file. In a build run, the CLI also passes the file to Trivy for its database downloads. |
| `SSL_CERT_DIR` | A folder of trusted certificate authorities, in the form OpenSSL reads. It replaces the default ones, alone or together with `SSL_CERT_FILE` or `REQUESTS_CA_BUNDLE`. Root or you must own the folder, and every user must not be able to write to it. A link to the folder, such as `/etc/ssl/certs` on some Linux systems, is followed when root or you own the link. Any other value is refused (exit `2`). In a build run, the CLI also passes the folder to Trivy for its database downloads. |
| `TF_DATA_DIR` | Terraform's data directory, where [`state check`](#iltero-state-check) reads the backend record. Default `.terraform` in the unit's working directory. |
| `ILTERO_DEBUG` | Same as `--debug`. |
| `ILTERO_NO_COLOR` | Same as `--no-color`. |
| `LOCALAPPDATA` | Windows only. Must be an absolute path on a local disk. A relative path, a network (UNC) path, or a path starting with `\\?\` is refused (exit `2`). |

An empty variable counts as unset, except where the table says otherwise. The CLI reads no `.env` file. It reads each
`ILTERO_*` variable only by its exact upper-case name. On Windows, names are read without regard to case, as Windows
itself does.

No option takes a token. On GitHub Actions the CLI asks the runner for the job's identity token itself, through
`ACTIONS_ID_TOKEN_REQUEST_URL` and `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, which the runner sets for a job with
`id-token: write`. The CLI hides the value of each of these variables, and of `ILTERO_ID_TOKEN`, in its logs, and
never prints or writes it.

The CLI keeps its scratch directory under `~/.iltero/` (`%LOCALAPPDATA%\iltero\` on Windows), readable only
by you. It refuses a scratch directory inside the working tree unless you pass `--allow-scratch-in-working-tree`.

## Exit codes

Every command uses one table, so a pipeline can act on the exit code alone. `environment detect`, `record scope`
and `doctor` have their own codes, listed with each command. `environment detect` and `record scope` answer a
question with `0` or `3`. For them, `3` means no rule matched or the stage is out of scope, not an undecided result.

| Code | Name | Meaning |
| --- | --- | --- |
| `0` | OK | Every required check passed, did not apply or was allowed to stay open, or an exception of the run covers every failed check in full. |
| `1` | Assertion failed | At least one check failed that no exception of the run covers in full. |
| `2` | Usage error | A bad option, an invalid configuration, or an option given at a stage that does not take it. Nothing ran. |
| `3` | Indeterminate | A check could not be decided, for example because a value was hidden or known only after the apply. |
| `4` | Evaluator error | The evaluator or a pinned scanner could not run or failed. Also a CLI that is too old for the run, a malformed answer from Iltero Platform, and an unexpected internal error. |
| `5` | Invalid input | An input file cannot be parsed, is over a size limit, or is a link. Also a signing keys file that is refused, or has expired where a current one is required. Also a request that the CLI or Iltero Platform refuses as too large. |
| `6` | Coverage gap | A stage did not run every required check, for example with no evaluator, or it was required to evaluate no assertion. An assertion that found no resource in scope is not a gap of this kind. |
| `7` | Record not saved | The CLI could not write a file it needed, a file it must create already exists, stdout closed before the CLI wrote its result, or Iltero Platform refused a request for a reason other than its size or could not be reached. |
| `8` | Source not identified | No commit or environment for the record, a CI job's event or `origin` remote the CLI cannot read or name, no repository in a tracked run, or no plan-stage record to attach an apply to. |
| `9` | Integrity failed | A digest or trust check failed. |
| `10` | Replay mismatch | Evaluating a record's assertions again did not give the recorded result. |

An interrupt (Ctrl-C) exits `130`. That code is never recorded.

When the CLI refuses a document that does not meet the shared contract, such as a record, an evaluation input or an
answer of Iltero Platform, the message names up to ten problems. Each one says where it is in the document. The message
then says how many more problems there are. With more than 50 problems, it gives only their number. The message never
repeats a value from the document.

A place shows only words the contract itself uses, such as a field name or a fixed value like a stage name. Any other
part of a place, such as a map key the document chose, shows as `?`, as in `stages.?`. For a key the contract does not
know, the message names the part that holds the key, never the key itself. The whole document is called `input`.

The project's own files, `.iltero/config.yml` and the units file, get the same message with one difference. A key made
only of letters, digits, `_` and `-`, up to 64 characters, shows as written. This includes a key the file does not
take, so a typo is easy to find, as in `itmes: Extra inputs are not permitted`. Any other key shows as `?`.

When a run finds several results, it exits with the code that comes first in this precedence order, not the
numerically highest:

```text
2 > 5 > 9 > 10 > 7 > 8 > 6 > 4 > 3 > 1 > 0
```

Codes `4` to `10` can never become `0`. No option, environment variable or configuration key can change them. An
unexpected error never exits `0`, `1` or `3`.

Two options soften a result. At the plan stage of a local run, `iac check --advisory` turns `1` and `3` into
`0`.
`image check --advisory` does the same at a build's plan stage. At the post-verify stage, `--no-fail-on-difference`
turns `1` into `0` when only the drift check failed. No environment variable or configuration key does the same, and
post-deploy and post-verify refuse `--advisory`.

For `assertions`, `evidence collect`, `identity extract` and `init`, exit `0` means the command did what was
asked. It never means a rule held.
