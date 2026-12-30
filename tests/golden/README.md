# Golden outputs

What the CLI produces for the real fixtures under `tests/fixtures/`, kept
byte for byte so a change in output is a deliberate, reviewed change.

| File | Produced by |
| --- | --- |
| `iac/terraform/<plan>.observation.json` | `assurance.iac.adapters.terraform.plan.load_plan` on `fixtures/iac/terraform/<plan>.json`, then `iltero_schemas.redaction.common.apply.redact` of the facts with the built-in policy |
| `iac/terraform/<plan>.redaction.json` | the redaction report of the facts |
| `iac/terraform/<plan>.artifact.json` | the raw plan redacted the way the artifact writer stores it |
| `iac/terraform/<plan>.artifact-redaction.json` | the redaction report of the artifact |
| `iac/contexts/<plan>/index.json` | the plan's table of contents (`assurance.iac.context.plan.index_plan`): every managed resource, which of them are subjects, which are removed by the plan, which were left out of the table and why, and the digest of the redacted facts |
| `iac/contexts/<plan>/<ASSERTION_ID>/<subject>.json` | one evaluation input per starter plan-stage assertion and matching subject (`assurance.context.builder.plan_contexts`) with its `input_digest`, under fixed run values (`refresh.py` names them) |

`<plan>` is each of `plan-create`, `plan-move`, `plan-shapes` and `plan-shapes-targeted`; `refresh.py` lists them.

Regenerate with `python -m tests.golden.iac.refresh` after a deliberate change and review the diff.
