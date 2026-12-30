"""Why the server refused what a stage sent, in words a user reads. Some refusals stop an upload as an integrity
failure (exit 9). Others stop it without blaming what was sent (exit 7)."""

from __future__ import annotations

from typing import Final

from iltero_schemas.models.common.scanner_results_refusals import (
    KEPT_FILE_DIFFERS_FROM_THE_RECORD,
    KEPT_FILE_HOLDS_A_HIDDEN_VALUE,
    KEPT_FILE_MISSING_OR_UNREADABLE,
    NO_KEPT_FILES_FOR_SCANNER_RESULTS,
    SCANNER_RESULTS_DIFFER_FROM_THE_SERVER,
    SERVED_EXCEPTIONS_DIFFER_FROM_THE_SERVER,
    SERVER_COULD_NOT_CHECK_KEPT_FILES,
)

from iltero.cloud.models.ingest import (
    ADDRESS_NOT_IN_REPORTED_PLAN_ADDRESSES,
    APPLIED_PLAN_NOT_NAMED,
    APPROVALS_DIFFER,
    ASSERTION_NOT_IN_SERVED_BUNDLE,
    ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER,
    BUILD_DIFFERS,
    DEPLOYMENT_DIFFERS,
    EVALUATION_INPUT_DOES_NOT_HOLD,
    FILES_NOT_SENT_WITH_RECORD,
    IMAGE_DIFFERS,
    PLAN_DIFFERS,
    PLAN_STAGE_DIFFERS,
    PLAN_STAGE_MISSING,
    PLAN_STAGE_NOT_FROM_THIS_TOKEN,
    POLICY_EVALUATION_OVER_BUDGET,
    POLICY_RESULTS_DIFFER,
    POST_DEPLOY_STAGE_DIFFERS,
    PRE_DEPLOY_RECORD_MISSING,
    PRE_DEPLOY_STAGE_DIFFERS,
    REPLY_NOT_FROM_SERVER,
    RESOURCE_CATEGORIES_DIFFER,
    SCAN_SETTINGS_DIFFER,
    SCANNER_PIN_CHANGED_SINCE_RUN_OPENED,
    SCANNER_RESULT_NOT_REQUIRED_MISCOUNTED,
    SCANNER_RUNS_DIFFER_FROM_PIN,
    SERVED_EXCEPTIONS_DIFFER,
    SERVED_EXCEPTIONS_NOT_SERVED,
    STATUS_DIFFERS,
)

# The refusals that say what was sent does not match what the run holds, each with why, in the words a user reads.
INTEGRITY_REFUSALS: Final[dict[str, str]] = {
    PLAN_DIFFERS: "The plan in the record is not the one set for this unit in this run.",
    PLAN_STAGE_DIFFERS: (
        "The record's change or plan stage is not the one the server accepted for this pipeline attempt. Give this "
        "stage the --out folder that the plan stage of the most recent attempt wrote."
    ),
    PLAN_STAGE_MISSING: "The server has accepted no plan-stage record for this unit.",
    PLAN_STAGE_NOT_FROM_THIS_TOKEN: (
        "The record's reference time is not the time at which the server issued the run token that sent the record."
    ),
    IMAGE_DIFFERS: "The image in the record is not the one set for this unit in this run.",
    PRE_DEPLOY_RECORD_MISSING: (
        "The server has accepted no pre-deploy record for this unit. The run expects one before the stages that "
        "follow it."
    ),
    PRE_DEPLOY_STAGE_DIFFERS: (
        "The record's pre-deploy stage is not the one the server kept. Give this stage the --out folder that the "
        "most recent pre-deploy stage of this run wrote."
    ),
    POST_DEPLOY_STAGE_DIFFERS: (
        "The record's post-deploy stage is not the one the server kept. Give this stage the --out folder that the "
        "most recent post-deploy stage of this run wrote."
    ),
    EVALUATION_INPUT_DOES_NOT_HOLD: (
        "The server could not rebuild an evaluation input from what it sent this run, or its digest differs from "
        "the one in the record."
    ),
    POLICY_RESULTS_DIFFER: (
        "The server evaluated one of the record's assertions again and got a different result from the one the "
        "record states."
    ),
    ASSERTION_NOT_IN_SERVED_BUNDLE: (
        "The record names an assertion that is not in the assertion bundle the server sent this run."
    ),
    DEPLOYMENT_DIFFERS: "The record names a different deployment from the one in the unit's post-deploy record.",
    APPROVALS_DIFFER: "The approvals in the record differ from the ones the server sent for this unit and stage.",
    BUILD_DIFFERS: (
        "The record names a different build from the one the server accepted for this unit, or names a build "
        "although the server accepted none."
    ),
    SCAN_SETTINGS_DIFFER: (
        "The record's scan settings differ from the run's in scanner groups, vulnerability database age limit, "
        "databases or scanner pin."
    ),
    SERVED_EXCEPTIONS_NOT_SERVED: (
        "A stage of the record names a different copy of the exceptions from the one the server sent this run."
    ),
    SERVED_EXCEPTIONS_DIFFER: (
        "The record says exceptions cover failed checks that the server's exceptions do not cover."
    ),
    ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER: (
        "A stage of the record lists different assertions as outside its activity from the run's settings."
    ),
    STATUS_DIFFERS: "A check result in the record states a different status from the server's reply for this unit.",
    APPLIED_PLAN_NOT_NAMED: "The unit's resource identities document does not name the plan that was applied.",
    ADDRESS_NOT_IN_REPORTED_PLAN_ADDRESSES: (
        "The unit's resource identities document names a resource that is not in the list of addresses the "
        "pre-deploy job reported for its plan."
    ),
    FILES_NOT_SENT_WITH_RECORD: (
        "A stage of the record lists files that must be sent with it, and the request carried none."
    ),
    REPLY_NOT_FROM_SERVER: "The record holds a reply that does not match the one the server sent for this run.",
    NO_KEPT_FILES_FOR_SCANNER_RESULTS: "The record states scanner results but lists no kept files.",
    KEPT_FILE_HOLDS_A_HIDDEN_VALUE: "A kept file holds a value that the redaction policy says must be hidden.",
    KEPT_FILE_DIFFERS_FROM_THE_RECORD: "A file sent with the record does not match it.",
    KEPT_FILE_MISSING_OR_UNREADABLE: "A kept file was not sent, was over its size limit, or could not be read.",
    SCANNER_RESULTS_DIFFER_FROM_THE_SERVER: (
        "The record's scanner results differ from the ones the server works out from the kept files."
    ),
    SCANNER_RESULT_NOT_REQUIRED_MISCOUNTED: (
        "The record's count of checks that needed no scanner result differs from the server's."
    ),
    SERVED_EXCEPTIONS_DIFFER_FROM_THE_SERVER: (
        "The exceptions the kept files hold differ from the ones the server sent."
    ),
    SCANNER_RUNS_DIFFER_FROM_PIN: (
        "A stage names no scanner pin or the wrong one, or ran a scanner that differs from the pin. The release, "
        "platform, program, configuration or network can differ."
    ),
}

# The refusals that stop an upload without blaming what was sent (exit 7). Each has why, in the words a user reads,
# and what to do, which is empty when there is nothing to do.
NOT_STORED_REFUSALS: Final[dict[str, tuple[str, str]]] = {
    POLICY_EVALUATION_OVER_BUDGET: (
        "The server could not finish evaluating the record's assertions again.",
        "Run the job again once. If the answer is the same, make the stage's assertions lighter to evaluate.",
    ),
    RESOURCE_CATEGORIES_DIFFER: (
        "This release of the CLI and the server have different lists of resource categories.",
        "Install the CLI release that matches the server, and start the run again.",
    ),
    SCANNER_PIN_CHANGED_SINCE_RUN_OPENED: (
        "The scanner pin changed after the run opened, so the server no longer accepts the run's pin.",
        "Start the run again.",
    ),
    SERVER_COULD_NOT_CHECK_KEPT_FILES: (
        "The server could not check the kept files.",
        "Run the job again later.",
    ),
}
