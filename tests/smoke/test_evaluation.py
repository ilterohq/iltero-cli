"""Bundle build and evaluation against the real pinned binary: sandbox, allowlist, reproducibility, vectors."""

from __future__ import annotations

import hashlib
import json
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.opa import EvaluatorFailure, PolicyAnswer
from iltero_schemas.vectors import VECTORS

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.bundle.build import BUNDLE_DIR, EvaluatorBundle, build_local_bundle
from iltero.assurance.bundle.manifest import LOCAL_REVISION, Manifest, parse
from iltero.assurance.evaluation.compile import CompiledSet, compile_all
from iltero.assurance.evaluation.evaluator import Answer, OpaAssertionEvaluator, Sandbox
from iltero.assurance.evaluation.opa_binary import OpaBinary
from iltero.core.exceptions import EvaluatorError, IntegrityError
from iltero.core.subprocess import memory_limit_enforceable, minimal_env, run
from tests.conftest import STARTER_FILES
from tests.smoke.conftest import hand_written_module, requires_opa, with_only

pytestmark = requires_opa
VECTOR_ASSERTIONS = Path(str(VECTORS)) / "assertions"
CASES: list[dict[str, Any]] = [
    case
    for name in ("cases.json", "s3_log_bucket_encryption.json")
    for case in json.loads((Path(str(VECTORS)) / "evaluation" / name).read_text("utf-8"))
]
# The contract's cases of the checks that read parts only the server holds. Each changes the top-level parts of one
# shared context.
SERVER_HELD_VECTORS = ("apply_job.json", "server_held_parts_unknown.json")
MEMORY = 512 * 1024 * 1024
SANDBOX = Sandbox(timeout_seconds=30.0, memory_bytes=MEMORY)


@pytest.fixture(scope="module")
def compiled() -> CompiledSet:
    return compile_all(load_assertions([*STARTER_FILES, VECTOR_ASSERTIONS]).assertions, (), ())


@pytest.fixture
def state(tmp_path: Path) -> Path:
    directory = tmp_path / "state"
    directory.mkdir(0o700)
    return directory


@pytest.fixture
def bundle(compiled: CompiledSet, binary: OpaBinary, state: Path) -> EvaluatorBundle:
    return build_local_bundle(compiled, binary, work_dir=state / "run", base=state)


@pytest.fixture
def evaluator(binary: OpaBinary, state: Path) -> OpaAssertionEvaluator:
    return OpaAssertionEvaluator(binary, SANDBOX, work_dir=state / "eval", base=state)


def _results(answers: list[Answer]) -> list[PolicyAnswer]:
    results = [a for a in answers if isinstance(a, PolicyAnswer)]
    assert len(results) == len(answers), answers
    return results


def test_the_bundle_is_reproducible_scoped_and_its_packed_manifest_parses(
    bundle: EvaluatorBundle, compiled: CompiledSet, binary: OpaBinary, state: Path
) -> None:
    again = build_local_bundle(compiled, binary, work_dir=state / "again", base=state)
    assert again.tarball_digest == bundle.tarball_digest and bundle.tarball_digest.startswith("sha256:")
    with tarfile.open(bundle.tarball) as packed:
        member = packed.extractfile("/.manifest")
        assert member is not None
        manifest = parse(member.read())
    assert manifest == Manifest(LOCAL_REVISION, tuple(sorted(manifest.roots)))
    assert len(manifest.roots) == len(compiled.assertions) and bundle.kind == "local_bundle"
    assert (state / "run" / BUNDLE_DIR).is_dir()


@pytest.mark.parametrize(
    "call",
    [
        'http.send({"method": "get", "url": "http://example"})',
        "time.now_ns()",
        "opa.runtime()",
        'regex.match("a", "a")',
        'io.jwt.decode("a")',
        'net.lookup_ip_addr("a")',
    ],
)
def test_a_module_calling_a_forbidden_function_does_not_build(
    compiled: CompiledSet, binary: OpaBinary, state: Path, call: str
) -> None:
    module = hand_written_module(compiled.assertions[0].id, f'evaluate := [{{"x": {call}}}]')
    name = call.split("(")[0]
    with pytest.raises(EvaluatorError, match=f"could not build the bundle: .*{name}"):
        build_local_bundle(with_only(compiled, module), binary, work_dir=state / "bad", base=state)


def test_evaluate_answers_once_per_context_from_the_packed_bundle(
    bundle: EvaluatorBundle, evaluator: OpaAssertionEvaluator
) -> None:
    contexts = [
        {"subject": {"kind": "resource", "key": "a"}, "resource": {"after": {"publicly_accessible": False}}},
        {"subject": {"kind": "resource", "key": "b"}, "resource": {"after": {"publicly_accessible": True}}},
        {"subject": {"kind": "resource", "key": "c"}, "resource": {}},
        "not an object",
    ]
    evaluation = evaluator.evaluate(
        bundle.tarball, bundle.tarball_digest, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", contexts
    )
    results = _results(evaluation.answers)
    assert [r.status for r in results] == ["pass", "fail", "unknown", "unknown"]
    assert results[0].subject == {"kind": "resource", "key": "a"}
    assert evaluation.limits["capabilities_digest"] == bundle.capabilities_digest
    assert (
        evaluator.evaluate(bundle.tarball, bundle.tarball_digest, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", []).answers
        == []
    )


def test_a_false_condition_decides_before_an_unknown_one(
    bundle: EvaluatorBundle, evaluator: OpaAssertionEvaluator
) -> None:
    """The shipped deployed-image check needs the repository and the digest to match. The digest is missing, so that
    condition is unknown. A repository that differs already fails the check, whatever the digest is."""
    assertion_id = "ILT.IMAGE.DEPLOYMENT.CONTENT.DEPLOYED_IMAGE_MATCHES"
    image = {"repository": "registry.example/app"}
    contexts = [
        {"subject": {"kind": "deployment", "key": "a"}, "change": {"image": image}, "deployment": {"repository": "x"}},
        {
            "subject": {"kind": "deployment", "key": "b"},
            "change": {"image": image},
            "deployment": {"repository": image["repository"]},
        },
    ]
    answers = _results(evaluator.evaluate(bundle.tarball, bundle.tarball_digest, assertion_id, contexts).answers)
    assert [answer.status for answer in answers] == ["fail", "unknown"]


def test_a_tampered_bundle_is_refused_before_anything_runs(
    bundle: EvaluatorBundle, evaluator: OpaAssertionEvaluator
) -> None:
    bundle.tarball.write_bytes(bundle.tarball.read_bytes() + b"\0")
    with pytest.raises(IntegrityError, match="does not have the expected digest"):
        evaluator.evaluate(bundle.tarball, bundle.tarball_digest, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", [{}])


# The test runs the evaluator once for every case of the contract, beside one batch for each assertion, so it takes
# longer than the suite's own limit. It took 81 seconds on a machine under heavy load (load average about 17). The
# limit is about seven times that, for slow CI runners.
CASES_TIMEOUT_SECONDS = 600


@pytest.mark.timeout(CASES_TIMEOUT_SECONDS)
def test_every_conformance_vector_answers_the_same_alone_and_in_a_batch(
    bundle: EvaluatorBundle, evaluator: OpaAssertionEvaluator
) -> None:
    by_assertion: dict[str, list[dict[str, Any]]] = {}
    for case in CASES:
        by_assertion.setdefault(case["assertion"], []).append(case)
    for assertion_id, cases in by_assertion.items():
        batch = evaluator.evaluate(
            bundle.tarball, bundle.tarball_digest, assertion_id, [c["input"] for c in cases]
        ).answers
        for case, answer in zip(cases, batch, strict=True):
            assert isinstance(answer, PolicyAnswer), (case["name"], answer)
            expected = case["expected"]
            assert (answer.status, answer.policy_reason) == (expected["status"], expected["reason"]), case["name"]
            assert answer.observations["unknown"] == expected["unknown"], case["name"]
            alone = evaluator.evaluate(bundle.tarball, bundle.tarball_digest, assertion_id, [case["input"]]).answers[0]
            assert alone == answer, case["name"]


def _server_held_case_input(vector: dict[str, Any], case: dict[str, Any]) -> dict[str, Any]:
    """The case's input: the vector's context with the parts the case sets replaced. A case of ``empty_list``
    replaces each part the context holds as the unknown marker with an empty list."""
    context: dict[str, Any] = json.loads((Path(str(VECTORS)) / "contexts" / vector["context"]).read_text("utf-8"))
    if case.get("server_held_parts") == "empty_list":
        context |= {key: [] for key, value in context.items() if isinstance(value, dict) and value.get("__unknown")}
    return context | case.get("set", {})


@pytest.mark.parametrize("name", SERVER_HELD_VECTORS)
def test_every_case_of_the_checks_that_read_server_held_parts_answers_as_the_contract_says(
    bundle: EvaluatorBundle, evaluator: OpaAssertionEvaluator, name: str
) -> None:
    vector: dict[str, Any] = json.loads((Path(str(VECTORS)) / "evaluation" / name).read_text("utf-8"))
    for case in vector["cases"]:
        inputs = [_server_held_case_input(vector, case)]
        (answer,) = evaluator.evaluate(bundle.tarball, bundle.tarball_digest, case["assertion"], inputs).answers
        assert isinstance(answer, PolicyAnswer), (case["name"], answer)
        expected = case["expected"]
        assert (answer.status, answer.policy_reason) == (expected["status"], expected["reason"]), case["name"]
        assert answer.observations["unknown"] == expected["unknown"], case["name"]
        assert answer.observations["when"] == expected["when"], case["name"]


def test_an_assertion_not_in_the_bundle_is_an_integrity_failure(
    bundle: EvaluatorBundle, evaluator: OpaAssertionEvaluator
) -> None:
    with pytest.raises(IntegrityError, match="does not hold"):
        evaluator.evaluate(bundle.tarball, bundle.tarball_digest, "ACME.NOT.THERE", [{}])


def test_a_module_of_another_package_answers_as_a_contract_violation(
    binary: OpaBinary, state: Path, evaluator: OpaAssertionEvaluator
) -> None:
    """The query reads the assertion's own package, so a module that declares another one gives no answer.

    Such a bundle cannot be built with the manifest of a local bundle, so it is packed without one.
    """
    assertion_id = "ACME.OTHER.PACKAGE"
    source = state / "other"
    source.mkdir()
    (source / f"{assertion_id}.rego").write_text('package other.place\n\nevaluate := [{"x": 1}]\n')
    packed = state / "other.tar.gz"
    built = run(
        [str(binary.path), "build", "-b", str(source), "-o", str(packed)],
        env=minimal_env(home=state, tmp=state),
        cwd=state,
        timeout_seconds=60.0,
        mem_bytes=None,
        max_stdout=1024 * 1024,
        max_stderr=64 * 1024,
        expected_sha256=binary.sha256,
    )
    assert built.returncode == 0, built.stdout
    digest = "sha256:" + hashlib.sha256(packed.read_bytes()).hexdigest()
    answer = evaluator.evaluate(packed, digest, assertion_id, [{}]).answers[0]
    assert isinstance(answer, EvaluatorFailure) and answer.reason == "output_contract_violation"


def test_a_served_form_bundle_without_leading_slashes_answers_the_same(
    bundle: EvaluatorBundle, evaluator: OpaAssertionEvaluator, state: Path
) -> None:
    assertion_id = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
    contexts = [{"subject": {"kind": "resource", "key": "b"}, "resource": {"after": {"publicly_accessible": True}}}]
    expected = evaluator.evaluate(bundle.tarball, bundle.tarball_digest, assertion_id, contexts).answers
    served = state / "served.tar.gz"
    with tarfile.open(bundle.tarball) as packed, tarfile.open(served, "w:gz") as repacked:
        for member in packed.getmembers():
            member.name = member.name.removeprefix("/")
            data = packed.extractfile(member)
            repacked.addfile(member, data)
    digest = "sha256:" + hashlib.sha256(served.read_bytes()).hexdigest()
    assert evaluator.evaluate(served, digest, assertion_id, contexts).answers == expected


def test_a_runaway_module_hits_the_timeout(compiled: CompiledSet, binary: OpaBinary, state: Path) -> None:
    assertion_id = compiled.assertions[0].id
    module = hand_written_module(
        assertion_id, 'evaluate := [{"n": count([x | some x in numbers.range(0, 100000000); x % 7 == 0])}]'
    )
    bomb = build_local_bundle(with_only(compiled, module), binary, work_dir=state / "bomb", base=state)
    quick = OpaAssertionEvaluator(
        binary, Sandbox(timeout_seconds=1.0, memory_bytes=None), work_dir=state / "q", base=state
    )
    answer = quick.evaluate(bomb.tarball, bomb.tarball_digest, assertion_id, [{}]).answers[0]
    assert isinstance(answer, EvaluatorFailure) and answer.reason == "evaluator_timeout"


def test_a_module_printing_more_than_the_contract_allows_is_an_overflow(
    compiled: CompiledSet, binary: OpaBinary, state: Path, evaluator: OpaAssertionEvaluator
) -> None:
    assertion_id = compiled.assertions[0].id
    module = hand_written_module(
        assertion_id,
        'evaluate := [{"blob": concat("", [s | some _ in numbers.range(0, 200000); s := "0123456789"])}]',
    )
    big = build_local_bundle(with_only(compiled, module), binary, work_dir=state / "big", base=state)
    answer = evaluator.evaluate(big.tarball, big.tarball_digest, assertion_id, [{}]).answers[0]
    assert isinstance(answer, EvaluatorFailure) and answer.reason == "output_overflow"


def test_a_module_answering_outside_the_contract_is_rejected(
    compiled: CompiledSet, binary: OpaBinary, state: Path, evaluator: OpaAssertionEvaluator
) -> None:
    assertion_id = compiled.assertions[0].id
    module = hand_written_module(
        assertion_id, 'evaluate := [{"subject": null, "status": "error", "reason": "x", "observations": {}}]'
    )
    odd = build_local_bundle(with_only(compiled, module), binary, work_dir=state / "odd", base=state)
    answer = evaluator.evaluate(odd.tarball, odd.tarball_digest, assertion_id, [{}]).answers[0]
    assert isinstance(answer, EvaluatorFailure) and answer.reason == "output_contract_violation"


def test_an_input_is_answered_the_same_alone_and_after_another_input(
    compiled: CompiledSet, binary: OpaBinary, state: Path, evaluator: OpaAssertionEvaluator
) -> None:
    """What one input adds to a set must not stay there for the next input.

    The policy sets ``granted.web`` with one rule and adds to it with another. Open Policy Agent 1.23.1 fails this
    (GHSA-3286-9922-cjp3).
    """
    assertion_id = compiled.assertions[0].id
    module = hand_written_module(
        assertion_id,
        """granted[team] := ({"reader"} & {"owner"}) if some team in {"web", "data"}

granted.web contains "approved" if input.trusted

default status := "fail"

status := "pass" if {
	some names in granted
	"approved" in names
}

evaluate := [{"subject": null, "status": status, "reason": "approvals", "observations": {}}]""",
    )
    shared = build_local_bundle(with_only(compiled, module), binary, work_dir=state / "shared", base=state)

    def statuses(*inputs: dict[str, Any]) -> list[str]:
        answers = evaluator.evaluate(shared.tarball, shared.tarball_digest, assertion_id, inputs).answers
        return [answer.status for answer in _results(answers)]

    assert statuses({"trusted": False}) == ["fail"]
    assert statuses({"trusted": True}, {"trusted": False}) == ["pass", "fail"]


def test_a_builtin_error_in_one_input_is_named_without_its_value(
    compiled: CompiledSet, binary: OpaBinary, state: Path, evaluator: OpaAssertionEvaluator
) -> None:
    assertion_id = compiled.assertions[0].id
    module = hand_written_module(assertion_id, 'evaluate := [{"n": to_number(input.y)}]')
    fragile = build_local_bundle(with_only(compiled, module), binary, work_dir=state / "fragile", base=state)
    answers = evaluator.evaluate(
        fragile.tarball, fragile.tarball_digest, assertion_id, [{"y": "1"}, {"y": "SECRET-VALUE"}]
    ).answers
    # The group of two is run again one input at a time, so only the input the policy stops on keeps the error.
    answered, failure = answers
    # The policy answers the other input, with a result that is outside the contract.
    assert isinstance(answered, EvaluatorFailure) and answered.reason == "output_contract_violation"
    assert isinstance(failure, EvaluatorFailure) and failure.reason == "policy_evaluation_error"
    assert "eval_builtin_error: to_number" in failure.detail and "SECRET" not in failure.detail


@pytest.mark.skipif(not memory_limit_enforceable(), reason="the memory limit is enforced on Linux only")
def test_the_memory_limit_stops_a_hungry_module_and_spares_a_healthy_one(
    compiled: CompiledSet, bundle: EvaluatorBundle, binary: OpaBinary, state: Path
) -> None:
    assertion_id = compiled.assertions[0].id
    module = hand_written_module(
        assertion_id, 'evaluate := [{"n": count([s | some i in numbers.range(0, 30000000); s := sprintf("%d", [i])])}]'
    )
    hungry = build_local_bundle(with_only(compiled, module), binary, work_dir=state / "hungry", base=state)
    capped = OpaAssertionEvaluator(
        binary, Sandbox(timeout_seconds=120.0, memory_bytes=256 * 1024 * 1024), work_dir=state / "c", base=state
    )
    healthy = capped.evaluate(
        bundle.tarball, bundle.tarball_digest, "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", [{"resource": {}}]
    ).answers[0]
    assert isinstance(healthy, PolicyAnswer)
    answer = capped.evaluate(hungry.tarball, hungry.tarball_digest, assertion_id, [{}]).answers[0]
    assert isinstance(answer, EvaluatorFailure) and answer.reason == "evaluator_memory_limit"


def test_the_evaluator_itself_refuses_two_bundles_with_a_shared_root(
    bundle: EvaluatorBundle, compiled: CompiledSet, binary: OpaBinary, state: Path
) -> None:
    twin = build_local_bundle(compiled, binary, work_dir=state / "twin", base=state)
    completed = run(
        [str(binary.path), "eval", "--fail", "-b", str(bundle.tarball), "-b", str(twin.tarball), "data"],
        env=minimal_env(home=state, tmp=state),
        cwd=state,
        timeout_seconds=30.0,
        mem_bytes=None,
        max_stdout=1024 * 1024,
        max_stderr=64 * 1024,
        expected_sha256=binary.sha256,
    )
    assert completed.returncode != 0 and b"overlap" in completed.stderr + completed.stdout


def test_the_capabilities_file_is_private(evaluator: OpaAssertionEvaluator) -> None:
    if sys.platform != "win32":
        assert evaluator.capabilities.stat().st_mode & 0o077 == 0
