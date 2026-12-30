"""A project's configuration becomes the redaction policy its records name."""

from __future__ import annotations

from iltero_schemas.redaction.common.policy import POLICY_ID, POLICY_VERSION

from iltero.assurance.redaction.policy import policy_from_config
from iltero.config.schema import ExemptPath, RedactionConfig


def _config(extra: tuple[str, ...] = (), allow: tuple[tuple[str, str], ...] = ()) -> RedactionConfig:
    return RedactionConfig(additional_paths=list(extra), exempt_paths=[ExemptPath(path=p, reason=r) for p, r in allow])


def test_policy_from_configuration_is_recorded_by_id_version_and_digest() -> None:
    policy = policy_from_config(_config(("a.b",), (("c[*].d", "needed by X"),)))
    assert policy.digest.startswith("sha256:")
    recorded = policy.as_dict()
    assert {"credential_words", "key_qualifiers", "key_format_words", "identifier_words", "reuse_min_chars"} <= set(
        recorded
    )
    assert all(set(shape) == {"name", "pattern"} for shape in recorded["value_shapes"])
    assert policy.identity() == {"id": POLICY_ID, "version": POLICY_VERSION, "digest": policy.digest}
    assert policy.as_dict()["additional_paths"] == ["a.b"]
    assert policy.as_dict()["exempt_paths"] == [{"path": "c[*].d", "reason": "needed by X"}]
    assert policy.is_additional_path(("a", "b")) and not policy.is_additional_path(("a",))
    assert policy.exempt_reason(("c", 0, "d")) == "needed by X" and policy.exempt_reason(("c",)) is None
    assert policy_from_config(_config()).digest == policy_from_config(None).digest
    assert policy_from_config(None).as_dict()["additional_paths"] == []
