"""CI systems: detecting one, naming its job and ref, hiding secrets in its log and handing values to later steps."""

from iltero.core.ci.protocol import CiOutputUnsetError, CiProvider, CiRef
from iltero.core.ci.registry import CI_PROVIDERS, current_ref, detect_provider, is_ci

__all__ = [
    "CI_PROVIDERS",
    "CiOutputUnsetError",
    "CiProvider",
    "CiRef",
    "current_ref",
    "detect_provider",
    "is_ci",
]
