"""The clouds storage can be in, by the name the server gives them. Adding one adds a module and a line here."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from iltero.assurance.car.storage_fetch.objects import ObjectReader
from iltero.cloud.artifacts.aws import AWS_S3
from iltero.cloud.artifacts.protocol import StorageProvider
from iltero.core.exceptions import UsageError

STORAGE_PROVIDERS: Final[Mapping[str, StorageProvider]] = MappingProxyType({AWS_S3.provider: AWS_S3})


LOCATION_EXAMPLE: Final = " or ".join(provider.location_example for provider in STORAGE_PROVIDERS.values())


def reader_for(
    location: str, bucket_owner: str | None, providers: Mapping[str, StorageProvider] = STORAGE_PROVIDERS
) -> ObjectReader:
    """A reader of the files under ``location``, from the provider whose URI scheme it starts with."""
    for provider in providers.values():
        if location.startswith(provider.uri_scheme):
            return provider.reader(location, bucket_owner)
    schemes = ", ".join(sorted(provider.uri_scheme for provider in providers.values()))
    raise UsageError(f"--from must start with one of: {schemes}")
