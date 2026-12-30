"""Write ``contract/routes.json``: the server routes the CLI calls. Run it after changing a route or its models."""

from __future__ import annotations

from pathlib import Path

from iltero.cloud.routes import route_list_text
from iltero.core.fs import atomic_write_private

# The committed list, at the root of the repository, so the server's tests can read it at a CLI commit.
ROUTES_FILE = Path(__file__).resolve().parent.parent / "contract" / "routes.json"
# The list is public, so other users may read it, like every file in the repository.
_READABLE = 0o644


def main() -> None:
    """Build the list in memory first, so a failure leaves the committed file as it was."""
    text = route_list_text()
    ROUTES_FILE.parent.mkdir(exist_ok=True)
    atomic_write_private(ROUTES_FILE, text.encode(), durable=False)
    ROUTES_FILE.chmod(_READABLE)


if __name__ == "__main__":
    main()
