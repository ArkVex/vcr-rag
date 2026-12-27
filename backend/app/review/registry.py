"""Read-only release metadata from the npm and PyPI registries.

Used to check that a proposed release exists and to find a parent release that selects a
fixed dependency. Off by default (``REGISTRY_LOOKUP=false``) because it sends package names
to the public registries.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from urllib.parse import quote

import httpx

logger = logging.getLogger(__name__)

NPM_URL = "https://registry.npmjs.org"
PYPI_URL = "https://pypi.org/pypi"


@dataclass
class Releases:
    source_url: str
    # version -> declared dependencies (npm only; empty for PyPI)
    versions: dict[str, dict[str, str]] = field(default_factory=dict)
    deprecated: set[str] = field(default_factory=set)


class Registry:
    def __init__(self, client: httpx.Client) -> None:
        self._client = client
        self._cache: dict[tuple[str, str], Releases | None] = {}

    def releases(self, ecosystem: str, name: str) -> Releases | None:
        """Published releases, or None when the registry could not be read."""
        key = (ecosystem, name)
        if key not in self._cache:
            try:
                self._cache[key] = self._npm(name) if ecosystem == "npm" else self._pypi(name)
            except (httpx.HTTPError, ValueError, AttributeError) as exc:
                logger.warning("Registry lookup failed", extra={"error": type(exc).__name__})
                self._cache[key] = None
        return self._cache[key]

    def prefetch(self, packages: Iterable[tuple[str, str]]) -> None:
        """Read several packages at once; ``releases`` then answers from the cache."""
        wanted = {key for key in packages if key not in self._cache}
        if wanted:
            with ThreadPoolExecutor(max_workers=8) as pool:
                list(pool.map(lambda key: self.releases(*key), wanted))

    def _npm(self, name: str) -> Releases:
        response = self._client.get(
            f"{NPM_URL}/{quote(name, safe='@')}",
            headers={"Accept": "application/vnd.npm.install-v1+json"},
        )
        response.raise_for_status()
        published = response.json().get("versions", {})
        return Releases(
            source_url=f"https://www.npmjs.com/package/{name}",
            versions={
                version: {
                    **(info.get("optionalDependencies") or {}),
                    **(info.get("dependencies") or {}),
                }
                for version, info in published.items()
            },
            deprecated={v for v, info in published.items() if info.get("deprecated")},
        )

    def _pypi(self, name: str) -> Releases:
        response = self._client.get(f"{PYPI_URL}/{quote(name, safe='')}/json")
        response.raise_for_status()
        return Releases(
            source_url=f"https://pypi.org/project/{name}/",
            versions={
                version: {}
                for version, files in response.json().get("releases", {}).items()
                if files and not all(f.get("yanked") for f in files)
            },
        )


RegistryFactory = Callable[[], httpx.Client]


def default_registry_client() -> httpx.Client:
    return httpx.Client(timeout=15.0, headers={"User-Agent": "vcr-rag-dependency-review"})
