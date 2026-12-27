"""npm version-range matching (node-semver grammar) for constraint checks.

``satisfies`` returns ``None`` when the range cannot be interpreted (tags such as
``latest``, URLs, aliases), so callers report an unknown constraint instead of guessing.
"""

from __future__ import annotations

import re

from app.dependencies.versions import SemVer, parse_semver

_PARTIAL = re.compile(
    r"^[v=\s]*(\d+|[xX*])?(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)
_COMPARATOR = re.compile(r"^(>=|<=|>|<|=|\^|~>|~)?(.*)$")

Comparator = tuple[str, SemVer]


def _partial(text: str) -> tuple[int | None, int | None, int | None, tuple[str, ...]] | None:
    match = _PARTIAL.match(text.strip())
    if not match:
        return None
    parts: list[int | None] = []
    for raw in match.groups()[:3]:
        wild = raw is None or raw in "xX*" or (bool(parts) and parts[-1] is None)
        parts.append(None if wild else int(raw or 0))
    pre = tuple(match.group(4).split(".")) if match.group(4) else ()
    return parts[0], parts[1], parts[2], pre


def _comparators(token: str) -> list[Comparator] | None:
    match = _COMPARATOR.match(token)
    if match is None:
        return None
    op, rest = match.group(1) or "", match.group(2)
    partial = _partial(rest)
    if partial is None:
        return None
    major, minor, patch, pre = partial
    if major is None:
        return [("<", SemVer(0, 0, 0, ("0",)))] if op in {"<", ">"} else []
    low = SemVer(major, minor or 0, patch or 0, pre)
    # First version after everything the partial covers, e.g. 1.2 -> 1.3.0-0.
    if minor is None:
        upper = SemVer(major + 1, 0, 0, ("0",))
    elif patch is None:
        upper = SemVer(major, minor + 1, 0, ("0",))
    else:
        upper = None
    if op == "^":
        if major > 0 or minor is None:
            top = SemVer(major + 1, 0, 0, ("0",))
        elif minor > 0 or patch is None:
            top = SemVer(0, minor + 1, 0, ("0",))
        else:
            top = SemVer(0, 0, patch + 1, ("0",))
        return [(">=", low), ("<", top)]
    if op in {"~", "~>"}:
        top = (
            SemVer(major + 1, 0, 0, ("0",))
            if minor is None
            else SemVer(major, minor + 1, 0, ("0",))
        )
        return [(">=", low), ("<", top)]
    if op == ">":
        return [(">=", SemVer(upper.major, upper.minor, 0))] if upper else [(">", low)]
    if op == "<=":
        return [("<", upper)] if upper else [("<=", low)]
    if op in {">=", "<"}:
        return [(op, low)]
    return [(">=", low), ("<", upper)] if upper else [("=", low)]


def _parse_set(text: str) -> list[Comparator] | None:
    hyphen = re.match(r"^\s*(\S+)\s+-\s+(\S+)\s*$", text)
    if hyphen:
        tokens = [f">={hyphen.group(1)}", f"<={hyphen.group(2)}"]
    else:
        tokens = re.sub(r"(>=|<=|>|<|=|\^|~>|~)\s+", r"\1", text).split()
    result: list[Comparator] = []
    for token in tokens:
        parsed = _comparators(token)
        if parsed is None:
            return None
        result += parsed
    return result


def _holds(version: SemVer, op: str, bound: SemVer) -> bool:
    if op == ">=":
        return version >= bound
    if op == ">":
        return version > bound
    if op == "<=":
        return version <= bound
    if op == "<":
        return version < bound
    return version == bound


def satisfies(version_text: str, range_text: str) -> bool | None:
    version = parse_semver(version_text)
    if version is None or len(range_text) > 500:
        return None
    unknown = False
    for part in range_text.split("||"):
        comparators = _parse_set(part)
        if comparators is None:
            unknown = True
            continue
        if not all(_holds(version, op, bound) for op, bound in comparators):
            continue
        # A pre-release only satisfies a range that names a pre-release of the same version.
        if version.prerelease and not any(
            b.prerelease not in {(), ("0",)}
            and (b.major, b.minor, b.patch) == (version.major, version.minor, version.patch)
            for _, b in comparators
        ):
            continue
        return True
    return None if unknown else False
