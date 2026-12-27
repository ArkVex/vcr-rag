"""npm ranges, dependency paths and lockfile inventories."""

from __future__ import annotations

import json
from typing import Any

import pytest

from app.dependencies.inventory import Inventory, build_inventory
from app.dependencies.npm_range import satisfies
from app.dependencies.parsers import ManifestError


@pytest.mark.parametrize(
    ("version", "spec", "expected"),
    [
        ("1.2.3", "^1.2.0", True),
        ("2.0.0", "^1.2.0", False),
        ("0.2.9", "^0.2.3", True),
        ("0.3.0", "^0.2.3", False),
        ("0.0.4", "^0.0.3", False),
        ("0.0.9", "^0.0", True),
        ("1.2.9", "~1.2.3", True),
        ("1.3.0", "~1.2.3", False),
        ("1.9.0", "~1", True),
        ("1.5.0", "1.x", True),
        ("2.0.0", "1.x", False),
        ("9.9.9", "*", True),
        ("9.9.9", "", True),
        ("1.2.3", "1.2.3", True),
        ("1.2.4", "1.2.3", False),
        ("1.3.0", ">1.2", True),
        ("1.2.9", ">1.2", False),
        ("1.2.9", "<=1.2", True),
        ("2.3.4", "1.2.3 - 2.3", True),
        ("2.4.0", "1.2.3 - 2.3", False),
        ("1.5.0", ">= 1.2.0 < 2", True),
        ("3.1.0", "^1.0.0 || ^3.0.0", True),
        ("2.0.0", "^1.0.0 || ^3.0.0", False),
        ("2.0.0-rc.1", "^2.0.0-rc.0", True),
        ("2.0.0-rc.1", ">=1.0.0", False),
        ("2.0.0-beta.1", "^1.0.0", False),
        ("1.0.0", "latest", None),
        ("1.0.0", "github:a/b", None),
        ("not-a-version", "^1.0.0", None),
    ],
)
def test_npm_ranges(version: str, spec: str, expected: bool | None) -> None:
    assert satisfies(version, spec) is expected


def lock(reed_under_atlas: str = "2.1.4", atlas: str = "3.4.0") -> dict[str, Any]:
    """Two copies of ``reed``: one nested under atlas, one hoisted for birch."""
    return {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"atlas": "^3.4.0", "birch": "^1.0.0"}},
            "node_modules/atlas": {"version": atlas, "dependencies": {"reed": reed_under_atlas}},
            "node_modules/atlas/node_modules/reed": {"version": reed_under_atlas},
            "node_modules/birch": {"version": "1.0.0", "dependencies": {"reed": "^2.1.6"}},
            "node_modules/reed": {"version": "2.1.6"},
        },
    }


def inventory(data: dict[str, Any]) -> Inventory:
    return build_inventory("package-lock.json", json.dumps(data))


def test_two_copies_are_separate_instances() -> None:
    reeds = {i.path_key: i for i in inventory(lock()).instances if i.name == "reed"}

    assert {k: i.version for k, i in reeds.items()} == {
        "atlas > reed": "2.1.4",
        "birch > reed": "2.1.6",
    }
    [requirer] = reeds["atlas > reed"].required_by
    assert (requirer.name, requirer.version, requirer.requested) == ("atlas", "3.4.0", "2.1.4")
    assert not reeds["atlas > reed"].direct


def test_same_version_in_two_places_is_kept_twice() -> None:
    data = lock()
    data["packages"]["node_modules/reed"]["version"] = "2.1.4"
    assert len([i for i in inventory(data).instances if i.name == "reed"]) == 2


def test_follow_and_json_round_trip() -> None:
    original = inventory(lock())
    copy = Inventory.from_json(json.loads(json.dumps(original.to_json())))
    assert copy == original
    found = copy.follow(["atlas", "reed"])
    assert found is not None and found.version == "2.1.4"
    assert copy.follow(["atlas", "missing"]) is None


def test_cycles_terminate() -> None:
    data = lock()
    data["packages"]["node_modules/reed"]["dependencies"] = {"birch": "*"}
    birch = next(i for i in inventory(data).instances if i.name == "birch")
    assert birch.path_key == "birch" and len(birch.required_by) == 2


def test_v1_lockfile_uses_package_json_for_direct_entries() -> None:
    v1 = {
        "lockfileVersion": 1,
        "dependencies": {
            "atlas": {
                "version": "3.4.0",
                "requires": {"reed": "2.1.4"},
                "dependencies": {"reed": {"version": "2.1.4"}},
            },
            "reed": {"version": "2.1.6"},
        },
    }
    package_json = json.dumps({"dependencies": {"atlas": "^3.4.0", "reed": "^2.1.6"}})
    result = build_inventory("web/package-lock.json", json.dumps(v1), package_json)
    assert {i.path_key: i.version for i in result.instances} == {
        "atlas": "3.4.0",
        "atlas > reed": "2.1.4",
        "reed": "2.1.6",
    }


def test_requirements_are_direct_and_ranges_stay_unpinned() -> None:
    result = build_inventory("requirements.txt", "flask==2.2.4\njinja2>=3.0\n")
    assert [(i.name, i.version, i.direct) for i in result.instances] == [
        ("flask", "2.2.4", True),
        ("jinja2", None, True),
    ]


def test_invalid_lockfile_is_rejected() -> None:
    with pytest.raises(ManifestError):
        build_inventory("package-lock.json", "[]")
