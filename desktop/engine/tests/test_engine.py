"""Engine tests: invented packages in temporary folders, no network."""

from __future__ import annotations

import io
import json
import sys
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import vcr_scan  # noqa: F401
from vcr_scan import advisories, lockfiles
from vcr_scan.advisories import AdvisoryDB, update
from vcr_scan.finder import find_projects
from vcr_scan.replacements import replacement
from vcr_scan.report import scan


def record(id_: str, name: str, events: list[dict[str, str]] | None = None, **extra: Any) -> Any:
    eco = extra.pop("eco", "npm")
    affected: dict[str, Any] = {"package": {"ecosystem": eco, "name": name}}
    if events:
        affected["ranges"] = [{"type": "SEMVER" if eco == "npm" else "ECOSYSTEM", "events": events}]
    affected["versions"] = extra.pop("versions", [])
    return {"id": id_, "modified": "2026-01-01T00:00:00Z", "affected": [affected], **extra}


RECORDS = [
    record("GHSA-reed", "reed", [{"introduced": "2.0.0"}, {"fixed": "2.1.6"}],
           database_specific={"severity": "HIGH"}),
    record("PYSEC-1", "Py.Reed", [{"introduced": "0"}, {"fixed": "3.0"}], eco="PyPI"),
    record("MAL-1", "crossenv", [{"introduced": "0.0.0"}]),
    record("MAL-2", "goodlib", versions=["4.4.2"], aliases=["GHSA-good"]),
    record("GHSA-good", "goodlib", [{"introduced": "4.4.2"}, {"fixed": "4.4.3"}],
           aliases=["MAL-2", "CVE-2025-1111"], database_specific={"severity": "CRITICAL"}),
    record("GHSA-old", "request", [{"introduced": "0"}], database_specific={"severity": "MEDIUM"}),
    record("GHSA-gone", "fine", [{"introduced": "0"}], withdrawn="2026-01-02T00:00:00Z"),
]  # fmt: skip


@pytest.fixture
def db(tmp_path: Path) -> Any:
    AdvisoryDB.build(tmp_path / "db" / "a.sqlite", RECORDS)
    database = AdvisoryDB(tmp_path / "db" / "a.sqlite")
    yield database
    database.close()


def write(path: Path, content: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content))
    return path


def npm_lock(**packages: str) -> dict[str, Any]:
    root = {"dependencies": {n: f"^{v}" for n, v in packages.items()}}
    installed = {f"node_modules/{n}": {"version": v} for n, v in packages.items()}
    return {"lockfileVersion": 3, "packages": {"": root, **installed}}


def run(home: Path, db: AdvisoryDB) -> dict[str, Any]:
    result = scan([home], db, lambda *_: None, home=home)
    json.dumps(result)
    return {Path(p["path"]).relative_to(home).as_posix(): p for p in result["projects"]}


def test_database_matches_and_merges_one_incident(db: AdvisoryDB) -> None:
    assert db.info()["count"] == 6 and db.info()["malicious"] == 3
    [match] = db.match("npm", "goodlib", "4.4.2")
    assert match.id == "GHSA-good" and match.malicious and not match.whole_package
    assert db.match("npm", "goodlib", "4.4.1") == [] == db.match("npm", "fine", "1.0.0")
    assert db.match("npm", "reed", None) == []  # unknown version: no guess
    assert db.match("npm", "crossenv", None)[0].whole_package
    assert db.match("PyPI", "py-reed", "2.9") and not db.match("PyPI", "py_reed", "3.0")


def test_projects_are_found_and_classified(tmp_path: Path, db: AdvisoryDB) -> None:
    home = tmp_path / "home"
    write(home / "code/bad/package-lock.json", npm_lock(crossenv="1.0.0", reed="2.1.4"))
    write(home / "code/hijacked/package-lock.json", npm_lock(goodlib="4.4.2"))
    write(home / "code/ok/package-lock.json", npm_lock(reed="2.1.6"))
    write(home / "code/ok/node_modules/x/package-lock.json", npm_lock(crossenv="1.0.0"))
    write(home / "code/loose/package.json", {"dependencies": {"reed": "^2.0.0"}})
    write(home / "code/loose-bad/package.json", {"dependencies": {"crossenv": "*"}})
    write(home / "code/broken/package-lock.json", "{")
    write(home / ".cache-of-tool/lib/package.json", {"devDependencies": {"crossenv": "*"}})
    write(home / ".tool/x/requirements.txt", "py-reed==2.0\n")
    write(home / "Library/y/package-lock.json", npm_lock(crossenv="1.0.0"))
    projects = run(home, db)

    assert {k: v["status"] for k, v in projects.items()} == {
        "code/bad": "compromised",
        "code/hijacked": "compromised",
        "code/loose-bad": "compromised",
        "code/ok": "clean",
        "code/loose": "unknown",
        "code/broken": "unknown",
        ".tool/x": "vulnerable",
    }
    assert projects[".tool/x"]["tool"] and not projects["code/bad"]["tool"]
    assert projects["code/broken"]["sources"][0]["error"]
    first, second = projects["code/bad"]["issues"]
    assert (
        first["level"] == "compromised" and first["fixes"][0]["command"] == "npm uninstall crossenv"
    )
    assert first["replacement"]["name"] == "cross-env"
    assert second["name"] == "reed" and "2.1.6" in second["fixes"][0]["title"]
    [hijacked] = projects["code/hijacked"]["issues"]
    assert hijacked["fixes"][0]["title"] == "Move goodlib to 4.4.3"
    assert hijacked["replacement"] is None and hijacked["advisories"][0]["label"] == "CVE-2025-1111"


def test_blocked_parent_gets_an_override_and_abandoned_library_a_replacement(
    tmp_path: Path, db: AdvisoryDB
) -> None:
    lock = {"packages": {
        "": {"dependencies": {"atlas": "^3.4.0", "request": "^2.0.0"}},
        "node_modules/atlas": {"version": "3.4.0", "dependencies": {"reed": "2.1.4"}},
        "node_modules/reed": {"version": "2.1.4"},
        "node_modules/request": {"version": "2.88.2"},
    }}  # fmt: skip
    write(tmp_path / "h/p/package-lock.json", lock)
    issues = {i["name"]: i for i in run(tmp_path / "h", db)["p"]["issues"]}
    assert issues["reed"]["paths"] == [["atlas 3.4.0", "reed 2.1.4"]]
    assert issues["reed"]["fixes"][0]["command"] == '"overrides": { "reed": "2.1.6" }'
    assert "No safe release" in issues["request"]["fixes"][0]["title"]
    assert "undici" in issues["request"]["replacement"]["name"]


def test_installed_copy_is_checked_even_when_the_lockfile_is_fixed(
    tmp_path: Path, db: AdvisoryDB
) -> None:
    project = tmp_path / "h/p"
    write(project / "package-lock.json", npm_lock(goodlib="4.4.3"))
    write(project / "package.json", {"dependencies": {"goodlib": "^4.4.3"}})
    write(project / "node_modules/goodlib/package.json", {"name": "goodlib", "version": "4.4.2"})
    [issue] = run(tmp_path / "h", db)["p"]["issues"]
    assert issue["found_in"] == ["node_modules"] and issue["version"] == "4.4.2"


def test_virtual_environment_belongs_to_its_project(tmp_path: Path, db: AdvisoryDB) -> None:
    packages = tmp_path / "h/app/.venv/lib/python3.12/site-packages"
    write(tmp_path / "h/app/.venv/pyvenv.cfg", "")
    write(packages / "Py_Reed-2.5.dist-info/METADATA", "")
    project = run(tmp_path / "h", db)["app"]
    assert not project["tool"] and project["issues"][0]["version"] == "2.5"
    [fix] = project["issues"][0]["fixes"]
    assert fix["command"] == '.venv/bin/python -m pip install "py-reed==3.0"'
    assert project["issues"][0]["found_in"] == [".venv"]


def test_photo_and_music_libraries_are_left_alone(tmp_path: Path, db: AdvisoryDB) -> None:
    home = tmp_path / "h"
    for folder in ("Music/x", "Pictures/x", "code/Music"):
        write(home / folder / "package-lock.json", npm_lock(goodlib="4.4.2"))
    projects, _ = find_projects([home], home, lambda *_: None)
    assert [p.path for p in projects] == [home / "code/Music"]


def test_each_environment_gets_its_own_command(tmp_path: Path, db: AdvisoryDB) -> None:
    for name, settings in {".venv": "", "tools/my env": "uv = 0.9.1\n"}.items():
        write(tmp_path / "h/app" / name / "pyvenv.cfg", settings)
        library = tmp_path / "h/app" / name / "lib/python3.12/site-packages"
        write(library / "Py_Reed-2.5.dist-info/METADATA", "")
    projects = run(tmp_path / "h", db)
    commands = {f["command"] for p in projects.values() for i in p["issues"] for f in i["fixes"]}
    assert '.venv/bin/python -m pip install "py-reed==3.0"' in commands
    assert any(c.startswith("uv pip install --python ") for c in commands), commands


YARN = """# yarn lockfile v1


"atlas@^3.4.0", atlas@^3.0.0:
  version "3.4.0"
  dependencies:
    "@s/x" "^1.0.0"
    reed "^2.1.0"

"@s/x@^1.0.0":
  version "1.0.1"

"alias@npm:reed@^2.1.0", reed@^2.1.0:
  version "2.1.4"
"""
BERRY = """__metadata:
  version: 8

"atlas@npm:^3.4.0":
  version: 3.4.0
  resolution: "atlas@npm:3.4.0"
  dependencies:
    "@s/x": "npm:^1.0.0"
    reed: "npm:^2.1.0"

"@s/x@npm:^1.0.0":
  version: 1.0.1

"reed@npm:^2.1.0":
  version: 2.1.4

"me@workspace:.":
  version: 0.0.0-use.local
"""
PNPM9 = """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      atlas: {specifier: ^3.4.0, version: 3.4.0(peer@1.0.0)}
packages:
  atlas@3.4.0: {}
snapshots:
  atlas@3.4.0(peer@1.0.0):
    dependencies: {'@s/x': 1.0.1, reed: 2.1.4}
  '@s/x@1.0.1': {}
  reed@2.1.4: {}
"""
PNPM5 = """lockfileVersion: 5.4
specifiers: {atlas: ^3.4.0}
dependencies: {atlas: 3.4.0}
packages:
  /atlas/3.4.0:
    dependencies: {'@s/x': 1.0.1_peer@1.0.0, reed: 2.1.4}
  /@s/x/1.0.1_peer@1.0.0: {}
  /reed/2.1.4: {}
"""
BUN = """{
  "lockfileVersion": 1,
  "workspaces": {"": {"name": "me", "dependencies": {"atlas": "^3.4.0",},},},
  "packages": {
    "atlas": ["atlas@3.4.0", "", {"dependencies": {"@s/x": "^1.0.0", "reed": "^2.1.0"}}, "sha"],
    "@s/x": ["@s/x@1.0.1", "", {}, "sha"],
    "reed": ["reed@2.1.6", "", {}, "sha"],
    "atlas/reed": ["reed@2.1.4", "", {}, "sha"],
  }
}"""


@pytest.mark.parametrize(
    ("name", "content", "unused"),
    [
        ("yarn.lock", YARN, set()),
        ("yarn.lock", BERRY, set()),
        ("pnpm-lock.yaml", PNPM9, set()),
        ("pnpm-lock.yaml", PNPM5, set()),
        ("bun.lock", BUN, {("reed", "2.1.6")}),
    ],
)
def test_npm_family_lockfiles(
    tmp_path: Path, name: str, content: str, unused: set[tuple[str, str]]
) -> None:
    write(tmp_path / "package.json", {"dependencies": {"atlas": "^3.4.0"}})
    result = lockfiles.LOCKFILES[name](write(tmp_path / name, content))
    found = {(i.name, i.version): i for i in result.instances}
    assert set(found) - unused == {("atlas", "3.4.0"), ("@s/x", "1.0.1"), ("reed", "2.1.4")}
    assert found["reed", "2.1.4"].path_key == "atlas > reed"
    assert found["atlas", "3.4.0"].direct and not found["reed", "2.1.4"].direct


def test_fix_commands_use_the_projects_own_tool(tmp_path: Path, db: AdvisoryDB) -> None:
    home = tmp_path / "h"
    write(home / "mono/pnpm-lock.yaml", "lockfileVersion: '9.0'")
    write(home / "mono/web/package.json", {"dependencies": {"reed": "^2.0.0"}})
    write(home / "mono/web/node_modules/reed/package.json", {"name": "reed", "version": "2.1.4"})
    write(home / "py/requirements.txt", "py-reed==2.5\n")
    projects = run(home, db)
    [web], [py] = projects["mono/web"]["issues"], projects["py"]["issues"]
    assert web["fixes"][0]["command"].startswith("pnpm ") and web["found_in"] == ["node_modules"]
    assert py["fixes"][0]["command"] == "py-reed==3.0"


UV = """version = 1
[[package]]
name = "me"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "atlas" }]
[[package]]
name = "atlas"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "py-reed" }]
[[package]]
name = "py-reed"
version = "2.5"
source = { registry = "https://pypi.org/simple" }
"""
POETRY = """[[package]]
name = "atlas"
version = "1.0"
[package.dependencies]
Py_Reed = ">=2.0"
[[package]]
name = "py-reed"
version = "2.5"
"""


@pytest.mark.parametrize(("name", "content"), [("uv.lock", UV), ("poetry.lock", POETRY)])
def test_python_lockfiles(tmp_path: Path, db: AdvisoryDB, name: str, content: str) -> None:
    write(tmp_path / "h/p" / name, content)
    [issue] = run(tmp_path / "h", db)["p"]["issues"]
    assert issue["paths"] == [["atlas 1.0", "py-reed 2.5"]]
    assert "py-reed" in issue["fixes"][0]["command"]


def test_pipfile_lock(tmp_path: Path) -> None:
    content = {"default": {"a": {"version": "==1.0"}}, "develop": {"b": {"version": "==2.0"}}}
    result = lockfiles.pipfile_lock(write(tmp_path / "Pipfile.lock", content))
    assert {(i.name, i.version, i.dev) for i in result.instances} == {
        ("a", "1.0", False), ("b", "2.0", True)}  # fmt: skip


def test_replacements_do_not_invent_a_target() -> None:
    assert replacement("npm", "totally-unknown-thing", malicious=True) is None
    assert replacement("PyPI", "reqeusts", malicious=True).name == "requests"  # type: ignore[union-attr]
    assert replacement("npm", "expres", malicious=False) is None


def test_update_downloads_once_then_only_changes(tmp_path: Path, monkeypatch: Any) -> None:
    requested: list[str] = []
    day = "2026-01-01T00:00:00Z"
    modified = {"npm": f"{day},GHSA-reed\n", "PyPI": f"{day},PYSEC-1\n"}
    singles: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(request.url.path)
        eco, file = request.url.path.strip("/").split("/")
        if file == "modified_id.csv":
            return httpx.Response(200, text=modified[eco])
        if file == "all.zip":
            buffer = io.BytesIO()
            with zipfile.ZipFile(buffer, "w") as archive:
                for item in RECORDS:
                    if item["affected"][0]["package"]["ecosystem"] == eco:
                        archive.writestr(f"{item['id']}.json", json.dumps(item))
            return httpx.Response(200, content=buffer.getvalue())
        return httpx.Response(200, json=singles[file])

    def client() -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(handler))

    path = tmp_path / "a.sqlite"
    assert update(path, lambda *_: None, client()) == "6 advisories stored"
    requested.clear()
    modified["npm"] = "2026-02-01T00:00:00Z,MAL-9\n" + modified["npm"]
    singles["MAL-9.json"] = record("MAL-9", "newbad", [{"introduced": "0"}])
    assert update(path, lambda *_: None, client()) == "1 advisories changed"
    assert not any("all.zip" in r for r in requested)
    db = AdvisoryDB(path)
    assert db.match("npm", "newbad", "1.0.0")[0].malicious and db.match("npm", "reed", "2.1.4")
    db.close()

    # A failed download must leave the working database in place.
    monkeypatch.setattr(advisories, "MAX_INCREMENTAL", -1)
    monkeypatch.setattr(advisories, "_download", lambda *a: (_ for _ in ()).throw(OSError("off")))
    with pytest.raises(OSError):
        update(path, lambda *_: None, client())
    db = AdvisoryDB(path)
    assert db.info()["count"] == 7
    db.close()
