"""Local advisory database (SQLite), built from the public OSV exports.

Unlike the web backend this keeps the ``MAL-`` records, which report packages and releases
that were published with malicious code. A scan only reads this file: package names and
project paths never leave the computer.
"""

from __future__ import annotations

import csv
import io
import json
import os
import sqlite3
import tempfile
import zipfile
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from app.dependencies.versions import osv_affected
from app.ingestion.normalize import RecordError, normalize_package_name, parse_osv

OSV_EXPORT = "https://osv-vulnerabilities.storage.googleapis.com"
ECOSYSTEMS = ("npm", "PyPI")
MAX_INCREMENTAL = 4000
SCHEMA = """
CREATE TABLE advisories (
    id TEXT PRIMARY KEY, summary TEXT, severity TEXT, malicious INTEGER NOT NULL,
    url TEXT NOT NULL, aliases TEXT NOT NULL, cve_ids TEXT NOT NULL, published TEXT);
CREATE TABLE affected (
    ecosystem TEXT NOT NULL, name TEXT NOT NULL, advisory_id TEXT NOT NULL,
    ranges TEXT NOT NULL, versions TEXT NOT NULL);
CREATE INDEX affected_name ON affected (ecosystem, name);
CREATE INDEX affected_advisory ON affected (advisory_id);
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""

Progress = Callable[[str, int, int], None]


@dataclass
class Match:
    id: str
    summary: str | None
    severity: str | None
    malicious: bool
    whole_package: bool  # every release is malicious: there is no version to move to
    url: str
    cve_ids: list[str]
    aliases: list[str]


def _whole_package(ranges: list[dict[str, Any]]) -> bool:
    for rng in ranges:
        events = rng.get("events", [])
        opened = any(e.get("introduced") in {"0", "0.0.0", "0.0.0-0"} for e in events)
        if opened and not any("fixed" in e or "last_affected" in e for e in events):
            return True
    return False


class AdvisoryDB:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._db = sqlite3.connect(path)
        self._cache: dict[tuple[str, str], list[tuple[Any, ...]]] = {}

    def close(self) -> None:
        self._db.close()

    # ------------------------------------------------------------------ reading

    def info(self) -> dict[str, Any]:
        total, malicious = self._db.execute(
            "SELECT count(*), coalesce(sum(malicious), 0) FROM advisories"
        ).fetchone()
        return {"count": total, "malicious": malicious, "updated_at": self.meta("updated_at")}

    def meta(self, key: str) -> str | None:
        row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row[0] if row else None

    def set_meta(self, key: str, value: str) -> None:
        self._db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, value))

    def _rows(self, ecosystem: str, name: str) -> list[tuple[Any, ...]]:
        key = (ecosystem, normalize_package_name(ecosystem, name))
        if key not in self._cache:
            merged: dict[str, tuple[Any, ...]] = {}
            for row in self._db.execute(
                "SELECT a.id, a.summary, a.severity, a.malicious, a.url, a.aliases, a.cve_ids,"
                " p.ranges, p.versions FROM affected p JOIN advisories a ON a.id = p.advisory_id"
                " WHERE p.ecosystem = ? AND p.name = ? ORDER BY a.id",
                key,
            ):
                ranges, versions = json.loads(row[7]), json.loads(row[8])
                if row[0] in merged:  # one advisory may list the package once per range
                    merged[row[0]][7].extend(ranges)
                    merged[row[0]][8].extend(versions)
                else:
                    merged[row[0]] = (
                        *row[:5],
                        json.loads(row[5]),
                        json.loads(row[6]),
                        ranges,
                        versions,
                    )
            self._cache[key] = list(merged.values())
        return self._cache[key]

    def ranges(self, ecosystem: str, name: str) -> list[tuple[list[dict[str, Any]], list[str]]]:
        return [(row[7], row[8]) for row in self._rows(ecosystem, name)]

    def match(self, ecosystem: str, name: str, version: str | None) -> list[Match]:
        """Advisories for this release, one per incident.

        Without a version only packages that are malicious as a whole are reported: anything
        else would be a guess.
        """
        hits: list[Match] = []
        for id_, summary, severity, malicious, url, aliases, cves, ranges, versions in self._rows(
            ecosystem, name
        ):
            whole = bool(malicious) and _whole_package(ranges)
            if version is None:
                if not whole:
                    continue
            elif osv_affected(ecosystem, version, ranges, versions) is not True:
                continue
            hits.append(Match(id_, summary, severity, bool(malicious), whole, url, cves, aliases))
        return _one_per_incident(hits)

    # ------------------------------------------------------------------ writing

    @classmethod
    def build(cls, path: Path, records: Iterable[Any]) -> int:
        """Create the database beside ``path`` and swap it in only when it is complete."""
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".new")
        temporary.unlink(missing_ok=True)
        db = cls(temporary)
        try:
            db._db.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;" + SCHEMA)
            count = sum(db.store(record) for record in records)
            db.set_meta("updated_at", datetime.now(UTC).isoformat())
            db._db.commit()
        except BaseException:
            db.close()
            temporary.unlink(missing_ok=True)
            raise
        db.close()
        os.replace(temporary, path)
        return count

    def store(self, record: Any) -> bool:
        """Insert or replace one OSV record; a withdrawn record is removed."""
        try:
            advisory = parse_osv(record)
        except RecordError:
            return False
        self._db.execute("DELETE FROM affected WHERE advisory_id = ?", (advisory.id,))
        self._db.execute("DELETE FROM advisories WHERE id = ?", (advisory.id,))
        if advisory.withdrawn or not advisory.packages:
            return False
        malicious = (
            advisory.id.startswith("MAL-")
            or any(a.startswith("MAL-") for a in advisory.aliases)
            or "CWE-506" in advisory.cwe_ids  # Embedded Malicious Code
        )
        self._db.execute(
            "INSERT INTO advisories VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                advisory.id,
                advisory.summary,
                advisory.severity,
                malicious,
                f"https://osv.dev/vulnerability/{advisory.id}",
                json.dumps(advisory.aliases),
                json.dumps(advisory.cve_ids),
                advisory.published_at.isoformat() if advisory.published_at else None,
            ),
        )
        self._db.executemany(
            "INSERT INTO affected VALUES (?, ?, ?, ?, ?)",
            [
                (
                    p.ecosystem,
                    p.normalized_name,
                    advisory.id,
                    json.dumps(p.ranges),
                    json.dumps(p.versions),
                )
                for p in advisory.packages
            ],
        )
        return True

    def commit(self) -> None:
        self._db.commit()
        self._cache.clear()


def _one_per_incident(hits: list[Match]) -> list[Match]:
    """GHSA, PYSEC and MAL records can describe one incident; keep the reviewed one."""
    kept: list[tuple[Match, set[str]]] = []
    for hit in sorted(hits, key=lambda m: (not m.id.startswith("GHSA-"), m.id)):
        identities = {hit.id, *hit.aliases}
        same = next((k for k in kept if k[1] & identities), None)
        if same is None:
            kept.append((hit, identities))
        else:
            same[0].malicious |= hit.malicious
            same[0].whole_package |= hit.whole_package
            same[1].update(identities)
    return [hit for hit, _ in kept]


# ----------------------------------------------------------------------- updating


def _download(client: httpx.Client, url: str, target: Any, report: Progress, label: str) -> None:
    with client.stream("GET", url) as response:
        response.raise_for_status()
        total = int(response.headers.get("content-length", 0))
        done = shown = 0
        for block in response.iter_bytes(1 << 20):
            target.write(block)
            done += len(block)
            if done - shown >= 4 << 20 or done == total:
                shown = done
                report(f"Downloading {label} advisories", done, total)


def _read_zip(file: Any, report: Progress, label: str) -> Iterator[Any]:
    with zipfile.ZipFile(file) as archive:
        members = archive.infolist()
        for index, member in enumerate(members):
            if index % 5000 == 0:
                report(f"Reading {label} advisories", index, len(members))
            if member.filename.endswith(".json") and member.file_size < 20_000_000:
                try:
                    yield json.loads(archive.read(member))
                except (ValueError, zipfile.BadZipFile):
                    continue


def _changes(client: httpx.Client, ecosystem: str) -> list[tuple[str, str]]:
    """(modified, id) of every record, newest first."""
    response = client.get(f"{OSV_EXPORT}/{ecosystem}/modified_id.csv")
    response.raise_for_status()
    return [(r[0], r[1]) for r in csv.reader(io.StringIO(response.text)) if len(r) == 2]


def update(path: Path, report: Progress, client: httpx.Client | None = None) -> str:
    """Bring the database up to date: only changed records when possible, else all of them."""
    client = client or httpx.Client(timeout=60, headers={"User-Agent": "vcr-guard"})
    with client:
        report("Checking for new advisories", 0, 0)
        changes = {eco: _changes(client, eco) for eco in ECOSYSTEMS}
        newest = {eco: rows[0][0] for eco, rows in changes.items() if rows}
        if path.exists():
            db = AdvisoryDB(path)
            try:
                since = {eco: db.meta(f"modified:{eco}") for eco in ECOSYSTEMS}
                wanted = [
                    (eco, id_)
                    for eco, rows in changes.items()
                    for modified, id_ in rows
                    if since[eco] and modified > str(since[eco])
                ]
                if all(since.values()) and len(wanted) <= MAX_INCREMENTAL:
                    _apply_changes(db, client, wanted, report)
                    for eco, value in newest.items():
                        db.set_meta(f"modified:{eco}", value)
                    db.set_meta("updated_at", datetime.now(UTC).isoformat())
                    db.commit()
                    return f"{len(wanted)} advisories changed"
            finally:
                db.close()

        def records() -> Iterator[Any]:
            for eco in ECOSYSTEMS:
                with tempfile.TemporaryFile() as file:
                    _download(client, f"{OSV_EXPORT}/{eco}/all.zip", file, report, eco)
                    yield from _read_zip(file, report, eco)

        count = AdvisoryDB.build(path, records())
        db = AdvisoryDB(path)
        for eco, value in newest.items():
            db.set_meta(f"modified:{eco}", value)
        db.commit()
        db.close()
        return f"{count} advisories stored"


def _apply_changes(
    db: AdvisoryDB, client: httpx.Client, wanted: list[tuple[str, str]], report: Progress
) -> None:
    def fetch(item: tuple[str, str]) -> Any:
        response = client.get(f"{OSV_EXPORT}/{item[0]}/{item[1]}.json")
        if response.status_code == 404:
            return None
        response.raise_for_status()
        return response.json()

    with ThreadPoolExecutor(max_workers=8) as pool:
        for index, record in enumerate(pool.map(fetch, wanted)):
            if index % 100 == 0:
                report("Reading changed advisories", index, len(wanted))
            if record is not None:
                db.store(record)
