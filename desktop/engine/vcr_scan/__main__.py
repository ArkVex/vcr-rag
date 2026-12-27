"""Command line used by the desktop app; also usable on its own.

Progress is written to stdout as one JSON object per line.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import httpx

import vcr_scan  # noqa: F401 - makes the shared backend code importable


def emit(event: str, **data: Any) -> None:
    print(json.dumps({"event": event, **data}), flush=True)


def progress(message: str, done: int, total: int) -> None:
    emit("progress", message=message, done=done, total=total)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vcr-scan")
    commands = parser.add_subparsers(dest="command", required=True)
    update_args = commands.add_parser("update", help="download or refresh the advisories")
    scan_args = commands.add_parser("scan", help="scan folders for affected libraries")
    for sub in (update_args, scan_args):
        sub.add_argument("--db", type=Path, required=True)
    scan_args.add_argument("--out", type=Path, required=True)
    scan_args.add_argument("--online", action="store_true", help="ask npm and PyPI for releases")
    scan_args.add_argument("roots", nargs="*", type=Path)
    args = parser.parse_args(argv)

    from vcr_scan.advisories import AdvisoryDB, update

    if args.command == "update":
        try:
            emit("done", message=update(args.db, progress))
        except (httpx.HTTPError, OSError, ValueError) as exc:
            emit("error", message=f"The advisories could not be updated ({type(exc).__name__}).")
            return 1
        return 0

    from vcr_scan.finder import GLOBAL_FOLDERS
    from vcr_scan.report import scan

    if not args.db.is_file():
        emit("error", message="The security database has not been downloaded yet.")
        return 2
    roots = [r.expanduser().resolve() for r in args.roots] or [
        Path.home(),
        *(Path(p) for p in GLOBAL_FOLDERS if os.path.isdir(p)),
    ]
    registry = client = None
    if args.online:
        from app.review.registry import Registry, default_registry_client

        client = default_registry_client()
        registry = Registry(client)
    db = AdvisoryDB(args.db)
    try:
        result = scan(roots, db, progress, registry=registry)
    finally:
        db.close()
        if client is not None:
            client.close()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.out.with_suffix(".new")
    temporary.write_text(json.dumps(result), encoding="utf-8")
    os.replace(temporary, args.out)
    emit("done", message=f"{result['totals']['projects']} projects checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
