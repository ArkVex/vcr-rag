"""Offline scanner: finds compromised and vulnerable libraries in every project on a computer.

Shares the version, lockfile and remedy code of ``backend/app`` and needs no server.
"""

import sys
from pathlib import Path

_BACKEND = Path(__file__).resolve().parents[3] / "backend"
if _BACKEND.is_dir() and str(_BACKEND) not in sys.path:  # source checkout; bundled otherwise
    sys.path.insert(0, str(_BACKEND))
