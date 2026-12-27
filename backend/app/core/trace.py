"""Per-request execution trace: SQL statements and LLM calls.

Enabled by the chat route only. A ``ContextVar`` holds the active trace so the
engine-level SQLAlchemy listeners and the LLM wrapper can append to it without
threading a parameter through the pipeline.
"""

from __future__ import annotations

import re
import time
from contextvars import ContextVar
from dataclasses import asdict, dataclass, field
from typing import Any

from sqlalchemy import Engine, event

from app.llm.providers import LLMProvider, LLMResult

_active: ContextVar[RequestTrace | None] = ContextVar("request_trace", default=None)

_TABLE_RE = re.compile(r"\b(?:FROM|JOIN|UPDATE|INTO)\s+\"?([a-zA-Z_][a-zA-Z0-9_]*)\"?", re.I)
_SQL_KEYWORDS = {"select", "lateral", "unnest", "generate_series", "values"}


@dataclass
class SqlCall:
    statement: str
    tables: list[str]
    duration_ms: float
    rows: int | None


@dataclass
class LlmCall:
    provider: str
    model: str
    endpoint: str | None
    system_prompt_chars: int
    user_prompt_chars: int
    duration_ms: float
    truncated: bool
    error: str | None = None


@dataclass
class RequestTrace:
    sql: list[SqlCall] = field(default_factory=list)
    llm: list[LlmCall] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        tables = sorted({t for call in self.sql for t in call.tables})
        return {
            "sql_count": len(self.sql),
            "sql_ms": round(sum(c.duration_ms for c in self.sql), 1),
            "tables": tables,
            "sql": [asdict(c) for c in self.sql],
            "llm": [asdict(c) for c in self.llm],
        }


def start_trace() -> RequestTrace:
    trace = RequestTrace()
    _active.set(trace)
    return trace


def stop_trace() -> None:
    _active.set(None)


def _tables(statement: str) -> list[str]:
    seen: list[str] = []
    for name in _TABLE_RE.findall(statement):
        lowered = name.lower()
        if lowered not in _SQL_KEYWORDS and lowered not in seen:
            seen.append(lowered)
    return seen


def install_sql_listeners(engine: Engine) -> None:
    """Record every statement executed on ``engine`` while a trace is active."""

    @event.listens_for(engine, "before_cursor_execute")
    def _before(conn: Any, cursor: Any, statement: str, params: Any, context: Any, many: bool) -> None:  # noqa: ARG001
        if _active.get() is not None:
            conn.info["_trace_started"] = time.perf_counter()

    @event.listens_for(engine, "after_cursor_execute")
    def _after(conn: Any, cursor: Any, statement: str, params: Any, context: Any, many: bool) -> None:  # noqa: ARG001
        trace = _active.get()
        started = conn.info.pop("_trace_started", None)
        if trace is None or started is None:
            return
        rowcount = getattr(cursor, "rowcount", None)
        trace.sql.append(
            SqlCall(
                statement=" ".join(statement.split())[:600],
                tables=_tables(statement),
                duration_ms=round((time.perf_counter() - started) * 1000, 2),
                rows=rowcount if isinstance(rowcount, int) and rowcount >= 0 else None,
            )
        )


class TracingLLM:
    """Wraps an ``LLMProvider`` and records each ``generate`` call on the active trace."""

    def __init__(self, inner: LLMProvider) -> None:
        self._inner = inner
        self.provider = inner.provider
        self.model = inner.model

    def _endpoint(self) -> str | None:
        client = getattr(self._inner, "_client", None)
        base = getattr(client, "base_url", None)
        if base is not None:
            return f"{base}".rstrip("/") + "/chat/completions"
        if self.provider == "gemini":
            return "generativelanguage.googleapis.com"
        return None

    def generate(self, system: str, user: str) -> LLMResult:
        started = time.perf_counter()
        call = LlmCall(
            provider=self.provider,
            model=self.model,
            endpoint=self._endpoint(),
            system_prompt_chars=len(system),
            user_prompt_chars=len(user),
            duration_ms=0.0,
            truncated=False,
        )
        try:
            result = self._inner.generate(system, user)
        except Exception as exc:
            call.error = f"{type(exc).__name__}: {exc}"
            raise
        else:
            call.truncated = result.truncated
            return result
        finally:
            call.duration_ms = round((time.perf_counter() - started) * 1000, 1)
            trace = _active.get()
            if trace is not None:
                trace.llm.append(call)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)
