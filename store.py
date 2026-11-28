"""Conversation context (memory only) and usage accounting (SQLite).

Privacy: screenshots are never stored. A conversation keeps only the redacted text the user
approved plus the result we returned, so follow-up questions stay grounded. It expires after
SOURCEWISE_CONVERSATION_TTL_S and can be deleted at any time with DELETE /v1/conversations/{id}.
"""
from __future__ import annotations

import hashlib
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path


@dataclass
class ConversationContext:
    conversation_id: str
    mode: str
    approved_text: str
    result_json: str
    had_image: bool
    updated: float = field(default_factory=time.time)


class ConversationStore:
    def __init__(self, ttl_s: int, max_items: int = 5000):
        self.ttl_s, self.max_items = ttl_s, max_items
        self._items: dict[str, ConversationContext] = {}
        self._lock = threading.Lock()

    def put(self, ctx: ConversationContext) -> None:
        with self._lock:
            self._sweep()
            self._items[ctx.conversation_id] = ctx
            if len(self._items) > self.max_items:
                oldest = min(self._items.values(), key=lambda c: c.updated)
                self._items.pop(oldest.conversation_id, None)

    def get(self, cid: str) -> ConversationContext | None:
        with self._lock:
            self._sweep()
            ctx = self._items.get(cid)
            if ctx:
                ctx.updated = time.time()
            return ctx

    def delete(self, cid: str) -> bool:
        with self._lock:
            return self._items.pop(cid, None) is not None

    def _sweep(self) -> None:
        cutoff = time.time() - self.ttl_s
        for cid in [c for c, v in self._items.items() if v.updated < cutoff]:
            del self._items[cid]


def token_fingerprint(token: str | None) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:12] if token else "anonymous"


class UsageStore:
    """One row per AI call. Holds no content: only counts, cost, mode, platform and timing."""

    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock:
            self._conn.execute(
                """CREATE TABLE IF NOT EXISTS usage (
                    ts TEXT NOT NULL, day TEXT NOT NULL, endpoint TEXT, platform TEXT, client_version TEXT,
                    mode TEXT, model TEXT, caller TEXT, status TEXT, input_tokens INTEGER, output_tokens INTEGER,
                    cache_read_tokens INTEGER, cache_write_tokens INTEGER, web_searches INTEGER,
                    web_fetches INTEGER, cost_usd REAL, latency_ms INTEGER)"""
            )
            self._conn.execute("CREATE INDEX IF NOT EXISTS usage_day ON usage(day)")
            self._conn.commit()

    def record(self, **row) -> None:
        now = datetime.now(timezone.utc)
        row = {"ts": now.isoformat(timespec="seconds"), "day": now.date().isoformat(), **row}
        cols = ",".join(row)
        with self._lock:
            self._conn.execute(f"INSERT INTO usage ({cols}) VALUES ({','.join('?' * len(row))})", list(row.values()))
            self._conn.commit()

    def spent_today(self) -> float:
        day = datetime.now(timezone.utc).date().isoformat()
        with self._lock:
            (v,) = self._conn.execute("SELECT COALESCE(SUM(cost_usd),0) FROM usage WHERE day=?", (day,)).fetchone()
        return float(v)

    def report(self, days: int = 30, caller: str | None = None) -> dict:
        where, args = "WHERE day >= date('now', ?)", [f"-{days} day"]
        if caller:
            where += " AND caller = ?"
            args.append(caller)
        q = (f"SELECT {{g}}, COUNT(*), SUM(input_tokens), SUM(output_tokens), SUM(web_searches), "
             f"ROUND(SUM(cost_usd), 4) FROM usage {where} GROUP BY {{g}} ORDER BY {{g}}")
        keys = ["requests", "input_tokens", "output_tokens", "web_searches", "cost_usd"]
        out: dict = {"days": days}
        with self._lock:
            for g in ("day", "platform", "mode", "endpoint"):
                out[f"by_{g}"] = [dict(zip([g, *keys], r)) for r in self._conn.execute(q.format(g=g), args)]
            tot = self._conn.execute(
                f"SELECT COUNT(*), SUM(input_tokens), SUM(output_tokens), SUM(web_searches), "
                f"ROUND(SUM(cost_usd), 4) FROM usage {where}", args).fetchone()
        out["totals"] = dict(zip(keys, [v or 0 for v in tot]))
        return out
