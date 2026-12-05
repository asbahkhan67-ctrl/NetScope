"""Async SQLite (WAL Mode) Recorder & Time-Sliced Replay Storage for NetScope."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from pathlib import Path
from typing import Any, Optional

import aiosqlite

from backend.config import DB_PATH
from backend.models import ConnectionFlow, HomeLocation, SessionRecord, TracerouteResult


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    started_at REAL NOT NULL,
    ended_at REAL,
    home_city TEXT NOT NULL,
    home_country TEXT DEFAULT '',
    home_country_code TEXT DEFAULT 'XX',
    home_lat REAL NOT NULL,
    home_lng REAL NOT NULL,
    total_flows INTEGER DEFAULT 0,
    tracker_hits INTEGER DEFAULT 0,
    event_count INTEGER DEFAULT 0,
    is_demo INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    timestamp REAL NOT NULL,
    flows_json TEXT NOT NULL,
    tracker_count INTEGER DEFAULT 0,
    flow_count INTEGER DEFAULT 0,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_snapshots_session_ts
    ON snapshots(session_id, timestamp);

CREATE TABLE IF NOT EXISTS traceroutes (
    id TEXT PRIMARY KEY,
    session_id TEXT,
    target_ip TEXT NOT NULL,
    target_domain TEXT,
    app_name TEXT,
    started_at REAL NOT NULL,
    completed_at REAL,
    engine TEXT,
    hops_json TEXT NOT NULL
);
"""


class NetScopeDatabase:
    """Handles SQLite WAL recording, session CRUD, and timeline replay retrieval."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self._conn: Optional[aiosqlite.Connection] = None
        self._write_lock = asyncio.Lock()

    async def initialize(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = await aiosqlite.connect(str(self.db_path))
        self._conn.row_factory = aiosqlite.Row
        await self._conn.execute("PRAGMA foreign_keys = ON;")
        await self._conn.executescript(SCHEMA_SQL)
        # Seamlessly migrate existing databases created prior to home_country columns
        for col_sql in (
            "ALTER TABLE sessions ADD COLUMN home_country TEXT DEFAULT ''",
            "ALTER TABLE sessions ADD COLUMN home_country_code TEXT DEFAULT 'XX'",
        ):
            try:
                await self._conn.execute(col_sql)
            except Exception:
                pass
        await self._conn.commit()

    async def close(self) -> None:
        async with self._write_lock:
            if self._conn is not None:
                await self._conn.close()
                self._conn = None

    async def create_session(
        self,
        name: str,
        home: HomeLocation,
        is_demo: bool = False,
        started_at: Optional[float] = None,
    ) -> SessionRecord:
        assert self._conn is not None
        sid = f"sess-{uuid.uuid4().hex[:10]}"
        ts = started_at or time.time()
        async with self._write_lock:
            await self._conn.execute(
                """
                INSERT INTO sessions (id, name, started_at, home_city, home_country, home_country_code, home_lat, home_lng, is_demo)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sid,
                    name,
                    ts,
                    home.city,
                    home.country or "",
                    (home.country_code or "XX").upper(),
                    home.lat,
                    home.lng,
                    1 if is_demo else 0,
                ),
            )
            await self._conn.commit()
        return SessionRecord(
            id=sid,
            name=name,
            started_at=ts,
            home_city=home.city,
            home_country=home.country or "",
            home_country_code=(home.country_code or "XX").upper(),
            home_lat=home.lat,
            home_lng=home.lng,
            is_demo=is_demo,
        )

    async def append_snapshot(
        self,
        session_id: str,
        flows: list[ConnectionFlow],
        timestamp: Optional[float] = None,
    ) -> None:
        assert self._conn is not None
        ts = timestamp or time.time()
        serialized = json.dumps([f.model_dump() for f in flows])
        tracker_cnt = sum(1 for f in flows if f.category == "tracker")
        flow_cnt = len(flows)

        async with self._write_lock:
            await self._conn.execute(
                """
                INSERT INTO snapshots (session_id, timestamp, flows_json, tracker_count, flow_count)
                VALUES (?, ?, ?, ?, ?)
                """,
                (session_id, ts, serialized, tracker_cnt, flow_cnt),
            )
            await self._conn.execute(
                """
                UPDATE sessions
                SET ended_at = ?,
                    event_count = event_count + 1,
                    total_flows = MAX(total_flows, ?),
                    tracker_hits = MAX(tracker_hits, ?)
                WHERE id = ?
                """,
                (ts, flow_cnt, tracker_cnt, session_id),
            )
            await self._conn.commit()

    async def finish_session(self, session_id: str) -> Optional[SessionRecord]:
        assert self._conn is not None
        now = time.time()
        async with self._write_lock:
            await self._conn.execute(
                "UPDATE sessions SET ended_at = COALESCE(ended_at, ?) WHERE id = ?",
                (now, session_id),
            )
            await self._conn.commit()
        return await self.get_session(session_id)

    async def list_sessions(self) -> list[SessionRecord]:
        assert self._conn is not None
        cursor = await self._conn.execute(
            "SELECT * FROM sessions ORDER BY started_at DESC LIMIT 50"
        )
        rows = await cursor.fetchall()
        results: list[SessionRecord] = []
        for r in rows:
            ended = r["ended_at"]
            started = r["started_at"]
            dur = max(0.0, (ended - started)) if ended else 0.0
            keys = set(r.keys())
            results.append(
                SessionRecord(
                    id=r["id"],
                    name=r["name"],
                    started_at=started,
                    ended_at=ended,
                    duration_sec=round(dur, 1),
                    home_city=r["home_city"],
                    home_country=(r["home_country"] or "") if "home_country" in keys else "",
                    home_country_code=(r["home_country_code"] or "XX") if "home_country_code" in keys else "XX",
                    home_lat=r["home_lat"],
                    home_lng=r["home_lng"],
                    total_flows=r["total_flows"] or 0,
                    tracker_hits=r["tracker_hits"] or 0,
                    event_count=r["event_count"] or 0,
                    is_demo=bool(r["is_demo"]),
                )
            )
        return results

    async def get_session(self, session_id: str) -> Optional[SessionRecord]:
        assert self._conn is not None
        cursor = await self._conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,))
        r = await cursor.fetchone()
        if not r:
            return None
        ended = r["ended_at"]
        started = r["started_at"]
        dur = max(0.0, (ended - started)) if ended else 0.0
        keys = set(r.keys())
        return SessionRecord(
            id=r["id"],
            name=r["name"],
            started_at=started,
            ended_at=ended,
            duration_sec=round(dur, 1),
            home_city=r["home_city"],
            home_country=(r["home_country"] or "") if "home_country" in keys else "",
            home_country_code=(r["home_country_code"] or "XX") if "home_country_code" in keys else "XX",
            home_lat=r["home_lat"],
            home_lng=r["home_lng"],
            total_flows=r["total_flows"] or 0,
            tracker_hits=r["tracker_hits"] or 0,
            event_count=r["event_count"] or 0,
            is_demo=bool(r["is_demo"]),
        )

    async def get_session_timeline(self, session_id: str) -> dict[str, Any]:
        """Return session metadata + chronological frames for smooth Zoom Earth replay."""
        assert self._conn is not None
        session = await self.get_session(session_id)
        if not session:
            return {"error": "Session not found"}

        cursor = await self._conn.execute(
            """
            SELECT id, timestamp, flows_json, tracker_count, flow_count
            FROM snapshots
            WHERE session_id = ?
            ORDER BY timestamp ASC
            """,
            (session_id,),
        )
        rows = await cursor.fetchall()
        frames = []
        for r in rows:
            try:
                flows = json.loads(r["flows_json"])
            except Exception:
                flows = []
            frames.append(
                {
                    "id": r["id"],
                    "timestamp": r["timestamp"],
                    "flow_count": r["flow_count"],
                    "tracker_count": r["tracker_count"],
                    "flows": flows,
                }
            )
        return {"session": session.model_dump(), "frames": frames}

    async def delete_session(self, session_id: str) -> bool:
        assert self._conn is not None
        async with self._write_lock:
            await self._conn.execute("DELETE FROM traceroutes WHERE session_id = ?", (session_id,))
            await self._conn.execute("DELETE FROM snapshots WHERE session_id = ?", (session_id,))
            cur = await self._conn.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
            await self._conn.commit()
            return cur.rowcount > 0

    async def save_traceroute(
        self, trace: TracerouteResult, session_id: Optional[str] = None
    ) -> None:
        assert self._conn is not None
        async with self._write_lock:
            await self._conn.execute(
                """
                INSERT OR REPLACE INTO traceroutes
                (id, session_id, target_ip, target_domain, app_name, started_at, completed_at, engine, hops_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    trace.id,
                    session_id,
                    trace.target_ip,
                    trace.target_domain,
                    trace.app_name,
                    trace.started_at,
                    trace.completed_at,
                    trace.engine,
                    json.dumps([h.model_dump() for h in trace.hops]),
                ),
            )
            await self._conn.commit()

    async def has_demo_session(self) -> bool:
        assert self._conn is not None
        cur = await self._conn.execute("SELECT COUNT(*) AS c FROM sessions WHERE is_demo = 1")
        row = await cur.fetchone()
        return bool(row and row["c"] > 0)
