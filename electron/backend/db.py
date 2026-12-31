"""SQLite persistence layer for ROZETTA desktop."""

from __future__ import annotations

import json
import time
import uuid

import aiosqlite

from rozetta.utils.files import LIMIT, home, private_home, safe_name

DB_PATH = home() / "app.db"
FILES_DIR = home() / "files"

_SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS sessions (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    created_at  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    provider    TEXT NOT NULL DEFAULT 'anthropic',
    model       TEXT,
    tokens_in   INTEGER NOT NULL DEFAULT 0,
    tokens_out  INTEGER NOT NULL DEFAULT 0,
    cost        REAL    NOT NULL DEFAULT 0.0
);

CREATE TABLE IF NOT EXISTS messages (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL,
    role        TEXT NOT NULL,
    content     TEXT NOT NULL,
    created_at  REAL NOT NULL,
    meta        TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS events (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL,
    msg_id      TEXT,
    type        TEXT NOT NULL,
    data        TEXT NOT NULL,
    created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_state (
    session_id  TEXT PRIMARY KEY,
    messages    TEXT NOT NULL,
    updated_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
    id          TEXT PRIMARY KEY,
    session_id  TEXT NOT NULL,
    msg_id      TEXT,
    filename    TEXT NOT NULL,
    path        TEXT NOT NULL,
    size        INTEGER NOT NULL DEFAULT 0,
    created_at  REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_events_session   ON events(session_id, created_at);
CREATE INDEX IF NOT EXISTS idx_files_session    ON files(session_id);
"""


async def init_db() -> None:
    private_home()
    DB_PATH.touch(mode=0o600, exist_ok=True)
    DB_PATH.chmod(0o600)
    FILES_DIR.mkdir(parents=True, exist_ok=True)
    async with aiosqlite.connect(DB_PATH) as db:
        await db.executescript(_SCHEMA)
        columns = {r[1] for r in await db.execute_fetchall("PRAGMA table_info(sessions)")}
        for column in ("allow_run_target", "allow_network"):
            if column not in columns:
                await db.execute(f"ALTER TABLE sessions ADD COLUMN {column} INTEGER DEFAULT 0")
        await db.commit()


# ── Sessions ──────────────────────────────────────────────────────────────────


async def create_session(
    provider: str = "anthropic",
    model: str | None = None,
    name: str = "New session",
) -> dict:
    sid = str(uuid.uuid4())
    now = time.time()
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "INSERT INTO sessions(id,name,created_at,updated_at,provider,model) VALUES(?,?,?,?,?,?)",
            (sid, name, now, now, provider, model),
        )
        await db.commit()
    return _session_row(sid, name, now, now, provider, model, 0, 0, 0.0)


def _session_row(sid, name, created, updated, provider, model, ti, to_, cost):
    return {
        "id": sid,
        "name": name,
        "created_at": created,
        "updated_at": updated,
        "provider": provider,
        "model": model,
        "tokens_in": ti,
        "tokens_out": to_,
        "cost": cost,
    }


def session_row(row):
    data = dict(row)
    if data["cost"] < 0:
        data["cost"] = None
    return data


async def get_sessions() -> list[dict]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute("SELECT * FROM sessions ORDER BY updated_at DESC")
        return [session_row(r) for r in await cur.fetchall()]


async def get_session(sid: str) -> dict | None:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute("SELECT * FROM sessions WHERE id=?", (sid,))
        row = await cur.fetchone()
        return session_row(row) if row else None


async def rename_session(sid: str, name: str) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "UPDATE sessions SET name=?,updated_at=? WHERE id=?",
            (name, time.time(), sid),
        )
        await db.commit()


async def touch_session(sid: str) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("UPDATE sessions SET updated_at=? WHERE id=?", (time.time(), sid))
        await db.commit()


async def permissions(sid, run, network):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "UPDATE sessions SET allow_run_target=?,allow_network=? WHERE id=?", (run, network, sid)
        )
        await db.commit()


async def add_usage(sid: str, tokens_in: int, tokens_out: int, cost: float | None) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "UPDATE sessions SET tokens_in=tokens_in+?,tokens_out=tokens_out+?,cost=CASE WHEN cost<0 OR ? IS NULL THEN -1 ELSE cost+? END,updated_at=? WHERE id=?",
            (tokens_in, tokens_out, cost, cost, time.time(), sid),
        )
        await db.commit()


async def delete_session(sid: str) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        for table in ("messages", "events", "agent_state", "files"):
            await db.execute(f"DELETE FROM {table} WHERE session_id=?", (sid,))
        await db.execute("DELETE FROM sessions WHERE id=?", (sid,))
        await db.commit()


# ── Messages ──────────────────────────────────────────────────────────────────


async def add_message(
    sid: str,
    role: str,
    content: str,
    meta: dict | None = None,
    msg_id: str | None = None,
) -> str:
    mid = msg_id or str(uuid.uuid4())
    now = time.time()
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "INSERT INTO messages(id,session_id,role,content,created_at,meta) VALUES(?,?,?,?,?,?)",
            (mid, sid, role, content, now, json.dumps(meta or {})),
        )
        await db.execute("UPDATE sessions SET updated_at=? WHERE id=?", (now, sid))
        await db.commit()
    return mid


async def update_message(mid: str, content: str, meta: dict | None = None) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        if meta is not None:
            await db.execute(
                "UPDATE messages SET content=?,meta=? WHERE id=?",
                (content, json.dumps(meta), mid),
            )
        else:
            await db.execute("UPDATE messages SET content=? WHERE id=?", (content, mid))
        await db.commit()


async def get_messages(sid: str) -> list[dict]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute(
            "SELECT * FROM messages WHERE session_id=? ORDER BY created_at ASC", (sid,)
        )
        rows = await cur.fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["meta"] = json.loads(d.get("meta") or "{}")
        result.append(d)
    return result


# ── Events (tool calls, thinking, etc.) ───────────────────────────────────────


async def add_event(
    sid: str,
    etype: str,
    data: dict,
    msg_id: str | None = None,
) -> str:
    eid = str(uuid.uuid4())
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "INSERT INTO events(id,session_id,msg_id,type,data,created_at) VALUES(?,?,?,?,?,?)",
            (eid, sid, msg_id, etype, json.dumps(data), time.time()),
        )
        await db.commit()
    return eid


async def get_events(sid: str) -> list[dict]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute(
            "SELECT * FROM events WHERE session_id=? ORDER BY created_at ASC", (sid,)
        )
        rows = await cur.fetchall()
    result = []
    for r in rows:
        d = dict(r)
        d["data"] = json.loads(d["data"])
        result.append(d)
    return result


# ── Agent state (for resumption) ──────────────────────────────────────────────


async def save_agent_state(sid: str, messages: list) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "INSERT OR REPLACE INTO agent_state(session_id,messages,updated_at) VALUES(?,?,?)",
            (sid, json.dumps(messages), time.time()),
        )
        await db.commit()


async def load_agent_state(sid: str) -> list | None:
    async with aiosqlite.connect(DB_PATH) as db:
        cur = await db.execute("SELECT messages FROM agent_state WHERE session_id=?", (sid,))
        row = await cur.fetchone()
        return json.loads(row[0]) if row else None


# ── Files ─────────────────────────────────────────────────────────────────────


async def save_file(
    sid: str,
    filename: str,
    data: bytes,
    msg_id: str | None = None,
) -> dict:
    if len(data) > LIMIT:
        raise ValueError("Upload too large")
    filename = safe_name(filename)
    sid = str(uuid.UUID(sid))
    fid = str(uuid.uuid4())
    dest_dir = FILES_DIR / sid
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"{fid}_{filename}"
    dest.write_bytes(data)
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute(
            "INSERT INTO files(id,session_id,msg_id,filename,path,size,created_at) VALUES(?,?,?,?,?,?,?)",
            (fid, sid, msg_id, filename, str(dest), len(data), time.time()),
        )
        await db.commit()
    return {"id": fid, "filename": filename, "path": str(dest), "size": len(data)}


async def get_files(sid: str) -> list[dict]:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute(
            "SELECT * FROM files WHERE session_id=? ORDER BY created_at ASC", (sid,)
        )
        return [dict(r) for r in await cur.fetchall()]


# ── Settings ──────────────────────────────────────────────────────────────────


async def get_setting(key: str, default: str | None = None) -> str | None:
    async with aiosqlite.connect(DB_PATH) as db:
        cur = await db.execute("SELECT value FROM settings WHERE key=?", (key,))
        row = await cur.fetchone()
        return row[0] if row else default


async def set_setting(key: str, value: str) -> None:
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)", (key, value))
        await db.commit()


async def get_all_settings() -> dict:
    async with aiosqlite.connect(DB_PATH) as db:
        db.row_factory = aiosqlite.Row
        cur = await db.execute("SELECT key,value FROM settings")
        return {r["key"]: r["value"] for r in await cur.fetchall()}
