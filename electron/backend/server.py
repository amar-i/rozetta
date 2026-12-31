"""FastAPI backend for ROZETTA desktop - SSE streaming, agent integration."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
import threading
import time
import uuid
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated

import uvicorn
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

if __package__:
    from . import db
else:
    import db

from fastapi import Request, Response

from rozetta.core.policy import Policy
from rozetta.core.providers import PRICES
from rozetta.utils.files import LIMIT

TOKEN = os.environ.pop("ROZETTA_TOKEN", "")
PORT = 7432
MODEL_COSTS = {
    name: {"input": rates[0] / 1e6, "output": rates[1] / 1e6} for name, rates in PRICES.items()
}


PROVIDER_DEFAULT_MODEL = {
    "openai": "gpt-5.4-mini",
    "anthropic": "claude-opus-5-6",
}

TEXT_SUFFIXES = {
    ".java",
    ".py",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".js",
    ".ts",
    ".rb",
    ".go",
    ".rs",
    ".txt",
    ".md",
    ".json",
    ".xml",
    ".yaml",
    ".yml",
    ".toml",
}

# session_id -> threading.Event (set to cancel)
_cancel_flags: dict[str, threading.Event] = {}

# ── App ───────────────────────────────────────────────────────────────────────


@asynccontextmanager
async def _lifespan(app: FastAPI):
    if not TOKEN:
        raise RuntimeError("ROZETTA_TOKEN is required")
    await db.init_db()
    yield


app = FastAPI(title="ROZETTA", version="2.1.0", lifespan=_lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["null"],
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def authenticate(request: Request, call_next):
    h = request.headers
    if h.getlist("host") != [f"127.0.0.1:{PORT}"]:
        return Response(status_code=400)
    if h.getlist("origin") not in ([], ["null"]):
        return Response(status_code=403)
    preflight = (
        request.method == "OPTIONS" and "access-control-request-method" in h and "origin" in h
    )
    if request.url.path != "/health" and not preflight:
        supplied = h.get("x-rozetta-token", "")
        if not TOKEN or not secrets.compare_digest(supplied.encode(), TOKEN.encode()):
            return Response(status_code=401)
    if request.method in {"POST", "PUT", "PATCH"} and request.url.path.endswith("/message"):
        length = h.get("content-length", "")
        if not length.isdecimal() or len(length) > 12 or int(length) > LIMIT + 1024 * 1024:
            return Response(status_code=413)
    return await call_next(request)


@app.get("/health")
async def health():
    return {"ok": True, "version": "2.1.0"}


# ── Sessions ──────────────────────────────────────────────────────────────────


class CreateSessionReq(BaseModel):
    provider: str = "anthropic"
    model: str | None = None


@app.post("/sessions")
async def api_create_session(req: CreateSessionReq):
    return await db.create_session(provider=req.provider, model=req.model)


@app.get("/sessions")
async def api_list_sessions():
    return await db.get_sessions()


@app.get("/sessions/{sid}")
async def api_get_session(sid: str):
    s = await db.get_session(sid)
    if not s:
        raise HTTPException(404, "Session not found")
    messages = await db.get_messages(sid)
    events = await db.get_events(sid)
    files = await db.get_files(sid)
    return {**s, "messages": messages, "events": events, "files": files}


@app.delete("/sessions/{sid}")
async def api_delete_session(sid: str):
    await db.delete_session(sid)
    return {"ok": True}


class RenameReq(BaseModel):
    name: str


@app.patch("/sessions/{sid}/name")
async def api_rename_session(sid: str, req: RenameReq):
    await db.rename_session(sid, req.name)
    return {"ok": True}


# ── Stop ──────────────────────────────────────────────────────────────────────


@app.post("/sessions/{sid}/stop")
async def api_stop(sid: str):
    flag = _cancel_flags.get(sid)
    if flag:
        flag.set()
        return {"ok": True, "stopped": True}
    return {"ok": True, "stopped": False}


# ── Send message (streaming) ──────────────────────────────────────────────────


@app.post("/sessions/{sid}/message")
async def api_send_message(
    sid: str,
    text: str = Form(default=""),
    allow_run_target: bool = Form(False),
    allow_network: bool = Form(False),
    files: Annotated[list[UploadFile] | None, File()] = None,
):
    session = await db.get_session(sid)
    if not session:
        raise HTTPException(404, "Session not found")

    # Cancel any active task
    old_flag = _cancel_flags.pop(sid, None)
    if old_flag:
        old_flag.set()
        await asyncio.sleep(0.15)

    # Save uploaded files
    saved_files: list[dict] = []
    remaining = LIMIT
    for f in files or []:
        data = await f.read(remaining + 1)
        remaining -= len(data)
        if remaining < 0:
            raise HTTPException(413, "Maximum total upload is 50 MiB")
        saved = await db.save_file(sid, f.filename or "file", data)
        saved_files.append(saved)

    await db.permissions(sid, allow_run_target, allow_network)
    # User message
    file_metas = [
        {"id": f["id"], "filename": f["filename"], "size": f["size"]} for f in saved_files
    ]
    user_content = text.strip() or (saved_files[0]["filename"] if saved_files else "(empty)")
    user_mid = await db.add_message(sid, "user", user_content, {"files": file_metas})

    # Auto-name session from first message
    existing = await db.get_messages(sid)
    if len(existing) == 1:
        name = _auto_name(text, [f["filename"] for f in saved_files])
        await db.rename_session(sid, name)

    # Resolve provider + model + keys
    settings = await db.get_all_settings()
    provider = session["provider"] or settings.get("provider", "anthropic")
    model = (
        session["model"]
        or settings.get(f"model_{provider}")
        or PROVIDER_DEFAULT_MODEL.get(provider)
    )
    openai_key = settings.get("openai_api_key") or os.environ.get("OPENAI_API_KEY", "")
    anthropic_key = settings.get("anthropic_api_key") or os.environ.get("ANTHROPIC_API_KEY", "")

    cancel = threading.Event()
    _cancel_flags[sid] = cancel

    async def generate():
        try:
            async for event in _stream_agent(
                sid=sid,
                user_mid=user_mid,
                text=text,
                saved_files=saved_files,
                provider=provider,
                model=model or "gpt-5.4-mini",
                openai_key=openai_key,
                anthropic_key=anthropic_key,
                policy=Policy(allow_run_target, allow_network),
                cancel=cancel,
            ):
                yield f"data: {json.dumps(event)}\n\n"
        except Exception as exc:
            yield f"data: {json.dumps({'type': 'error', 'error': type(exc).__name__})}\n\n"
        finally:
            if _cancel_flags.get(sid) is cancel:
                _cancel_flags.pop(sid, None)
            yield f"data: {json.dumps({'type': 'done'})}\n\n"

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def _stream_agent(
    sid: str,
    user_mid: str,
    text: str,
    saved_files: list[dict],
    provider: str,
    model: str,
    openai_key: str,
    anthropic_key: str,
    policy: Policy,
    cancel: threading.Event,
) -> AsyncGenerator[dict, None]:
    queue: asyncio.Queue = asyncio.Queue()
    loop = asyncio.get_event_loop()

    def emit(event: dict) -> None:
        asyncio.run_coroutine_threadsafe(queue.put(event), loop)

    # Pre-create the assistant message placeholder so it can be streamed into
    asst_mid = str(uuid.uuid4())

    def worker() -> None:
        try:
            from rozetta.core.config import Config
            from rozetta.core.providers import create_provider

            config = Config.load(
                provider=provider, model=model, policy=policy, session_id=sid, log_attempts=True
            )
            llm = create_provider(
                provider,
                model,
                openai_api_key=openai_key or None,
                anthropic_api_key=anthropic_key or None,
            )

            llm.desktop = True
            # Expand archives - extract zip/tar/gz and add contents to saved_files
            expanded_files = _expand_archives(
                saved_files, lambda msg: emit({"type": "thinking", "content": msg})
            )

            # Detect binary vs text/chat
            binary_path: str | None = None
            for f in expanded_files:
                p = Path(f["path"])
                if p.exists() and _is_binary(p):
                    binary_path = f["path"]
                    break

            if binary_path:
                _run_binary_solve(
                    sid,
                    user_mid,
                    asst_mid,
                    text,
                    expanded_files,
                    binary_path,
                    llm,
                    config,
                    emit,
                    cancel,
                    loop,
                )
            else:
                _run_chat(
                    sid,
                    user_mid,
                    asst_mid,
                    text,
                    expanded_files,
                    llm,
                    config,
                    emit,
                    cancel,
                    loop,
                )

        except Exception as exc:
            emit(
                {
                    "type": "error",
                    "error": f"Analysis failed ({type(exc).__name__}). Check provider settings.",
                }
            )
        finally:
            emit(None)  # sentinel

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()

    while True:
        if cancel.is_set():
            yield {"type": "cancelled"}
            break
        try:
            ev = await asyncio.wait_for(queue.get(), timeout=0.3)
        except TimeoutError:
            continue
        if ev is None:
            break
        # Persist every event under the assistant message ID so renderSession
        # can look them up by assistant msg.id on reload
        await db.add_event(sid, ev.get("type", "?"), ev, asst_mid)
        yield ev


def _run_binary_solve(
    sid,
    user_mid,
    asst_mid,
    text,
    saved_files,
    binary_path,
    llm,
    config,
    emit,
    cancel,
    loop,
) -> None:
    from rozetta.core.agent import RozettaAgent
    from rozetta.utils.truncate import strip_ansi

    agent = RozettaAgent(llm, config)
    file_names = [f["filename"] for f in saved_files]
    # Build a richer goal that mentions all extracted files so the agent knows what it has
    goal = _build_binary_goal(text, file_names)
    if any(f.get("_from_archive") for f in saved_files):
        archive_contents = [f["filename"] for f in saved_files if f.get("_from_archive")]
        goal += f"\n\n[Archive extracted - available files: {', '.join(archive_contents)}]"

    def on_step(event: dict) -> None:
        if cancel.is_set():
            raise InterruptedError("Cancelled")
        etype = event.get("type", "")
        if etype == "tool_call":
            # Sanitise output before forwarding
            if "output" in event:
                event = dict(event)
                event["output"] = strip_ansi(event["output"])[:1500]
        emit(event)

    history = asyncio.run_coroutine_threadsafe(db.load_agent_state(sid), loop).result(timeout=5)
    result = agent.solve(binary_path, goal, on_step=on_step, history=history)

    solved = result.get("solved", False)
    solution = result.get("solution") or ""
    explanation = result.get("explanation") or ""
    steps = result.get("steps", 0)
    duration = result.get("duration", 0)

    answer = (
        solution
        or result.get("error")
        or f"Analysis complete ({steps} steps) - no definitive flag found."
    )
    if explanation:
        answer += f"\n\n{explanation}"

    asyncio.run_coroutine_threadsafe(db.save_agent_state(sid, agent.messages), loop).result(
        timeout=5
    )

    # Persist assistant message
    asyncio.run_coroutine_threadsafe(
        db.add_message(
            sid,
            "assistant",
            answer,
            {"solved": solved, "steps": steps, "duration": duration},
            msg_id=asst_mid,
        ),
        loop,
    ).result(timeout=10)

    tokens_in, tokens_out, cost = llm.tokens_in, llm.tokens_out, llm.cost
    asyncio.run_coroutine_threadsafe(db.add_usage(sid, tokens_in, tokens_out, cost), loop).result(
        timeout=5
    )

    emit(
        {
            "type": "usage",
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "cost": cost,
            "model": config.model,
        }
    )


def _run_chat(
    sid,
    user_mid,
    asst_mid,
    text,
    saved_files,
    llm,
    config,
    emit,
    cancel,
    loop,
) -> None:
    from rozetta.core.chat_agent import ChatAgent
    from rozetta.utils.truncate import strip_ansi

    session_files = asyncio.run_coroutine_threadsafe(db.get_files(sid), loop).result(timeout=5) or []
    agent = ChatAgent(llm, config, binary_path=_latest_binary(session_files))

    # Restore agent message history for continuity
    saved_state = asyncio.run_coroutine_threadsafe(db.load_agent_state(sid), loop).result(timeout=5)
    if saved_state:
        agent.messages = saved_state

    # Build prompt including any text file contents from this message
    prompt = text or ""
    for f in saved_files:
        p = Path(f["path"])
        if p.exists() and not _is_archive(p) and not _is_binary(p):
            try:
                content = p.read_text(encoding="utf-8", errors="replace")[:40_000]
                prompt += f"\n\nFile `{f['filename']}`:\n```\n{content}\n```"
            except OSError:
                pass

    # If this is a follow-up (no new files) and we have prior session files, re-attach
    # text files (e.g. encoding scripts, source code) so the agent still has them in context
    if not saved_files:
        for f in session_files:
            p = Path(f.get("path", ""))
            if p.exists() and not _is_archive(p) and not _is_binary(p):
                try:
                    content = p.read_text(encoding="utf-8", errors="replace")[:20_000]
                    prompt += (
                        f"\n\n[Previously uploaded] File `{f['filename']}`:\n```\n{content}\n```"
                    )
                except OSError:
                    pass

    def on_step(event: dict) -> None:
        if cancel.is_set():
            raise InterruptedError("Cancelled")
        etype = event.get("type", "")
        if etype == "tool_call":
            if "output" in event:
                event = dict(event)
                event["output"] = strip_ansi(event["output"])[:1500]
        emit(event)

    result = agent.send(prompt, on_step=on_step)
    answer = result.get("solution") or result.get("error") or ""

    # Persist agent state for next turn
    asyncio.run_coroutine_threadsafe(db.save_agent_state(sid, agent.messages), loop).result(
        timeout=5
    )

    # Persist assistant message
    asyncio.run_coroutine_threadsafe(
        db.add_message(
            sid,
            "assistant",
            answer,
            {"status": result.get("status"), "solved": result.get("solved", False)},
            msg_id=asst_mid,
        ),
        loop,
    ).result(timeout=10)

    tokens_in, tokens_out, cost = llm.tokens_in, llm.tokens_out, llm.cost
    asyncio.run_coroutine_threadsafe(db.add_usage(sid, tokens_in, tokens_out, cost), loop).result(
        timeout=5
    )

    emit(
        {
            "type": "usage",
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "cost": cost,
            "model": config.model,
        }
    )


# ── Settings ──────────────────────────────────────────────────────────────────


@app.get("/settings")
async def api_get_settings():
    s = await db.get_all_settings()
    openai_set = bool(s.get("openai_api_key") or os.environ.get("OPENAI_API_KEY"))
    anthropic_set = bool(s.get("anthropic_api_key") or os.environ.get("ANTHROPIC_API_KEY"))
    return {
        "provider": s.get("provider", "anthropic"),
        "model_openai": s.get("model_openai", "gpt-5.4-mini"),
        "model_anthropic": s.get("model_anthropic", "claude-opus-5-6"),
        "openai_api_key_set": openai_set,
        "anthropic_api_key_set": anthropic_set,
        "max_steps": int(s.get("max_steps", 50)),
        "model_costs": MODEL_COSTS,
    }


class UpdateSettingsReq(BaseModel):
    openai_api_key: str | None = None
    anthropic_api_key: str | None = None
    provider: str | None = None
    model_openai: str | None = None
    model_anthropic: str | None = None
    max_steps: int | None = None


@app.put("/settings")
async def api_update_settings(req: UpdateSettingsReq):
    data = req.model_dump(exclude_none=True)
    for k, v in data.items():
        await db.set_setting(k, str(v))
    return {"ok": True}


# ── Usage summary ─────────────────────────────────────────────────────────────


@app.get("/usage")
async def api_usage():
    sessions = await db.get_sessions()
    return {
        "total_cost": None
        if any(s["cost"] is None for s in sessions)
        else sum(s["cost"] for s in sessions),
        "total_tokens_in": sum(s.get("tokens_in", 0) for s in sessions),
        "total_tokens_out": sum(s.get("tokens_out", 0) for s in sessions),
        "sessions": len(sessions),
    }


# ── Helpers ───────────────────────────────────────────────────────────────────

_ARCHIVE_SUFFIXES = {".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar", ".tgz"}
_ARCHIVE_MAGIC = {
    b"PK\x03\x04",  # zip
    b"PK\x05\x06",  # zip (empty)
    b"PK\x07\x08",  # zip (spanned)
    b"\x1f\x8b",  # gzip
    b"BZh",  # bzip2
    b"\xfd7zXZ\x00",  # xz
    b"7z\xbc\xaf'\x1c",  # 7z
    b"Rar!",  # rar
    b"ustar",  # tar (offset 257, but check magic prefix too)
}


def _is_archive(path: Path) -> bool:
    if path.suffix.lower() in _ARCHIVE_SUFFIXES:
        return True
    try:
        with path.open("rb") as stream:
            sig = stream.read(265)
        if sig[257:262] == b"ustar":
            return True
        return any(sig.startswith(m) for m in _ARCHIVE_MAGIC)
    except OSError:
        return False


def _is_binary(path: Path) -> bool:
    if path.suffix.lower() in TEXT_SUFFIXES:
        return False
    if _is_archive(path):
        return False  # archives are handled by _expand_archives, not as binaries
    try:
        with path.open("rb") as stream:
            sample = stream.read(4096)
        if not sample:
            return False
        if sample[:2] == b"MZ" or sample[:4] == b"\x7fELF":
            return True
        return b"\x00" in sample
    except OSError:
        return False


def _latest_binary(files: list[dict]) -> str | None:
    """Find the newest binary in a session, including ones unpacked from an archive."""
    for item in reversed(files):
        path = Path(item["path"])
        if path.exists() and _is_binary(path):
            return str(path)
        if _is_archive(path):
            for member in sorted(path.parent.glob("*/*")):
                if member.is_file() and not member.is_symlink() and _is_binary(member):
                    return str(member)
    return None


def _expand_archives(saved_files, note=None):
    from rozetta.utils.archives import extract

    result = list(saved_files)
    budget = {"files": 256, "bytes": LIMIT}
    for item in saved_files:
        path = Path(item["path"])
        if _is_archive(path):
            for file in extract(path, note or (lambda msg: None), budget):
                result.append(
                    {
                        "id": str(uuid.uuid4()),
                        "filename": file.name,
                        "path": str(file),
                        "size": file.stat().st_size,
                        "_from_archive": item["filename"],
                    }
                )
    return result


def _build_binary_goal(text: str, file_names: list[str]) -> str:
    base = text.strip() if text.strip() else "find the flag"
    if file_names:
        return base + (f"\nFiles: {', '.join(file_names)}" if base != "find the flag" else "")
    return base


def _auto_name(text: str, file_names: list[str]) -> str:
    if file_names:
        base = file_names[0]
        words = text.strip().split()[:4]
        return f"{base} - {' '.join(words)}" if words else base
    if text.strip():
        words = text.strip().split()
        name = " ".join(words[:7])
        return name[:60]
    return f"Session {time.strftime('%b %d %H:%M')}"


if __name__ == "__main__":
    PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 7432
    uvicorn.run(app, host="127.0.0.1", port=PORT, access_log=False, log_level="error")
