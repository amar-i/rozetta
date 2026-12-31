"""Normalize training data into ROZETTA JSONL records."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def normalize_entry(entry: dict[str, Any], source: str | None = None) -> dict[str, Any]:
    """Return a validated, consistently shaped knowledge entry."""
    normalized = dict(entry)
    normalized.setdefault("type", "general")
    normalized.setdefault("tags", [])
    if isinstance(normalized["tags"], str):
        normalized["tags"] = [normalized["tags"]]
    if source:
        normalized.setdefault("source", source)
    normalized.setdefault("created_at", datetime.now(UTC).isoformat())
    normalized.setdefault("id", stable_id(normalized, source))
    return normalized


def stable_id(entry: dict[str, Any], source: str | None = None) -> str:
    material = json.dumps(entry, sort_keys=True, default=str) + (source or "")
    digest = hashlib.sha256(material.encode()).hexdigest()[:16]
    prefix = str(entry.get("type", "entry")).replace(" ", "_")
    return f"{prefix}_{digest}"


def text_to_writeup(path: str | Path, text: str) -> dict[str, Any]:
    path = Path(path)
    title_match = re.search(r"^#\s+(.+)", text, re.MULTILINE)
    title = title_match.group(1).strip() if title_match else path.stem
    return normalize_entry(
        {
            "type": "writeup",
            "title": title,
            "source": str(path),
            "content": text[:5000],
            "tags": auto_tags(text, path.name),
        },
        source=str(path),
    )


def auto_tags(text: str, filename: str = "") -> list[str]:
    haystack = f"{filename}\n{text}".lower()
    tag_keywords = {
        "xor": ["xor"],
        "pe": ["pe", ".exe", "windows", "win32", "win64"],
        "elf": ["elf", "linux"],
        "mach-o": ["mach-o", "macho", "darwin", "macos"],
        "ctf": ["ctf", "flag{"],
        "crackme": ["crackme", "password"],
        "anti-debug": ["anti-debug", "ptrace", "isdebuggerpresent"],
        "packed": ["packed", "packer", "upx"],
        "crypto": ["crypto", "aes", "sha", "md5", "rsa", "base64"],
        "obfuscation": ["obfuscat", "opaque predicate", "control flow"],
    }
    tags = [tag for tag, keywords in tag_keywords.items() if any(key in haystack for key in keywords)]
    return tags or ["general"]


def iter_json_records(path: str | Path) -> list[dict[str, Any]]:
    path = Path(path)
    if path.suffix == ".jsonl":
        records = []
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                records.append(normalize_entry(json.loads(line), source=str(path)))
        return records
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return [normalize_entry(item, source=str(path)) for item in data]
    return [normalize_entry(data, source=str(path))]
