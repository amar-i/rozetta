"""Load training data from various file formats into the knowledge base."""

from __future__ import annotations

from pathlib import Path

from rozetta.knowledge.store import KnowledgeStore
from rozetta.training.format import auto_tags, iter_json_records, text_to_writeup


def ingest_path(source_path: str, store: KnowledgeStore = None, verbose: bool = True) -> int:
    """Ingest a file or directory. Returns count of entries added."""
    if store is None:
        store = KnowledgeStore()

    path = Path(source_path)
    count = 0

    if path.is_dir():
        for child in sorted(path.rglob("*")):
            if child.is_file():
                count += ingest_path(str(child), store, verbose)
    elif path.suffix == ".jsonl":
        count += _ingest_jsonl(path, store, verbose)
    elif path.suffix == ".json":
        count += _ingest_json(path, store, verbose)
    elif path.suffix in (".md", ".txt"):
        count += _ingest_text(path, store, verbose)

    return count


def _ingest_jsonl(path: Path, store: KnowledgeStore, verbose: bool) -> int:
    count = 0
    for entry in iter_json_records(path):
        collection = entry.get("type", "general")
        store.append(collection, entry)
        count += 1
    if verbose:
        print(f"  Ingested {count} entries from {path.name}")
    return count


def _ingest_json(path: Path, store: KnowledgeStore, verbose: bool) -> int:
    try:
        records = iter_json_records(path)
        for entry in records:
            collection = entry.get("type", "general")
            store.append(collection, entry)
        count = len(records)
        if verbose:
            print(f"  Ingested {count} entries from {path.name}")
        return count
    except Exception as e:
        if verbose:
            print(f"  [SKIP] {path.name}: {e}")
        return 0


def _ingest_text(path: Path, store: KnowledgeStore, verbose: bool) -> int:
    """Parse markdown/text files as writeups."""
    text = path.read_text(encoding="utf-8", errors="replace")
    entry = text_to_writeup(path, text)

    collection = "writeup"
    store.append(collection, entry)

    if verbose:
        print(f"  Ingested writeup: {entry['title']!r} (tags: {', '.join(entry['tags'])})")
    return 1


def _auto_tags(text: str, filename: str) -> list[str]:
    return auto_tags(text, filename)
