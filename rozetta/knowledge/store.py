"""Knowledge base read/write using JSON/JSONL flat files."""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from pathlib import Path


class KnowledgeStore:
    def __init__(self, data_dir: str = None):
        if data_dir:
            self.data_dir = Path(data_dir)
        else:
            self.data_dir = Path(__file__).parent / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def _jsonl_path(self, collection: str) -> Path:
        return self.data_dir / f"{collection}.jsonl"

    def append(self, collection: str, entry: dict) -> str:
        """Append an entry to a collection. Returns the entry id."""
        if "id" not in entry:
            entry["id"] = str(uuid.uuid4())[:8]
        path = self._jsonl_path(collection)
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
        return entry["id"]

    def iter_all(self, collection: str) -> Iterator[dict]:
        """Iterate over all entries in a collection."""
        path = self._jsonl_path(collection)
        if not path.exists():
            return
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue

    def search(self, collection: str, query: str, max_results: int = 5) -> list[dict]:
        """Simple keyword search over all entries in a collection."""
        query_lower = query.lower()
        keywords = set(query_lower.split())
        scored = []

        for entry in self.iter_all(collection):
            text = json.dumps(entry).lower()
            score = sum(1 for kw in keywords if kw in text)
            if score > 0:
                scored.append((score, entry))

        scored.sort(key=lambda x: x[0], reverse=True)
        return [entry for _, entry in scored[:max_results]]

    def list_collections(self) -> list[str]:
        return [p.stem for p in self.data_dir.glob("*.jsonl")]

    def count(self, collection: str) -> int:
        return sum(1 for _ in self.iter_all(collection))
