"""CLI training data ingestion."""

from __future__ import annotations

from rozetta.knowledge.loader import ingest_path
from rozetta.knowledge.store import KnowledgeStore


def ingest(source: str, knowledge_dir: str = None, verbose: bool = True) -> int:
    """Ingest training data from a path into the knowledge base."""
    if knowledge_dir:
        store = KnowledgeStore(knowledge_dir)
    else:
        store = KnowledgeStore()

    print(f"[ROZETTA] Ingesting: {source}")
    count = ingest_path(source, store, verbose)
    print(f"[ROZETTA] Done - {count} entries added")
    return count
