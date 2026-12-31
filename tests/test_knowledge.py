"""Tests for knowledge base."""

from __future__ import annotations

import json


def test_store_append_and_iter(tmp_path):
    from rozetta.knowledge.store import KnowledgeStore
    store = KnowledgeStore(str(tmp_path))
    store.append("patterns", {"type": "pattern", "name": "XOR encoding", "description": "Single byte XOR"})
    store.append("patterns", {"type": "pattern", "name": "Base64", "description": "Base64 encoding"})

    entries = list(store.iter_all("patterns"))
    assert len(entries) == 2
    assert entries[0]["name"] == "XOR encoding"


def test_store_search(tmp_path):
    from rozetta.knowledge.store import KnowledgeStore
    store = KnowledgeStore(str(tmp_path))
    store.append("techniques", {"name": "ptrace anti-debug", "description": "Linux ptrace-based debug detection", "tags": ["anti-debug", "linux"]})
    store.append("techniques", {"name": "XOR loop", "description": "Single byte XOR encoding", "tags": ["encoding", "xor"]})

    results = store.search("techniques", "xor encoding")
    assert len(results) >= 1
    assert "XOR" in results[0]["name"]


def test_store_count(tmp_path):
    from rozetta.knowledge.store import KnowledgeStore
    store = KnowledgeStore(str(tmp_path))
    for i in range(5):
        store.append("test", {"id": str(i), "data": f"entry {i}"})
    assert store.count("test") == 5


def test_ingest_jsonl(tmp_path):
    from rozetta.knowledge.loader import ingest_path
    from rozetta.knowledge.store import KnowledgeStore

    # Create JSONL file
    jsonl = tmp_path / "patterns.jsonl"
    jsonl.write_text(
        json.dumps({"type": "pattern", "name": "Test pattern"}) + "\n" +
        json.dumps({"type": "pattern", "name": "Another pattern"}) + "\n"
    )

    store_dir = tmp_path / "store"
    store = KnowledgeStore(str(store_dir))
    count = ingest_path(str(jsonl), store, verbose=False)
    assert count == 2


def test_ingest_text(tmp_path):
    from rozetta.knowledge.loader import ingest_path
    from rozetta.knowledge.store import KnowledgeStore

    md_file = tmp_path / "writeup.md"
    md_file.write_text("# XOR Encoding Challenge\n\nThe flag was encoded with single-byte XOR...\n")

    store_dir = tmp_path / "store"
    store = KnowledgeStore(str(store_dir))
    count = ingest_path(str(md_file), store, verbose=False)
    assert count == 1


def test_retriever(tmp_path, monkeypatch):
    # Point retriever at temp store
    import rozetta.knowledge.retriever as r_mod
    from rozetta.knowledge.retriever import retrieve
    from rozetta.knowledge.store import KnowledgeStore
    monkeypatch.setattr(r_mod, "_user_store", KnowledgeStore(str(tmp_path / "empty")))
    original_store = r_mod._builtin_store
    try:
        store = KnowledgeStore(str(tmp_path))
        store.append("patterns", {
            "name": "XOR encoding",
            "description": "Single byte XOR. Look for loops.",
            "solution_approach": "Try all 256 key values",
            "tags": ["xor"]
        })
        r_mod._builtin_store = store

        results = retrieve("xor encoding flag")
        assert len(results) >= 1
        assert "XOR" in results[0] or "xor" in results[0].lower()
    finally:
        r_mod._builtin_store = original_store
