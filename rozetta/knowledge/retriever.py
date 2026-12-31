"""Retrieve relevant knowledge for a challenge."""

from __future__ import annotations

from rozetta.knowledge.store import KnowledgeStore
from rozetta.utils.files import private_home

# Built-in data store (ships with the package)
_builtin_store = KnowledgeStore()

# User's personal knowledge directory (~/.rozetta/knowledge/)


_user_dir = private_home() / "knowledge"
_user_dir.mkdir(parents=True, exist_ok=True)
_user_store = KnowledgeStore(str(_user_dir))

# How many results to pull per collection type
# Built-in (patterns/techniques/payloads) are dense + curated → higher weight
# Large ingested sources are chunked prose → fewer, shorter snippets
_PER_COLLECTION_LIMITS: dict[str, int] = {
    "patterns":     3,
    "techniques":   3,
    "payloads":     2,
    "nightmare":    2,
    "ctf_writeups": 2,
    "dojo":         1,
}
_DEFAULT_PER_COLLECTION = 2

# Max chars of description injected per entry - keeps system prompt tight
_DESC_MAX = 400


def retrieve(query: str, max_results: int = 5) -> list[str]:
    """Search built-in + user knowledge and return formatted strings.

    Designed to be called once per solve. Total injected text is capped so
    the system prompt stays under ~2 k chars of knowledge context regardless
    of how large the underlying JSONL collections are.
    """
    results: list[tuple[int, str]] = []  # (score, formatted)

    for store, priority_boost in [(_builtin_store, 1), (_user_store, 0)]:
        collections = store.list_collections() or []
        for collection in collections:
            per_col = _PER_COLLECTION_LIMITS.get(collection, _DEFAULT_PER_COLLECTION)
            hits = _search_fast(store, collection, query, per_col)
            for score, entry in hits:
                formatted = _format_entry(entry, collection)
                if formatted:
                    results.append((score + priority_boost, formatted))

    # Sort by score descending, deduplicate by first 80 chars, cap total
    results.sort(key=lambda x: x[0], reverse=True)
    seen: set[int] = set()
    unique: list[str] = []
    for _, text in results:
        h = hash(text[:80])
        if h not in seen:
            seen.add(h)
            unique.append(text)
        if len(unique) >= max_results:
            break

    return unique


def _search_fast(store: KnowledgeStore, collection: str, query: str, max_results: int) -> list[tuple[int, dict]]:
    """Keyword search that only indexes lightweight fields - not the full description blob."""
    query_lower = query.lower()
    keywords = set(query_lower.split())
    # Remove stop words that flood every entry
    stop = {"the", "a", "an", "of", "in", "to", "for", "and", "or", "is", "it",
            "this", "with", "that", "be", "on", "at", "by", "as", "are", "was"}
    keywords -= stop
    if not keywords:
        return []

    scored: list[tuple[int, dict]] = []
    for entry in store.iter_all(collection):
        # Build a lightweight search surface: name + tags + first 500 chars of description
        name = entry.get("name", "")
        tags = " ".join(entry.get("tags", []))
        desc_head = str(entry.get("description", ""))[:500]
        approach = entry.get("solution_approach", "")
        surface = f"{name} {tags} {desc_head} {approach}".lower()

        score = 0
        for kw in keywords:
            if kw in surface:
                # Weight name/tag matches more than body matches
                score += 3 if kw in (name + " " + tags).lower() else 1

        if score > 0:
            scored.append((score, entry))

    scored.sort(key=lambda x: x[0], reverse=True)
    return scored[:max_results]


def _format_entry(entry: dict, collection: str = "") -> str:
    """Format a knowledge entry for injection into the system prompt.

    Keeps output tight: name + short description + approach/tags only.
    Full 4k description chunks are never injected verbatim.
    """
    parts: list[str] = []

    name = entry.get("name", "")
    if name:
        parts.append(f"**{name}**")

    # Description: prefer a dedicated 'summary' field; otherwise truncate
    desc = entry.get("summary") or entry.get("description", "")
    if desc:
        desc = desc.strip()
        if len(desc) > _DESC_MAX:
            # Try to cut at a sentence boundary
            cut = desc.rfind(". ", 0, _DESC_MAX)
            desc = desc[: cut + 1] if cut > 100 else desc[:_DESC_MAX] + "…"
        parts.append(desc)

    for field, label in [
        ("solution_approach", "Approach"),
        ("bypass", "Bypass"),
        ("example", "Example"),
        ("notes", "Notes"),
    ]:
        val = entry.get(field, "")
        if val:
            val = str(val)[:200]
            parts.append(f"{label}: {val}")

    tags = entry.get("tags", [])
    if tags:
        parts.append(f"Tags: {', '.join(tags[:8])}")

    source = entry.get("source") or collection
    if source and source not in ("patterns", "techniques", "payloads"):
        parts.append(f"[source: {source}]")

    return "\n".join(parts)
