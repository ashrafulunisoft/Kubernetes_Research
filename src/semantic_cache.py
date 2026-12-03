"""SQLite + in-memory Semantic/Signature Cache for sub-50ms mitigation on repeated attack patterns."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from typing import Any, Optional


class SemanticCache:
    """Caches validated mitigation decisions keyed by normalized Falco threat signature."""

    def __init__(self, db_path: str = "data/semantic_cache.db") -> None:
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self.db_path = db_path
        self._memory: dict[str, dict[str, Any]] = {}
        self._init_db()
        self._load_memory()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cache_entries (
                    signature TEXT PRIMARY KEY,
                    rule TEXT NOT NULL,
                    namespace TEXT NOT NULL,
                    target_label TEXT NOT NULL,
                    decision_json TEXT NOT NULL,
                    hit_count INTEGER DEFAULT 0,
                    created_at REAL NOT NULL
                )
                """
            )
            conn.commit()

    def _load_memory(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute("SELECT signature, decision_json, hit_count FROM cache_entries").fetchall()
            for sig, dec_str, hits in rows:
                self._memory[sig] = {
                    "decision": json.loads(dec_str),
                    "hit_count": hits,
                }

    @staticmethod
    def build_signature(rule: str, namespace: str, target_label: str, proc_name: str = "") -> str:
        """Create a deterministic normalized signature for a runtime threat pattern."""
        raw = f"{rule.strip().lower()}|{namespace.strip().lower()}|{target_label.strip().lower()}|{proc_name.strip().lower()}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def get(self, signature: str) -> Optional[dict[str, Any]]:
        """Look up a cached decision in O(1) memory."""
        entry = self._memory.get(signature)
        if not entry:
            return None
        entry["hit_count"] += 1
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "UPDATE cache_entries SET hit_count = hit_count + 1 WHERE signature = ?",
                (signature,),
            )
            conn.commit()
        return entry["decision"]

    def put(
        self,
        signature: str,
        rule: str,
        namespace: str,
        target_label: str,
        decision: dict[str, Any],
    ) -> None:
        """Store a validated LLM mitigation decision in cache."""
        dec_str = json.dumps(decision)
        self._memory[signature] = {"decision": decision, "hit_count": 0}
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO cache_entries
                (signature, rule, namespace, target_label, decision_json, hit_count, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (signature, rule, namespace, target_label, dec_str, time.time()),
            )
            conn.commit()

    def clear(self) -> int:
        """Clear both in-memory and SQLite cache entries."""
        count = len(self._memory)
        self._memory.clear()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("DELETE FROM cache_entries")
            conn.commit()
        return count

    def stats(self) -> dict[str, Any]:
        """Return cache size and total hits for evaluation metrics."""
        return {
            "entries": len(self._memory),
            "total_hits": sum(e["hit_count"] for e in self._memory.values()),
        }
