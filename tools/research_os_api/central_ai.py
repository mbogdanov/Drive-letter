"""Central AI layer for Research OS: cache + scope routing over any provider."""
from __future__ import annotations

import hashlib
import json
import math
import os
import sqlite3
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

from providers import AIProvider, ProviderResult

SCOPES = {
    "quick":  {"max_prompt_chars": 4000,  "model_env": "RESEARCH_OS_CENTRAL_QUICK_MODEL"},
    "normal": {"max_prompt_chars": 32000, "model_env": "RESEARCH_OS_CENTRAL_NORMAL_MODEL"},
    "deep":   {"max_prompt_chars": 64000, "model_env": "RESEARCH_OS_CENTRAL_DEEP_MODEL"},
}
_lock = threading.Lock()
_stats = {"total": 0, "cache_hit": 0, "by_scope": {}}

def _db_path() -> Path:
    raw = (os.getenv("RESEARCH_OS_CENTRAL_CACHE_DB") or "").strip()
    path = Path(raw) if raw else Path.home() / ".research-os" / "central_cache.db"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path

def _db() -> sqlite3.Connection:
    con = sqlite3.connect(_db_path())
    con.execute(
        "CREATE TABLE IF NOT EXISTS cache"
        "(key TEXT PRIMARY KEY, sys_hash TEXT, answer TEXT, model TEXT, vec TEXT, ts REAL)"
    )
    return con

def _embed(text: str) -> list[float] | None:
    base = (os.getenv("OLLAMA_BASE_URL") or "http://127.0.0.1:11434").strip().rstrip("/")
    if base.endswith("/v1"):
        base = base[:-3]
    model = (os.getenv("RESEARCH_OS_EMBED_MODEL") or "nomic-embed-text").strip()
    try:
        req = urllib.request.Request(
            base + "/api/embed",
            data=json.dumps({"model": model, "input": text[:8000]}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read())["embeddings"][0]
    except Exception:
        return None

def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0

def pick_scope(prompt: str) -> str:
    n = len(prompt)
    if n < 800:
        return "quick"
    if n < 12000:
        return "normal"
    return "deep"

def compress(prompt: str, limit: int) -> str:
    if len(prompt) <= limit:
        return prompt
    head = limit * 2 // 3
    tail = limit - head
    return prompt[:head] + "\n...[central-ai trimmed middle]...\n" + prompt[-tail:]

class CentralAIProvider(AIProvider):
    """Wraps a provider with exact+semantic cache and scope-based routing."""

    def __init__(self, inner: AIProvider):
        self.inner = inner
        self.name = inner.name  # keep identity for readiness/tests

    def __getattr__(self, item):
        # Delegate endpoint/default_model/etc. to the wrapped provider.
        return getattr(self.__dict__["inner"], item)

    def generate(self, prompt: str, *, system: str = "", model: str | None = None) -> ProviderResult:
        start = time.time()
        scope = pick_scope(prompt)
        sys_hash = hashlib.sha256(system.encode()).hexdigest()
        key = hashlib.sha256((sys_hash + "\n" + (model or "") + "\n" + prompt).encode()).hexdigest()

        hit = self._lookup(key, sys_hash, prompt)
        if hit is not None:
            answer, cached_model = hit
            self._record(scope, True)
            return ProviderResult(
                self.name, cached_model, answer,
                {"central_ai": {"scope": "instant", "source": "cache",
                                "elapsed_sec": round(time.time() - start, 3)}},
            )

        budget = SCOPES[scope]
        routed_model = model or (os.getenv(budget["model_env"]) or "").strip() or None
        result = self.inner.generate(
            compress(prompt, budget["max_prompt_chars"]),
            system=system, model=routed_model,
        )
        self._save(key, sys_hash, prompt, result)
        self._record(scope, False)
        raw = dict(result.raw or {})
        raw["central_ai"] = {"scope": scope, "source": "model",
                             "elapsed_sec": round(time.time() - start, 3)}
        return ProviderResult(result.provider, result.model, result.text, raw)

    def _lookup(self, key: str, sys_hash: str, prompt: str):
        try:
            con = _db()
            row = con.execute(
                "SELECT answer, model FROM cache WHERE key = ?", (key,)
            ).fetchone()
            if row:
                con.close()
                return row[0], row[1]
            qv = _embed(prompt)
            if qv is None:
                con.close()
                return None
            threshold = float(os.getenv("RESEARCH_OS_CENTRAL_CACHE_THRESHOLD", "0.92"))
            best, best_score = None, 0.0
            for answer, model, vec in con.execute(
                "SELECT answer, model, vec FROM cache WHERE sys_hash = ? AND vec IS NOT NULL",
                (sys_hash,),
            ):
                score = _cosine(qv, json.loads(vec))
                if score > best_score:
                    best, best_score = (answer, model), score
            con.close()
            return best if best_score >= threshold else None
        except Exception:
            return None

    def _save(self, key: str, sys_hash: str, prompt: str, result: ProviderResult) -> None:
        # Exact cache first, synchronously, so the next identical call hits.
        try:
            con = _db()
            con.execute(
                "INSERT OR REPLACE INTO cache VALUES (?,?,?,?,?,?)",
                (key, sys_hash, result.text, result.model, None, time.time()),
            )
            con.commit(); con.close()
        except Exception:
            return

        def fill_vec():
            vec = _embed(prompt)
            if vec is None:
                return
            try:
                con = _db()
                con.execute("UPDATE cache SET vec = ? WHERE key = ?",
                            (json.dumps(vec), key))
                con.commit(); con.close()
            except Exception:
                pass
        threading.Thread(target=fill_vec, daemon=True).start()

    @staticmethod
    def _record(scope: str, hit: bool) -> None:
        with _lock:
            _stats["total"] += 1
            _stats["by_scope"][scope] = _stats["by_scope"].get(scope, 0) + 1
            if hit:
                _stats["cache_hit"] += 1

def central_stats() -> dict[str, Any]:
    with _lock:
        return dict(_stats)
