"""FastAPI Telemetry Broker: receives Falcosidekick JSON alerts, queries MITRE RAG + CPU Ollama, and invokes MCP."""

from __future__ import annotations

import json
import os
import time
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from mcp_k8s_server import get_pod_forensics, isolate_pod
from mitre_rag import retrieve_mitre_context
from policy_validator import PROTECTED_NAMESPACES
from semantic_cache import SemanticCache

app = FastAPI(title="Autonomous Zero-Day K8s Defense Broker", version="0.1.0")

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434/api/generate")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5:3b")
OLLAMA_THREADS = int(os.environ.get("OLLAMA_NUM_THREADS", "4"))
METRICS_LOG = os.environ.get("METRICS_LOG", "data/metrics_log.jsonl")
BROKER_SECRET = os.environ.get("BROKER_SHARED_SECRET", "")
if not BROKER_SECRET:
    raise RuntimeError("BROKER_SHARED_SECRET must be set (fail-closed auth)")

cache = SemanticCache(db_path="data/semantic_cache.db")


def _safe_confidence(val: Any) -> float:
    """Safely parse SLM confidence to float in [0.0, 1.0] without crashing on malformed strings."""
    try:
        return max(0.0, min(1.0, float(val)))
    except (TypeError, ValueError):
        return 0.0


def _log_metric(record: dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(METRICS_LOG), exist_ok=True)
    with open(METRICS_LOG, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


async def _query_ollama_slm(prompt: str) -> tuple[dict[str, Any], float]:
    """Query CPU-only Ollama with strict JSON output and safe thread budget."""
    t0 = time.perf_counter()
    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {
            "num_thread": OLLAMA_THREADS,
            "num_ctx": 2048,
            "temperature": 0.1,
            "num_predict": 120,
        },
    }
    async with httpx.AsyncClient(timeout=60.0) as client_http:
        resp = await client_http.post(OLLAMA_URL, json=payload)
        resp.raise_for_status()
        body = resp.json()

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    raw_text = body.get("response", "{}")
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError:
        parsed = {"action": "monitor", "confidence": 0.0, "mitre_id": "UNKNOWN", "reason": "Invalid JSON from SLM"}
    return parsed, elapsed_ms


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "model": OLLAMA_MODEL, "threads": OLLAMA_THREADS, "cache": cache.stats()}


@app.get("/metrics")
async def metrics() -> dict[str, Any]:
    return {"cache": cache.stats(), "metrics_log": METRICS_LOG}


@app.post("/cache/clear")
async def clear_cache(request: Request) -> Any:
    if request.headers.get("X-Broker-Auth") != BROKER_SECRET:
        return JSONResponse(status_code=401, content={"status": "rejected", "reason": "unauthorized"})
    cleared = cache.clear()
    return {"status": "cleared", "cleared_entries": cleared}


@app.post("/falco-alert")
async def handle_falco_alert(request: Request) -> Any:
    if request.headers.get("X-Broker-Auth") != BROKER_SECRET:
        return JSONResponse(status_code=401, content={"status": "rejected", "reason": "unauthorized"})
    t_start = time.perf_counter()
    alert = await request.json()

    rule = alert.get("rule", "Unknown Rule")
    priority = alert.get("priority", "Notice")
    output = alert.get("output", "")
    fields = alert.get("output_fields") or {}

    namespace = fields.get("k8s.ns.name", "")
    pod_name = fields.get("k8s.pod.name", "")
    proc_name = fields.get("proc.name", "")

    if not namespace or not pod_name:
        return {"status": "ignored", "reason": "missing_k8s_pod_metadata"}
    if namespace in PROTECTED_NAMESPACES:
        return {"status": "ignored", "reason": f"protected_namespace:{namespace}"}

    # 1. Check Semantic Cache (<5ms fast path)
    forensics_raw = get_pod_forensics(namespace=namespace, pod_name=pod_name)
    forensics = json.loads(forensics_raw)
    labels = forensics.get("labels") or {}
    target_label = labels.get("app", pod_name)

    signature = cache.build_signature(rule=rule, namespace=namespace, target_label=target_label, proc_name=proc_name)
    cached_decision = cache.get(signature)

    llm_ms = 0.0
    cache_hit = cached_decision is not None

    if cached_decision is not None:
        decision = cached_decision
    else:
        # 2. Retrieve MITRE ATT&CK context (RAG)
        mitre_hits = retrieve_mitre_context(f"{rule} {output} {proc_name}")
        mitre_summary = "; ".join(f"{m['id']} ({m['name']}): {m['guidance']}" for m in mitre_hits) or "None"

        prompt = (
            "You are an autonomous Kubernetes runtime security agent. "
            "Analyze this Falco alert and pod forensics, then return ONLY valid JSON with keys: "
            '{"action": "isolate_pod" or "monitor", "mitre_id": "string", "confidence": float 0-1, "reason": "short string"}.\n'
            f"Rule: {rule} (Priority: {priority})\n"
            f"Output: {output}\n"
            f"Pod: {namespace}/{pod_name} (labels={labels})\n"
            f"MITRE Context: {mitre_summary}\n"
        )
        decision, llm_ms = await _query_ollama_slm(prompt)
        # Security Fix: Only cache high-confidence isolation decisions to prevent benign-event cache poisoning
        if decision.get("action") == "isolate_pod" and _safe_confidence(decision.get("confidence", 0)) >= 0.85:
            cache.put(signature, rule=rule, namespace=namespace, target_label=target_label, decision=decision)

    # 3. Execute MCP Mitigation if warranted
    t_mit_start = time.perf_counter()
    mitigation_result: dict[str, Any] = {"status": "monitored_only"}
    if decision.get("action") == "isolate_pod" and _safe_confidence(decision.get("confidence", 0.0)) >= 0.7:
        mit_raw = isolate_pod(
            namespace=namespace,
            pod_name=pod_name,
            reason=f"[{decision.get('mitre_id', 'ZERO-DAY')}] {decision.get('reason', rule)}",
        )
        mitigation_result = json.loads(mit_raw)
    mitigation_ms = (time.perf_counter() - t_mit_start) * 1000.0
    total_mttr_ms = (time.perf_counter() - t_start) * 1000.0

    record = {
        "timestamp": time.time(),
        "rule": rule,
        "namespace": namespace,
        "pod_name": pod_name,
        "cache_hit": cache_hit,
        "decision": decision,
        "mitigation": mitigation_result,
        "llm_ms": round(llm_ms, 2),
        "mitigation_ms": round(mitigation_ms, 2),
        "total_mttr_ms": round(total_mttr_ms, 2),
    }
    _log_metric(record)
    return record


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=os.environ.get("BROKER_HOST", "127.0.0.1"), port=int(os.environ.get("BROKER_PORT", "8899")))
