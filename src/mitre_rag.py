"""Lightweight MITRE ATT&CK for Containers RAG retriever to ground SLM decisions."""

from __future__ import annotations

from typing import Any

MITRE_CONTAINER_KB: list[dict[str, Any]] = [
    {
        "id": "T1611",
        "name": "Escape to Host",
        "tactic": "Privilege Escalation",
        "keywords": ["mount", "host", "privileged", "nsenter", "docker.sock", "cgroup", "hostpath", "/host-tmp"],
        "recommended_action": "isolate_pod",
        "guidance": "Container attempted host filesystem access or privileged escape. Immediate pod network isolation and termination required.",
    },
    {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "keywords": ["shell", "/bin/sh", "/bin/bash", "ash", "curl", "wget", "python", "spawned"],
        "recommended_action": "isolate_pod",
        "guidance": "Unexpected interactive shell or downloader spawned inside production container. High likelihood of RCE or post-exploitation.",
    },
    {
        "id": "T1552.007",
        "name": "Container API / Service Account Token Access",
        "tactic": "Credential Access",
        "keywords": ["serviceaccount", "token", "/etc/shadow", "/etc/passwd", "secrets", "kube-api"],
        "recommended_action": "isolate_pod",
        "guidance": "Attempt to read sensitive OS credentials or Kubernetes ServiceAccount token for API server privilege escalation.",
    },
    {
        "id": "T1046",
        "name": "Network Service Discovery / Lateral Movement",
        "tactic": "Discovery / Lateral Movement",
        "keywords": ["nc", "nmap", "scan", "6379", "3306", "5432", "outbound", "connect", "lateral"],
        "recommended_action": "isolate_pod",
        "guidance": "Pod probing internal cluster services or databases unexpectedly. Apply strict NetworkPolicy to block East-West lateral movement.",
    },
    {
        "id": "T1071",
        "name": "Application Layer Protocol / C2 Beaconing",
        "tactic": "Command and Control",
        "keywords": ["4444", "reverse", "c2", "beacon", "outbound", "netcat", "socket"],
        "recommended_action": "isolate_pod",
        "guidance": "Suspicious outbound connection to untrusted external IP/port indicating reverse shell or C2 beaconing.",
    },
]


def retrieve_mitre_context(alert_text: str, top_k: int = 2) -> list[dict[str, Any]]:
    """Score and retrieve top-k matching MITRE ATT&CK techniques for a Falco alert."""
    text_lower = alert_text.lower()
    scored: list[tuple[int, dict[str, Any]]] = []
    for entry in MITRE_CONTAINER_KB:
        score = sum(1 for kw in entry["keywords"] if kw in text_lower)
        if score > 0:
            scored.append((score, entry))
    scored.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in scored[:top_k]]
