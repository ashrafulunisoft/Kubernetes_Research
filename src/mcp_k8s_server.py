"""Official FastMCP Security Server for Kubernetes pod forensics and NetworkPolicy isolation."""

from __future__ import annotations

import json
import os
from typing import Any

from kubernetes import client, config
from kubernetes.client.rest import ApiException
from mcp.server.mcpserver import MCPServer

from policy_validator import PolicyValidationError, validate_policy_dict, validate_policy_yaml

mcp = MCPServer("k8s-zero-day-defense")

_k8s_loaded = False


def _ensure_k8s() -> None:
    global _k8s_loaded
    if _k8s_loaded:
        return
    kubeconfig = os.environ.get("KUBECONFIG", os.path.expanduser("~/.kube/config"))
    if os.path.exists(kubeconfig):
        config.load_kube_config(config_file=kubeconfig)
    else:
        config.load_incluster_config()
    _k8s_loaded = True


@mcp.tool()
def get_pod_forensics(namespace: str, pod_name: str) -> str:
    """Gather runtime forensics for a Kubernetes pod (labels, IP, images, recent logs)."""
    _ensure_k8s()
    v1 = client.CoreV1Api()
    try:
        pod = v1.read_namespaced_pod(name=pod_name, namespace=namespace)
    except ApiException as exc:
        return json.dumps({"error": f"Pod lookup failed: {exc.reason}", "status": exc.status})

    labels = pod.metadata.labels or {}
    images = [c.image for c in (pod.spec.containers or [])]
    try:
        logs = v1.read_namespaced_pod_log(name=pod_name, namespace=namespace, tail_lines=15)
    except ApiException:
        logs = ""

    return json.dumps(
        {
            "namespace": namespace,
            "pod_name": pod_name,
            "phase": pod.status.phase,
            "pod_ip": pod.status.pod_ip,
            "node_name": pod.spec.node_name,
            "labels": labels,
            "images": images,
            "recent_logs": logs[-800:],
        }
    )


@mcp.tool()
def isolate_pod(namespace: str, pod_name: str, reason: str = "Zero-day anomaly detected") -> str:
    """Isolate a compromised pod by applying a strict default-deny Ingress/Egress NetworkPolicy."""
    _ensure_k8s()
    v1 = client.CoreV1Api()
    net_v1 = client.NetworkingV1Api()

    try:
        pod = v1.read_namespaced_pod(name=pod_name, namespace=namespace)
    except ApiException as exc:
        return json.dumps({"status": "error", "detail": f"Pod not found: {exc.reason}"})

    labels = dict(pod.metadata.labels or {})
    labels.pop("pod-template-hash", None)
    if not labels:
        return json.dumps({"status": "error", "detail": "Pod has no selectable labels for safe isolation."})

    # Pod-level quarantine label avoids isolating healthy sibling replicas sharing the same 'app' label
    quarantine_val = pod_name[:63].rstrip("-")
    try:
        v1.patch_namespaced_pod(
            name=pod_name,
            namespace=namespace,
            body={"metadata": {"labels": {"zero-day-defense/quarantined-pod": quarantine_val}}},
        )
        selector_labels = {"zero-day-defense/quarantined-pod": quarantine_val}
    except ApiException:
        selector_labels = {"app": labels["app"]} if "app" in labels else labels
    policy_name = f"isolate-{pod_name}".lower()[:60].rstrip("-")

    policy_body: dict[str, Any] = {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": policy_name,
            "namespace": namespace,
            "annotations": {"zero-day-defense/reason": reason[:200]},
        },
        "spec": {
            "podSelector": {"matchLabels": selector_labels},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": [],
        },
    }

    try:
        validate_policy_dict(policy_body)
    except PolicyValidationError as exc:
        return json.dumps({"status": "blocked_by_validator", "detail": str(exc)})

    try:
        existing = net_v1.read_namespaced_network_policy(name=policy_name, namespace=namespace)
        policy_body["metadata"]["resourceVersion"] = existing.metadata.resource_version
        net_v1.replace_namespaced_network_policy(name=policy_name, namespace=namespace, body=policy_body)
        action = "updated"
    except ApiException as exc:
        if exc.status == 404:
            net_v1.create_namespaced_network_policy(namespace=namespace, body=policy_body)
            action = "created"
        else:
            return json.dumps({"status": "error", "detail": f"Kubernetes API error: {exc.reason}"})

    return json.dumps(
        {
            "status": "isolated",
            "action": action,
            "policy_name": policy_name,
            "namespace": namespace,
            "selector": selector_labels,
        }
    )


@mcp.tool()
def apply_cilium_policy(policy_yaml: str) -> str:
    """Validate and apply a CiliumNetworkPolicy YAML manifest to the cluster."""
    _ensure_k8s()
    try:
        policy = validate_policy_yaml(policy_yaml)
    except PolicyValidationError as exc:
        return json.dumps({"status": "blocked_by_validator", "detail": str(exc)})

    if policy.get("kind") != "CiliumNetworkPolicy":
        return json.dumps({"status": "error", "detail": "Expected kind: CiliumNetworkPolicy"})

    namespace = policy["metadata"]["namespace"]
    name = policy["metadata"]["name"]
    custom_api = client.CustomObjectsApi()

    try:
        custom_api.create_namespaced_custom_object(
            group="cilium.io",
            version="v2",
            namespace=namespace,
            plural="ciliumnetworkpolicies",
            body=policy,
        )
        return json.dumps({"status": "applied", "kind": "CiliumNetworkPolicy", "name": name, "namespace": namespace})
    except ApiException as exc:
        if exc.status == 409:
            return json.dumps({"status": "already_exists", "name": name, "namespace": namespace})
        return json.dumps({"status": "error", "detail": f"Cilium CRD apply error: {exc.reason}"})


@mcp.tool()
def list_active_policies(namespace: str) -> str:
    """List active NetworkPolicies in a given namespace."""
    _ensure_k8s()
    net_v1 = client.NetworkingV1Api()
    policies = net_v1.list_namespaced_network_policy(namespace=namespace)
    return json.dumps([p.metadata.name for p in policies.items])


if __name__ == "__main__":
    mcp.run()
