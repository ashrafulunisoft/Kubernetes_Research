"""Strict Kubernetes & Cilium NetworkPolicy validator to prevent LLM hallucinations and Self-DoS."""

from __future__ import annotations

from typing import Any
import yaml

PROTECTED_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease", "falco"}
ALLOWED_API_VERSIONS = {"networking.k8s.io/v1", "cilium.io/v2"}
ALLOWED_KINDS = {"NetworkPolicy", "CiliumNetworkPolicy"}


class PolicyValidationError(ValueError):
    """Raised when a generated policy violates safety or schema constraints."""


def validate_policy_dict(policy: dict[str, Any]) -> dict[str, Any]:
    """Validate a NetworkPolicy or CiliumNetworkPolicy dictionary before cluster application."""
    if not isinstance(policy, dict):
        raise PolicyValidationError("Policy must be a YAML/JSON mapping.")

    api_version = policy.get("apiVersion")
    kind = policy.get("kind")
    if api_version not in ALLOWED_API_VERSIONS:
        raise PolicyValidationError(f"Unsupported apiVersion: {api_version}")
    if kind not in ALLOWED_KINDS:
        raise PolicyValidationError(f"Unsupported kind: {kind}")

    metadata = policy.get("metadata") or {}
    namespace = metadata.get("namespace")
    name = metadata.get("name")
    if not namespace or not name:
        raise PolicyValidationError("Policy metadata must include 'name' and 'namespace'.")
    if namespace in PROTECTED_NAMESPACES:
        raise PolicyValidationError(
            f"Refusing to apply policy in protected namespace '{namespace}' (Self-DoS guard)."
        )

    spec = policy.get("spec")
    if not isinstance(spec, dict):
        raise PolicyValidationError("Policy must contain a 'spec' object.")

    # Guard against accidental cluster-wide / namespace-wide blackout
    if kind == "NetworkPolicy":
        pod_selector = spec.get("podSelector")
        if not isinstance(pod_selector, dict) or not (
            pod_selector.get("matchLabels") or pod_selector.get("matchExpressions")
        ):
            raise PolicyValidationError(
                "NetworkPolicy must specify non-empty spec.podSelector.matchLabels to avoid namespace-wide Self-DoS."
            )
    elif kind == "CiliumNetworkPolicy":
        endpoint_selector = spec.get("endpointSelector")
        if not isinstance(endpoint_selector, dict) or not (
            endpoint_selector.get("matchLabels") or endpoint_selector.get("matchExpressions")
        ):
            raise PolicyValidationError(
                "CiliumNetworkPolicy must specify non-empty spec.endpointSelector.matchLabels."
            )

    return policy


def validate_policy_yaml(policy_yaml: str) -> dict[str, Any]:
    """Parse and validate a YAML string containing a Kubernetes or Cilium policy."""
    try:
        parsed = yaml.safe_load(policy_yaml)
    except yaml.YAMLError as exc:
        raise PolicyValidationError(f"Invalid YAML syntax: {exc}") from exc
    return validate_policy_dict(parsed)
