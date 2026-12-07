"""Deterministic incident triage for deployment and SLO evidence."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping


class EvidenceError(ValueError):
    """Raised when evidence is missing or outside the supported contract."""


@dataclass(frozen=True)
class IncidentDecision:
    severity: str
    action: str
    recovered: bool
    slo_met: bool
    error_budget_burn: float


def _require_mapping(value: Any, name: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise EvidenceError(f"{name} must be an object")
    return value


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise EvidenceError(f"{name} must be a boolean")
    return value


def _require_rate(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EvidenceError(f"{name} must be a number")
    rate = float(value)
    if not 0 <= rate <= 1:
        raise EvidenceError(f"{name} must be between 0 and 1")
    return rate



_REDACTED = "[REDACTED]"
_SENSITIVE_KEY_MARKERS = (
    "password",
    "secret",
    "token",
    "authorization",
    "api_key",
    "private_key",
)


def sanitize_evidence(value: Any) -> Any:
    """Return a deep copy with credential-like fields replaced."""
    if isinstance(value, Mapping):
        sanitized = {}
        for key, child in value.items():
            normalized = str(key).lower().replace("-", "_")
            if any(marker in normalized for marker in _SENSITIVE_KEY_MARKERS):
                sanitized[key] = _REDACTED
            else:
                sanitized[key] = sanitize_evidence(child)
        return sanitized
    if isinstance(value, list):
        return [sanitize_evidence(item) for item in value]
    return value


def evaluate_evidence(evidence: Mapping[str, Any]) -> IncidentDecision:
    """Return the responder decision without changing the supplied evidence."""
    deployment = _require_mapping(evidence.get("deployment"), "deployment")
    rollback = _require_mapping(evidence.get("rollback"), "rollback")
    slo = _require_mapping(evidence.get("slo"), "slo")

    candidate_healthy = _require_bool(
        deployment.get("candidate_healthy"), "deployment.candidate_healthy"
    )
    rollback_verified = _require_bool(
        rollback.get("verified"), "rollback.verified"
    )
    success_rate = _require_rate(slo.get("success_rate"), "slo.success_rate")
    target = _require_rate(slo.get("target"), "slo.target")
    if target == 1:
        burn = 0.0 if success_rate == 1 else float("inf")
    else:
        budget = 1 - target
        burn = max(0.0, (1 - success_rate) / budget)
    slo_met = success_rate >= target

    if candidate_healthy and slo_met and rollback_verified:
        return IncidentDecision("info", "continue-monitoring", True, True, burn)
    if not candidate_healthy and rollback_verified:
        return IncidentDecision(
            "warning", "confirm-rollback-and-monitor", True, slo_met, burn
        )
    if candidate_healthy and slo_met:
        return IncidentDecision(
            "warning", "verify-rollback-target", False, True, burn
        )
    return IncidentDecision(
        "critical", "stop-traffic-and-escalate", False, slo_met, burn
    )


def render_handoff(evidence: Mapping[str, Any]) -> dict[str, Any]:
    """Build a stable, JSON-serializable handoff for CI or release records."""
    deployment = _require_mapping(evidence.get("deployment"), "deployment")
    rollback = _require_mapping(evidence.get("rollback"), "rollback")
    decision = evaluate_evidence(evidence)
    failed_probes = deployment.get("failed_probes", [])
    if not isinstance(failed_probes, list):
        raise EvidenceError("deployment.failed_probes must be an array")
    for index, probe in enumerate(failed_probes):
        _require_mapping(probe, f"deployment.failed_probes[{index}]")

    return {
        "incident_id": evidence.get("incident_id", "unspecified"),
        "service": evidence.get("service", "unspecified"),
        "environment": evidence.get("environment", "unspecified"),
        "candidate_revision": deployment.get("candidate_revision", "unspecified"),
        "rollback_target": rollback.get("target_revision", "unspecified"),
        "severity": decision.severity,
        "action": decision.action,
        "recovered": decision.recovered,
        "slo": {
            "success_rate": float(_require_rate(
                _require_mapping(evidence.get("slo"), "slo").get("success_rate"),
                "slo.success_rate",
            )),
            "target": float(_require_rate(
                _require_mapping(evidence.get("slo"), "slo").get("target"),
                "slo.target",
            )),
            "met": decision.slo_met,
            "error_budget_burn": decision.error_budget_burn,
        },
        "failed_probes": failed_probes,
        "next_steps": _next_steps(decision),
    }



def _escape_label(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def render_metrics(evidence: Mapping[str, Any]) -> str:
    """Render deterministic Prometheus gauges for incident dashboards."""
    handoff = render_handoff(evidence)
    labels = (
        f'service="{_escape_label(handoff["service"])}",'
        f'environment="{_escape_label(handoff["environment"])}"'
    )
    severity_value = {"info": 0, "warning": 1, "critical": 2}[handoff["severity"]]
    lines = [
        "# HELP incident_readiness_severity Incident severity (0 info, 1 warning, 2 critical).",
        "# TYPE incident_readiness_severity gauge",
        f"incident_readiness_severity{{{labels}}} {severity_value}",
        "# HELP incident_readiness_recovered Whether the rollback restored a safe state.",
        "# TYPE incident_readiness_recovered gauge",
        f"incident_readiness_recovered{{{labels}}} {int(handoff['recovered'])}",
        "# HELP incident_readiness_slo_met Whether the observed success rate met the target.",
        "# TYPE incident_readiness_slo_met gauge",
        f"incident_readiness_slo_met{{{labels}}} {int(handoff['slo']['met'])}",
        "# HELP incident_readiness_error_budget_burn Error budget consumption relative to the allowed budget.",
        "# TYPE incident_readiness_error_budget_burn gauge",
        f"incident_readiness_error_budget_burn{{{labels}}} {handoff['slo']['error_budget_burn']}",
        "# HELP incident_readiness_failed_probes Number of failed deployment probes.",
        "# TYPE incident_readiness_failed_probes gauge",
        f"incident_readiness_failed_probes{{{labels}}} {len(handoff['failed_probes'])}",
        "# HELP incident_readiness_action Active responder action (one-hot).",
        "# TYPE incident_readiness_action gauge",
        f'incident_readiness_action{{{labels},action="{_escape_label(handoff["action"])}"}} 1',
    ]
    return "\n".join(lines) + "\n"


def _next_steps(decision: IncidentDecision) -> list[str]:
    if decision.action == "continue-monitoring":
        return ["Keep the release under observation and record the next SLO sample."]
    if decision.action == "confirm-rollback-and-monitor":
        return [
            "Confirm rollback completion in the deployment system.",
            "Monitor the stable revision until the SLO sample recovers.",
        ]
    if decision.action == "verify-rollback-target":
        return ["Verify the rollback target before shifting traffic."]
    return [
        "Stop traffic to the candidate revision.",
        "Escalate with the failed probes and evidence digest.",
    ]
