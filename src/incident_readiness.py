"""Deterministic incident triage for deployment and SLO evidence."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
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



def _parse_utc(value: Any, name: str) -> datetime:
    if not isinstance(value, str):
        raise EvidenceError(f"{name} must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise EvidenceError(f"{name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise EvidenceError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def build_retention_manifest(
    evidence: Mapping[str, Any], created_at: str, retention_days: int
) -> dict[str, Any]:
    """Build a bounded manifest for sanitized evidence."""
    if isinstance(retention_days, bool) or not isinstance(retention_days, int):
        raise EvidenceError("retention_days must be an integer")
    if not 1 <= retention_days <= 90:
        raise EvidenceError("retention_days must be between 1 and 90")
    created = _parse_utc(created_at, "created_at")
    sanitized = sanitize_evidence(_require_mapping(evidence, "evidence"))
    canonical = json.dumps(
        sanitized, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    digest = hashlib.sha256(canonical).hexdigest()
    expires = (created + timedelta(days=retention_days)).isoformat().replace(
        "+00:00", "Z"
    )
    return {
        "classification": "incident-evidence",
        "created_at": created.isoformat().replace("+00:00", "Z"),
        "expires_at": expires,
        "retention_days": retention_days,
        "evidence_sha256": digest,
    }


def verify_retention(manifest: Mapping[str, Any], as_of: str) -> bool:
    """Verify retention metadata and reject expired evidence."""
    data = _require_mapping(manifest, "manifest")
    days = data.get("retention_days")
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 90:
        raise EvidenceError("manifest retention_days must be between 1 and 90")
    created = _parse_utc(data.get("created_at"), "manifest.created_at")
    expires = _parse_utc(data.get("expires_at"), "manifest.expires_at")
    if expires != created + timedelta(days=days):
        raise EvidenceError("manifest expiry does not match retention_days")
    digest = data.get("evidence_sha256")
    if not isinstance(digest, str) or len(digest) != 64:
        raise EvidenceError("manifest evidence_sha256 must be a SHA-256 digest")
    if any(character not in "0123456789abcdef" for character in digest):
        raise EvidenceError("manifest evidence_sha256 must be lowercase hexadecimal")
    if _parse_utc(as_of, "as_of") >= expires:
        raise EvidenceError("retention window has expired")
    return True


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


def render_timeline(evidence: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Build a deterministic incident phase timeline for responder handoffs."""
    handoff = render_handoff(evidence)
    failed_probes = handoff["failed_probes"]
    return [
        {
            "phase": "deployment",
            "status": "healthy" if not failed_probes else "failed",
            "candidate_revision": handoff["candidate_revision"],
        },
        {
            "phase": "probes",
            "status": "healthy" if not failed_probes else "failed",
            "failed_probe_count": len(failed_probes),
        },
        {
            "phase": "slo",
            "status": "met" if handoff["slo"]["met"] else "breached",
            "success_rate": handoff["slo"]["success_rate"],
            "target": handoff["slo"]["target"],
            "error_budget_burn": handoff["slo"]["error_budget_burn"],
        },
        {
            "phase": "rollback",
            "status": "verified" if handoff["recovered"] else "unverified",
            "target_revision": handoff["rollback_target"],
        },
        {
            "phase": "triage",
            "status": handoff["severity"],
            "action": handoff["action"],
            "next_steps": handoff["next_steps"],
        },
    ]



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
