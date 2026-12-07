import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from incident_readiness import (EvidenceError, build_retention_manifest, evaluate_evidence, render_handoff, render_metrics, render_timeline, sanitize_evidence, verify_retention)


def evidence(candidate_healthy, rollback_verified, success_rate=0.995):
    return {
        "incident_id": "rel-test",
        "service": "checkout-api",
        "environment": "staging",
        "deployment": {
            "candidate_revision": "candidate",
            "candidate_healthy": candidate_healthy,
            "failed_probes": [] if candidate_healthy else [{"name": "ready", "reason": "503"}],
        },
        "rollback": {"target_revision": "stable", "verified": rollback_verified},
        "slo": {"success_rate": success_rate, "target": 0.995},
    }


class IncidentReadinessTests(unittest.TestCase):
    def test_healthy_candidate_can_continue(self):
        decision = evaluate_evidence(evidence(True, True))
        self.assertEqual(("info", "continue-monitoring", True), (
            decision.severity, decision.action, decision.recovered
        ))
        self.assertTrue(decision.slo_met)

    def test_failed_candidate_with_verified_rollback_is_recoverable(self):
        handoff = render_handoff(evidence(False, True, 0.982))
        self.assertEqual("warning", handoff["severity"])
        self.assertEqual("confirm-rollback-and-monitor", handoff["action"])
        self.assertTrue(handoff["recovered"])
        self.assertEqual(1, len(handoff["failed_probes"]))

    def test_missing_rollback_verification_is_critical(self):
        decision = evaluate_evidence(evidence(False, False, 0.982))
        self.assertEqual("critical", decision.severity)
        self.assertEqual("stop-traffic-and-escalate", decision.action)
        self.assertFalse(decision.recovered)


    def test_prometheus_metrics_are_deterministic(self):
        metrics = render_metrics(evidence(False, True, 0.982))
        self.assertIn('incident_readiness_recovered{service="checkout-api",environment="staging"} 1', metrics)
        self.assertIn('action="confirm-rollback-and-monitor"', metrics)
        self.assertTrue(metrics.endswith("\n"))


    def test_sanitize_evidence_redacts_nested_credentials(self):
        original = evidence(False, True, 0.982)
        original["metadata"] = {
            "authorization": "synthetic-value",
            "nested": {"api-token": "synthetic-token"},
            "owner": "platform",
        }
        sanitized = sanitize_evidence(original)
        self.assertEqual("[REDACTED]", sanitized["metadata"]["authorization"])
        self.assertEqual("[REDACTED]", sanitized["metadata"]["nested"]["api-token"])
        self.assertEqual("platform", sanitized["metadata"]["owner"])
        self.assertEqual("synthetic-value", original["metadata"]["authorization"])


    def test_timeline_orders_release_phases(self):
        timeline = render_timeline(evidence(False, True, 0.982))
        self.assertEqual(
            ["deployment", "probes", "slo", "rollback", "triage"],
            [item["phase"] for item in timeline],
        )
        self.assertEqual("failed", timeline[1]["status"])
        self.assertEqual("breached", timeline[2]["status"])
        self.assertEqual("verified", timeline[3]["status"])
        self.assertEqual("warning", timeline[4]["status"])

    def test_retention_manifest_is_bounded_and_verifiable(self):
        manifest = build_retention_manifest(
            evidence(False, True), "2026-12-07T00:00:00Z", 7
        )
        self.assertEqual(7, manifest["retention_days"])
        self.assertEqual(64, len(manifest["evidence_sha256"]))
        self.assertTrue(verify_retention(manifest, "2026-12-08T00:00:00Z"))
        with self.assertRaises(EvidenceError):
            verify_retention(manifest, "2026-12-14T00:00:00Z")

    def test_retention_days_outside_supported_window_is_rejected(self):
        with self.assertRaises(EvidenceError):
            build_retention_manifest(evidence(True, True), "2026-12-07T00:00:00Z", 91)

    def test_invalid_rate_is_rejected(self):
        invalid = evidence(True, True)
        invalid["slo"]["success_rate"] = 1.2
        with self.assertRaises(EvidenceError):
            evaluate_evidence(invalid)

    def test_example_is_json_serializable(self):
        example = pathlib.Path(__file__).resolve().parents[1] / "examples" / "incident-evidence.json"
        handoff = render_handoff(json.loads(example.read_text(encoding="utf-8")))
        self.assertIn("next_steps", handoff)


if __name__ == "__main__":
    unittest.main()
