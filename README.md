# Azure SRE Incident Readiness

An offline-first reference implementation for turning deployment evidence into a deterministic incident handoff for Azure platform teams.

## Why this matters

A deployment can be green while the service is failing its SLO or while rollback evidence is incomplete. This project makes the responder decision explicit: classify the candidate revision, verify the rollback target, preserve the evidence that explains the decision, and expose a small JSON contract that CI or an Azure DevOps job can consume.

The implementation uses Python's standard library and local fixtures. It does not call Azure, require paid resources, or mutate production systems.

## Capabilities

- Classify healthy, recoverable, and critical deployment incidents from structured evidence.
- Compare observed success rate with the declared SLO target and preserve the error-budget signal.
- Require an independently verified rollback before calling a failed rollout recovered.
- Produce a stable incident handoff with failed probes, responder action, and next steps.
- Return stable exit codes for automation: `0` healthy, `1` action required, `2` invalid evidence.
- Export deterministic Prometheus gauges for severity, recovery, SLO state, error-budget burn, failed probes, and responder action.
- Redact credential-like fields recursively before a handoff is retained or exported.
- Build a bounded retention manifest with a sanitized-evidence digest and reject expired evidence.
- Render a deterministic deployment-to-triage timeline for responder handoffs and CI artifacts.
- Run the same checks locally or in GitHub Actions before evidence is attached to a release record.

## Quick start

```bash
python -m unittest discover -s tests -v
python -m py_compile scripts/triage_incident.py src/incident_readiness.py
python scripts/triage_incident.py examples/incident-evidence.json
python scripts/triage_incident.py examples/incident-evidence.json --format prometheus
python scripts/triage_incident.py examples/incident-evidence.json --redact
python scripts/retention.py examples/incident-evidence.json --created-at 2026-12-07T00:00:00Z --retention-days 7 --as-of 2026-12-08T00:00:00Z
python scripts/timeline.py examples/incident-evidence.json
```

The example intentionally represents a failed candidate with a verified rollback. The JSON output contains the incident severity, SLO comparison, recovery state, failed probes, and responder action.

## Evidence contract

```json
{
  "incident_id": "rel-2026-12-07-001",
  "service": "checkout-api",
  "environment": "staging",
  "deployment": {
    "candidate_revision": "2026.12.07.1",
    "candidate_healthy": false,
    "failed_probes": [
      {"name": "checkout-readiness", "reason": "HTTP 503"}
    ]
  },
  "rollback": {
    "target_revision": "2026.12.06.4",
    "verified": true
  },
  "slo": {
    "success_rate": 0.982,
    "target": 0.995
  }
}
```

Evidence is data only. The tool does not make a production change; it reports the next safe action for a release or incident workflow.

## Responder workflow

1. Capture deployment, probe, rollback, and SLO evidence from Azure Monitor, AKS, Container Apps, or an Azure DevOps stage.
2. Validate the evidence locally with the standard-library test suite.
3. Run the triage gate, optionally redact credential-like fields, and attach its JSON handoff to the release or incident record.
4. Render the deployment, probe, SLO, rollback, and triage phases as a deterministic timeline for the handoff.
5. Create a retention manifest and verify its expiry before storing the evidence.
6. Continue only when the candidate is healthy and the SLO target is met.
7. If the candidate fails, require a healthy rollback target; otherwise stop traffic and escalate.
8. Export the handoff gauges to an incident dashboard and use the failed probe list to drive ownership and follow-up.

## Validation

GitHub Actions compiles the implementation and runs the unit tests on every push and pull request. The workflow is offline-safe and uses no credentials or cloud resources.

## Next increments

- Add Azure Monitor and Application Insights adapters that map provider responses to this evidence contract.
- Add Azure Monitor and Application Insights adapters that map provider responses to this evidence contract.
