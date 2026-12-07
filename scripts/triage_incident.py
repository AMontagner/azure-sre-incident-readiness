#!/usr/bin/env python3
"""CLI for producing an incident handoff from deployment evidence."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from incident_readiness import EvidenceError, render_handoff, render_metrics, sanitize_evidence  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path, help="JSON evidence file")
    parser.add_argument("--format", choices=("json", "prometheus"), default="json")
    parser.add_argument("--redact", action="store_true", help="redact credential-like fields before rendering")
    args = parser.parse_args()
    try:
        evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
        if args.redact:
            evidence = sanitize_evidence(evidence)
        handoff = render_handoff(evidence)
    except (OSError, json.JSONDecodeError, EvidenceError) as exc:
        print(f"invalid evidence: {exc}", file=sys.stderr)
        return 2
    if args.format == "prometheus":
        print(render_metrics(evidence), end="")
    else:
        print(json.dumps(handoff, indent=2, sort_keys=True))
    return 0 if handoff["severity"] == "info" else 1


if __name__ == "__main__":
    raise SystemExit(main())
