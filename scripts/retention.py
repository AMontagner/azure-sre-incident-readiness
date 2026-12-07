#!/usr/bin/env python3
"""Build and verify a bounded retention manifest for incident evidence."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from incident_readiness import (  # noqa: E402
    EvidenceError,
    build_retention_manifest,
    verify_retention,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path, help="JSON evidence file")
    parser.add_argument("--created-at", required=True, help="ISO-8601 creation time")
    parser.add_argument("--retention-days", type=int, default=7)
    parser.add_argument("--as-of", required=True, help="ISO-8601 verification time")
    args = parser.parse_args()
    try:
        evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
        manifest = build_retention_manifest(
            evidence, args.created_at, args.retention_days
        )
        verify_retention(manifest, args.as_of)
    except (OSError, json.JSONDecodeError, EvidenceError) as exc:
        print(f"invalid retention metadata: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
