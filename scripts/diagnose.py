#!/usr/bin/env python3
"""LLMShield Operational Diagnostics & Health Inspection CLI.

Verifies database connectivity, migrations, keys, configuration, and security settings
without leaking secrets or credentials.

Usage:
    python scripts/diagnose.py [--json]
"""

import argparse
import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.app.cli.diagnostics import run_diagnostics


def main():
    parser = argparse.ArgumentParser(description="LLMShield Operational Diagnostics")
    parser.add_argument("--json", action="store_true", help="Output report in JSON format")
    args = parser.parse_args()

    report = run_diagnostics()

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
        sys.exit(0 if report.overall_status in ("HEALTHY", "DEGRADED") else 1)

    print("=" * 70)
    print("LLMShield — Operational Diagnostics & Health Check")
    print("=" * 70)

    for c in report.checks:
        tag = f"[{c.status:^6}]"
        print(f"{tag} {c.name:30} : {c.detail}")

    print("=" * 70)
    print(f"Overall Platform Health Status: {report.overall_status}")
    print("=" * 70)

    if report.overall_status == "HEALTHY":
        print("[OK] All core services, database, cryptography, and configurations are nominal.")
        sys.exit(0)
    elif report.overall_status == "DEGRADED":
        print("[NOTICE] Core platform is functional; optional components or non-critical notices reported above.")
        sys.exit(0)
    else:
        print("[ERROR] Critical configuration or service issues detected. Review FAILED items above.")
        sys.exit(1)


if __name__ == "__main__":
    main()
