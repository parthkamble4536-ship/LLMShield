#!/usr/bin/env python3
"""LLMShield First-Run Setup CLI.

Automates environment provisioning, directory initialization, safe configuration generation,
database migrations, and cryptographic key setup.

Usage:
    python scripts/setup.py [--force-env] [--json]
"""

import argparse
import json
import sys
from pathlib import Path

# Add project root to sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.app.cli.setup_runner import run_full_setup


def main():
    parser = argparse.ArgumentParser(description="LLMShield Automated First-Run Setup")
    parser.add_argument("--force-env", action="store_true", help="Overwrite existing .env file if present")
    parser.add_argument("--json", action="store_true", help="Output results in JSON format")
    args = parser.parse_args()

    result = run_full_setup(force_env=args.force_env)

    if args.json:
        data = {
            "success": result.success,
            "steps": [{"name": s.name, "status": s.status, "detail": s.detail} for s in result.steps],
            "errors": result.errors,
        }
        print(json.dumps(data, indent=2))
        sys.exit(0 if result.success else 1)

    print("=" * 60)
    print("LLMShield — First-Run Installation & Configuration Setup")
    print("=" * 60)

    for step in result.steps:
        tag = f"[{step.status:^8}]"
        print(f"{tag} {step.name:32} : {step.detail}")

    print("=" * 60)
    if result.success:
        print("[SUCCESS] LLMShield has been successfully initialized and configured.")
        print("To start the server:")
        print("  Windows:  .\\scripts\\windows\\start.ps1   OR   uvicorn backend.app.main:app --port 8000")
        print("  Linux:    ./scripts/linux/start.sh     OR   uvicorn backend.app.main:app --port 8000")
        sys.exit(0)
    else:
        print("[FAILURE] Setup encountered errors:")
        for err in result.errors:
            print(f"  - {err}")
        sys.exit(1)


if __name__ == "__main__":
    main()
