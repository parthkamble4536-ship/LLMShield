#!/usr/bin/env python3
"""LLMShield Release Packager.

Builds clean, reproducible, secret-free release distribution bundles (.tar.gz and .zip)
with cryptographic SHA-256 checksums and release manifests.

Usage:
    python scripts/package_release.py [--version VERSION] [--dest-dir DEST_DIR] [--dry-run]
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tarfile
import zipfile

# Root directory of LLMShield repository
REPO_ROOT = Path(__file__).resolve().parent.parent

# Patterns and exact names unconditionally EXCLUDED from release archives
EXCLUDE_PATTERNS = [
    # VCS & Git
    re.compile(r"(^|[/\\])\.git([/\\]|$)"),
    re.compile(r"(^|[/\\])\.github([/\\]|$)"),
    # Virtual environments
    re.compile(r"(^|[/\\])\.venv([/\\]|$)"),
    re.compile(r"(^|[/\\])venv([/\\]|$)"),
    re.compile(r"(^|[/\\])env([/\\]|$)"),
    # Secrets & local config
    re.compile(r"(^|[/\\])\.env$"),
    re.compile(r"(^|[/\\])\.env\..+$"),  # excludes .env.local, .env.backup, but we allow .env.example
    re.compile(r".*\.(key|pem|secret)$"),
    # Databases & persistence
    re.compile(r"(^|[/\\])data([/\\]|$)"),
    re.compile(r".*\.(db|db-wal|db-shm|sqlite|sqlite3)$"),
    # Caches and bytecode
    re.compile(r"(^|[/\\])__pycache__([/\\]|$)"),
    re.compile(r".*\.(pyc|pyo|pyd)$"),
    re.compile(r"(^|[/\\])\.pytest_cache([/\\]|$)"),
    re.compile(r"(^|[/\\])\.mypy_cache([/\\]|$)"),
    re.compile(r"(^|[/\\])\.ruff_cache([/\\]|$)"),
    re.compile(r"(^|[/\\])htmlcov([/\\]|$)"),
    re.compile(r"(^|[/\\])\.coverage.*$"),
    re.compile(r"(^|[/\\])coverage\.xml$"),
    # Internal development audits and verification records
    re.compile(r"(^|[/\\])audit([/\\]|$)"),
    # Build artifacts
    re.compile(r"(^|[/\\])dist([/\\]|$)"),
    re.compile(r"(^|[/\\])build([/\\]|$)"),
    re.compile(r".*\.egg-info([/\\]|$)"),
    # Scratch, logs, and temp files
    re.compile(r".*\.log$"),
    re.compile(r"(^|[/\\])scratch([/\\]|$)"),
    re.compile(r"(^|[/\\])\.idea([/\\]|$)"),
    re.compile(r"(^|[/\\])\.vscode([/\\]|$)"),
]

# Explicit allowed files that might match a generic pattern (e.g., .env.example)
ALLOWED_EXPLICIT = {
    ".env.example",
    "docker/.env.example",
}


def should_exclude(rel_path: str) -> bool:
    """Check if a relative path should be excluded from release distribution."""
    # Normalize path separators
    norm_path = rel_path.replace("\\", "/")

    # Check explicit allowlist first
    if norm_path in ALLOWED_EXPLICIT or any(norm_path.endswith(f"/{a}") for a in ALLOWED_EXPLICIT):
        return False

    # Check exclude patterns
    for pattern in EXCLUDE_PATTERNS:
        if pattern.search(norm_path):
            return True

    return False


def collect_release_files(root_dir: Path) -> list[Path]:
    """Scan the repository and collect all files eligible for release packaging."""
    release_files: list[Path] = []

    for path in sorted(root_dir.rglob("*")):
        if path.is_file():
            rel_path = path.relative_to(root_dir)
            if not should_exclude(str(rel_path)):
                release_files.append(path)

    return release_files


def calculate_sha256(file_path: Path) -> str:
    """Calculate the SHA-256 hex digest of a file."""
    hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def get_version() -> str:
    """Read version from pyproject.toml or fall back to default."""
    pyproject = REPO_ROOT / "pyproject.toml"
    if pyproject.exists():
        with open(pyproject, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip().startswith("version"):
                    parts = line.split("=")
                    if len(parts) == 2:
                        return parts[1].strip().strip('"').strip("'")
    return "0.1.0"


def create_release_bundles(
    dest_dir: Path,
    version: str,
    dry_run: bool = False,
) -> dict[str, str]:
    """Create both .tar.gz and .zip distribution bundles and return their checksums."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    files = collect_release_files(REPO_ROOT)

    bundle_prefix = f"llmshield-{version}"
    tar_path = dest_dir / f"{bundle_prefix}.tar.gz"
    zip_path = dest_dir / f"{bundle_prefix}.zip"
    manifest_path = dest_dir / f"{bundle_prefix}-manifest.json"
    checksums_path = dest_dir / "SHA256SUMS.txt"

    print(f"[LLMShield Release Packager]")
    print(f"Target Version:    {version}")
    print(f"Destination:       {dest_dir}")
    print(f"Files to package:  {len(files)}")
    print("-" * 60)

    if dry_run:
        print("[DRY RUN] Files included:")
        for p in files[:30]:
            print(f"  + {p.relative_to(REPO_ROOT)}")
        if len(files) > 30:
            print(f"  ... and {len(files) - 30} more files.")
        return {}

    # 1. Create .tar.gz archive
    print(f"Generating {tar_path.name}...")
    with tarfile.open(tar_path, "w:gz") as tar:
        for file_path in files:
            rel = file_path.relative_to(REPO_ROOT)
            archive_name = f"{bundle_prefix}/{rel.as_posix()}"
            tar.add(file_path, arcname=archive_name)

    # 2. Create .zip archive
    print(f"Generating {zip_path.name}...")
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in files:
            rel = file_path.relative_to(REPO_ROOT)
            archive_name = f"{bundle_prefix}/{rel.as_posix()}"
            zf.write(file_path, arcname=archive_name)

    # 3. Compute checksums
    tar_sha256 = calculate_sha256(tar_path)
    zip_sha256 = calculate_sha256(zip_path)

    # 4. Write SHA256SUMS.txt
    with open(checksums_path, "w", encoding="utf-8") as f:
        f.write(f"{tar_sha256}  {tar_path.name}\n")
        f.write(f"{zip_sha256}  {zip_path.name}\n")

    # 5. Write Release Manifest
    manifest_data = {
        "project": "LLMShield",
        "version": version,
        "files_count": len(files),
        "artifacts": [
            {
                "file": tar_path.name,
                "format": "tar.gz",
                "sha256": tar_sha256,
                "size_bytes": tar_path.stat().st_size,
            },
            {
                "file": zip_path.name,
                "format": "zip",
                "sha256": zip_sha256,
                "size_bytes": zip_path.stat().st_size,
            },
        ],
        "manifest_files": [f.relative_to(REPO_ROOT).as_posix() for f in files],
    }

    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest_data, f, indent=2)

    print("-" * 60)
    print(f"SUCCESS: Release bundles created:")
    print(f"  {tar_path.name}: {tar_sha256}")
    print(f"  {zip_path.name}: {zip_sha256}")
    print(f"Checksums saved to: {checksums_path}")
    print(f"Manifest saved to:  {manifest_path}")

    return {
        "tar.gz": tar_sha256,
        "zip": zip_sha256,
    }


def main():
    parser = argparse.ArgumentParser(description="Package LLMShield into distributable release bundles.")
    parser.add_argument("--version", default=get_version(), help="Release version string")
    parser.add_argument("--dest-dir", type=Path, default=REPO_ROOT / "dist", help="Output directory")
    parser.add_argument("--dry-run", action="store_true", help="List files without creating archive")
    args = parser.parse_args()

    create_release_bundles(args.dest_dir, args.version, args.dry_run)


if __name__ == "__main__":
    main()
