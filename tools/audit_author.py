#!/usr/bin/env python3
"""Author & Supply-Chain PR Auditor for atomic-skills-hub (GitHub-native, $0 server cost)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

HUB_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import author_security  # noqa: E402
import skill_security  # noqa: E402


def _changed_files_from_git(base_ref: str = "origin/main") -> list[str]:
    try:
        out = subprocess.check_output(
            ["git", "diff", "--name-only", f"{base_ref}...HEAD"],
            cwd=HUB_ROOT,
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return [ln.strip() for ln in out.splitlines() if ln.strip()]
    except Exception:
        return []


def audit_hub(hub_root: Path = HUB_ROOT, *, strict_pr: bool = False) -> dict:
    authors_doc = author_security.load_json_optional(hub_root / "authors.json")
    revoked_doc = author_security.load_json_optional(hub_root / "revoked.json")
    if authors_doc is None or authors_doc.get("schema") != author_security.SCHEMA_AUTHORS:
        raise RuntimeError("Missing or invalid authors.json")
    if revoked_doc is None or revoked_doc.get("schema") != author_security.SCHEMA_REVOKED:
        raise RuntimeError("Missing or invalid revoked.json")

    skill_paths = sorted((hub_root / "skills").rglob("*.atomic-skill"))
    all_docs: list[tuple[Path, dict]] = []
    for p in skill_paths:
        all_docs.append((p, json.loads(p.read_text(encoding="utf-8"))))
    all_ids = [d.get("id", "") for _, d in all_docs]

    github_user_id = os.environ.get("PR_AUTHOR_GITHUB_ID") or None
    account_created_at = os.environ.get("PR_AUTHOR_CREATED_AT") or None
    signed_commit = os.environ.get("PR_COMMIT_VERIFIED", "").lower() == "true"

    errors: list[str] = []
    warnings: list[str] = []
    reports: list[dict] = []

    for path, doc in all_docs:
        rel = path.relative_to(hub_root).as_posix()
        try:
            skill_security.validate_skill_strict(doc, require_sha256=True, community_mode=True)
            auth = author_security.validate_author_binding(
                skill_id=doc["id"],
                author_handle=doc.get("author", ""),
                authors_doc=authors_doc,
                revoked_doc=revoked_doc,
                github_user_id=github_user_id if strict_pr else None,
                account_created_at=account_created_at if strict_pr else None,
                signed_commit=signed_commit,
                existing_skill_ids=all_ids,
                doc=doc,
            )
            caps = author_security.extract_capabilities(doc)
            warnings.extend(f"{rel}: {w}" for w in auth.get("warnings") or [])
            reports.append({
                "id": doc["id"],
                "author": auth["author"],
                "tier": auth["tier"],
                "tier_label": auth["tier_label"],
                "quarantine": auth["quarantine"],
                "capabilities": caps,
            })
        except Exception as exc:
            errors.append(f"{rel}: {exc}")

    # Blast-radius guard for PRs
    if strict_pr:
        changed = [f for f in _changed_files_from_git() if f.startswith("skills/") and f.endswith(".atomic-skill")]
        if len(changed) > 1:
            warnings.append(f"blast_radius_high: PR modifies {len(changed)} skills ({', '.join(changed[:5])})")

    if errors:
        print("AUTHOR AUDIT FAILED (zero-tolerance):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        sys.exit(1)

    for w in warnings:
        print(f"WARNING: {w}")
    print(f"AUTHOR AUDIT OK: {len(reports)} skills verified against authors.json & revoked.json.")
    return {"ok": True, "count": len(reports), "warnings": warnings, "skills": reports}


if __name__ == "__main__":
    audit_hub(strict_pr="--pr" in sys.argv)
