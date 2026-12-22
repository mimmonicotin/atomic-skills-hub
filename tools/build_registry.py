#!/usr/bin/env python3
"""Strict Zero-Tolerance CI validator & registry.json builder for atomic-skills-hub."""
from __future__ import annotations

import json
import sys
from pathlib import Path

HUB_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import author_security  # noqa: E402
import skill_security  # noqa: E402


def build_registry(hub_root: Path = HUB_ROOT, *, write: bool = True) -> dict:
    skills_dir = hub_root / "skills"
    authors_doc = author_security.load_json_optional(hub_root / "authors.json")
    revoked_doc = author_security.load_json_optional(hub_root / "revoked.json")
    entries = []
    errors = []

    raw_items = []
    for path in sorted(skills_dir.rglob("*.atomic-skill")):
        rel = path.relative_to(hub_root).as_posix()
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            raw_items.append((path, rel, doc))
        except Exception as exc:
            errors.append(f"{rel}: {exc}")

    all_ids = [d.get("id", "") for _, _, d in raw_items]
    for path, rel, doc in raw_items:
        try:
            report = skill_security.validate_skill_strict(doc, require_sha256=True, community_mode=True)
            auth = author_security.validate_author_binding(
                skill_id=doc["id"],
                author_handle=doc.get("author", "@community"),
                authors_doc=authors_doc,
                revoked_doc=revoked_doc,
                existing_skill_ids=all_ids,
                doc=doc,
            )
            caps = author_security.extract_capabilities(doc)
            entries.append({
                "id": doc["id"],
                "name": doc["name"],
                "description": doc.get("description", ""),
                "category": doc.get("category", path.parent.name),
                "author": auth["author"],
                "author_tier": auth["tier"],
                "author_tier_label": auth["tier_label"],
                "quarantine": auth["quarantine"],
                "tags": doc.get("tags", []),
                "risk": report["risk"],
                "steps_count": report["steps_count"],
                "capabilities": caps,
                "sha256": report["canonical_sha256"],
                "path": rel,
            })
        except Exception as exc:
            errors.append(f"{rel}: {exc}")

    if errors:
        print("VALIDATION FAILED (zero-tolerance):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        sys.exit(1)

    # Check unique IDs
    ids = [e["id"] for e in entries]
    if len(ids) != len(set(ids)):
        print("VALIDATION FAILED: duplicate skill id detected", file=sys.stderr)
        sys.exit(1)

    reg = {
        "schema": "atomic.hub.registry.v2",
        "verified_policy": "zero-tolerance-declarative-v2-author-bound",
        "count": len(entries),
        "revoked_count": len((revoked_doc or {}).get("revoked_sha256") or []) + len((revoked_doc or {}).get("revoked_authors") or []),
        "skills": entries,
    }
    if write:
        (hub_root / "registry.json").write_text(json.dumps(reg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"VERIFIED OK: {len(entries)} declarative .atomic-skill files passed all 10 payload + author supply-chain rules.")
    return reg


if __name__ == "__main__":
    build_registry(write="--check" not in sys.argv)
