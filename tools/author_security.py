"""
author_security.py — Supply-Chain, Author Trust & Anti-Rug-Pull Validator for .atomic-skill.

Complements skill_security.py (which validates the JSON payload):
  1. Immutable ownership binding via numeric github_user_id (never username alone).
  2. Anti-typosquatting & Unicode homoglyph/confusable skeleton detection (IDs & authors).
  3. Account-age risk policy (<7d hard block, <30d quarantine T0 manual review).
  4. Instant kill-switch check (revoked.json SHA-256 & revoked authors).
  5. Semantic diff & blast-radius analyzer (detects risk escalation, new HTTPS domains, new tools).
  6. Capability extractor for explicit user-visible capability pinning.
  7. Untrusted-data framing helper to reduce indirect prompt injection when LLMs read community metadata.
"""
from __future__ import annotations

import datetime as _dt
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SCHEMA_AUTHORS = "atomic.hub.authors.v1"
SCHEMA_REVOKED = "atomic.hub.revoked.v1"
TIER_LABELS = {
    "T0": "Unverified",
    "T1": "Community",
    "T2": "Verified Creator",
    "T3": "Official Core",
}
MIN_AGE_BLOCK_DAYS = 7
MIN_AGE_QUARANTINE_DAYS = 30

_CONFUSABLE_MAP = str.maketrans({
    # Cyrillic lookalikes
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u043a": "k", "\u043c": "m", "\u0442": "t", "\u043d": "h", "\u0432": "b",
    # Greek lookalikes
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p", "\u03c5": "u",
    "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03c7": "x",
    # Common digit/leet lookalikes
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
})

_STRIP_RE = re.compile(r"[^a-z0-9]+")
_BAD_TAG_RE = re.compile(r"</?\s*untrusted_community_data[^>]*>", re.I)
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")


class AuthorSecurityError(ValueError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def normalize_handle(handle: str) -> str:
    return (handle or "").strip().lstrip("@").lower()


def normalize_confusable(text: str) -> str:
    """Folds Cyrillic/Greek/digit lookalikes and punctuation into a comparison skeleton."""
    s = (text or "").strip().lstrip("@").lower().translate(_CONFUSABLE_MAP)
    return _STRIP_RE.sub("", s)


def edit_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def check_typosquatting(candidate: str, existing: list[str], *, kind: str = "id") -> None:
    """Blocks exact confusable homoglyphs and close typosquats against existing IDs or handles."""
    cand_norm = normalize_handle(candidate)
    cand_skel = normalize_confusable(candidate)
    if not cand_skel:
        raise AuthorSecurityError(f"invalid_{kind}", candidate)
    for other in existing:
        oth_norm = normalize_handle(other)
        if oth_norm == cand_norm:
            continue
        oth_skel = normalize_confusable(other)
        if cand_skel == oth_skel:
            raise AuthorSecurityError("homoglyph_collision", f"{candidate} ~ {other}")
        if min(len(cand_skel), len(oth_skel)) >= 6 and edit_distance(cand_skel, oth_skel) <= 1:
            raise AuthorSecurityError("typosquat_detected", f"{candidate} ~ {other}")


def extract_capabilities(doc: dict[str, Any]) -> dict[str, Any]:
    """Extracts exact tools and HTTPS domains used by a skill for capability pinning."""
    tools: set[str] = set()
    domains: set[str] = set()
    for step in doc.get("steps") or []:
        if not isinstance(step, dict):
            continue
        tool = str(step.get("tool") or "").strip()
        if tool:
            tools.add(tool)
        if tool == "open_app_or_url":
            target = str((step.get("args") or {}).get("target") or "").strip()
            host = (urlsplit(target).hostname or "").lower().strip(".")
            if host:
                domains.add(host)
    return {
        "tools": sorted(tools),
        "domains": sorted(domains),
        "risk": str(doc.get("risk") or "confirm"),
        "steps_count": len(doc.get("steps") or []),
    }


def check_revoked(doc: dict[str, Any], revoked_doc: dict[str, Any] | None) -> None:
    """Fails closed if a skill SHA-256 or its author is listed in revoked.json."""
    if not isinstance(revoked_doc, dict):
        return
    sha = str(doc.get("sha256") or "").strip().lower()
    author = normalize_handle(str(doc.get("author") or ""))
    rev_hashes = {
        str(item.get("sha256") if isinstance(item, dict) else item).strip().lower()
        for item in (revoked_doc.get("revoked_sha256") or [])
    }
    if sha and sha in rev_hashes:
        raise AuthorSecurityError("skill_revoked", sha[:12])
    rev_authors = {
        normalize_handle(str(item.get("handle") if isinstance(item, dict) else item))
        for item in (revoked_doc.get("revoked_authors") or [])
    }
    if author and author in rev_authors:
        raise AuthorSecurityError("author_revoked", author)


def is_revoked_local(doc: dict[str, Any], revoked_doc: dict[str, Any] | None) -> tuple[bool, str]:
    try:
        check_revoked(doc, revoked_doc)
        return False, ""
    except AuthorSecurityError as exc:
        return True, exc.code


def load_json_optional(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _account_age_days(created_iso: str | None) -> int | None:
    if not created_iso:
        return None
    try:
        txt = created_iso.replace("Z", "+00:00")
        dt = _dt.datetime.fromisoformat(txt)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        now = _dt.datetime.now(_dt.timezone.utc)
        return max(0, (now - dt).days)
    except ValueError:
        return None


def evaluate_author_tier(
    entry: dict[str, Any] | None,
    *,
    account_age_days: int | None = None,
    signed_commit: bool = False,
) -> dict[str, Any]:
    """Determines T0..T3 trust tier honestly from verifiable signals only."""
    warnings: list[str] = []
    if entry and entry.get("revoked"):
        raise AuthorSecurityError("author_revoked", str(entry.get("handle") or ""))

    if account_age_days is not None:
        if account_age_days < MIN_AGE_BLOCK_DAYS:
            raise AuthorSecurityError("account_too_new", f"{account_age_days}d < {MIN_AGE_BLOCK_DAYS}d")
        if account_age_days < MIN_AGE_QUARANTINE_DAYS:
            warnings.append(f"account_age_quarantine:{account_age_days}d")
            return {"tier": "T0", "tier_label": TIER_LABELS["T0"], "quarantine": True, "warnings": warnings}

    tier = str((entry or {}).get("tier") or "T0").upper()
    if tier not in TIER_LABELS:
        tier = "T0"
    if tier in ("T2", "T3") and entry and entry.get("signature_required") and not signed_commit:
        warnings.append("unsigned_commit_downgraded")
        tier = "T1"
    return {
        "tier": tier,
        "tier_label": TIER_LABELS[tier],
        "quarantine": tier == "T0",
        "warnings": warnings,
    }


def validate_author_binding(
    *,
    skill_id: str,
    author_handle: str,
    authors_doc: dict[str, Any] | None,
    revoked_doc: dict[str, Any] | None = None,
    github_user_id: int | str | None = None,
    account_created_at: str | None = None,
    signed_commit: bool = False,
    existing_skill_ids: list[str] | None = None,
    doc: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validates author identity, ownership immutability, age, revocations, and typosquatting."""
    if doc is not None:
        check_revoked(doc, revoked_doc)
    else:
        check_revoked({"author": author_handle, "sha256": ""}, revoked_doc)

    norm_handle = normalize_handle(author_handle)
    authors_list = list((authors_doc or {}).get("authors") or [])
    by_handle = {normalize_handle(str(a.get("handle") or "")): a for a in authors_list if isinstance(a, dict)}
    existing_handles = list(by_handle.keys())

    # Check author handle typosquatting/homoglyphs against registered authors
    if norm_handle not in by_handle:
        check_typosquatting(norm_handle, existing_handles, kind="author")

    # Check skill ID typosquatting/homoglyphs against existing IDs
    if existing_skill_ids:
        check_typosquatting(skill_id, existing_skill_ids, kind="id")

    entry = by_handle.get(norm_handle)
    age_days = _account_age_days(account_created_at)
    if age_days is None and entry and entry.get("first_seen"):
        age_days = None  # registry first_seen is tracked separately, never spoofed as GitHub age

    # Immutable ownership binding per skill_id
    for owner_handle, owner in by_handle.items():
        owned = set(owner.get("owned_skills") or [])
        if skill_id in owned:
            owner_gid = owner.get("github_user_id")
            if owner_handle != norm_handle:
                raise AuthorSecurityError("ownership_mismatch", f"{skill_id} owned by @{owner_handle}")
            if (
                github_user_id is not None
                and owner_gid is not None
                and not str(owner_gid).startswith("UNBOUND")
                and str(owner_gid) != str(github_user_id)
            ):
                raise AuthorSecurityError("ownership_mismatch", f"github_user_id mismatch for {skill_id}")

    tier_info = evaluate_author_tier(entry, account_age_days=age_days, signed_commit=signed_commit)
    return {
        "author": f"@{norm_handle}" if norm_handle else "@unknown",
        "github_user_id": str(github_user_id) if github_user_id is not None else str((entry or {}).get("github_user_id") or "UNBOUND"),
        "registered": entry is not None,
        "account_age_days": age_days,
        **tier_info,
    }


def diff_skill(old_doc: dict[str, Any] | None, new_doc: dict[str, Any]) -> dict[str, Any]:
    """Computes a semantic capability diff to prevent silent rug pulls on skill updates."""
    new_caps = extract_capabilities(new_doc)
    if not old_doc:
        return {
            "is_update": False,
            "hash_changed": True,
            "risk_escalated": new_caps["risk"] == "confirm",
            "added_tools": new_caps["tools"],
            "removed_tools": [],
            "new_domains": new_caps["domains"],
            "steps_delta": new_caps["steps_count"],
            "high_risk_change": False,
            "requires_reapproval": True,
            "summary": "Prima installazione (trusted: false fino a revisione).",
        }
    old_caps = extract_capabilities(old_doc)
    old_sha = str(old_doc.get("sha256") or "").lower()
    new_sha = str(new_doc.get("sha256") or "").lower()
    added_tools = sorted(set(new_caps["tools"]) - set(old_caps["tools"]))
    removed_tools = sorted(set(old_caps["tools"]) - set(new_caps["tools"]))
    new_domains = sorted(set(new_caps["domains"]) - set(old_caps["domains"]))
    risk_escalated = old_caps["risk"] == "safe" and new_caps["risk"] == "confirm"
    steps_delta = new_caps["steps_count"] - old_caps["steps_count"]
    hash_changed = old_sha != new_sha
    high_risk_change = bool(risk_escalated or new_domains or added_tools)

    notes = []
    if risk_escalated:
        notes.append("rischio salito safe→confirm")
    if new_domains:
        notes.append("nuovi domini: " + ", ".join(new_domains))
    if added_tools:
        notes.append("nuovi tool: " + ", ".join(added_tools))
    if removed_tools:
        notes.append("rimossi tool: " + ", ".join(removed_tools))
    if steps_delta:
        notes.append(f"step {'+' if steps_delta > 0 else ''}{steps_delta}")
    if not notes:
        notes.append("contenuto invariato" if not hash_changed else "modifica minore metadati/step")

    return {
        "is_update": True,
        "hash_changed": hash_changed,
        "risk_escalated": risk_escalated,
        "added_tools": added_tools,
        "removed_tools": removed_tools,
        "new_domains": new_domains,
        "steps_delta": steps_delta,
        "high_risk_change": high_risk_change,
        "requires_reapproval": hash_changed,
        "summary": "; ".join(notes),
    }


def wrap_untrusted_metadata(text: Any, max_len: int = 240) -> str:
    """Sanitizes and frames community-authored text as untrusted data for LLM prompt-injection defense."""
    clean = _CTRL_RE.sub("", str(text or ""))
    clean = _BAD_TAG_RE.sub("[tag-removed]", clean).strip()
    if len(clean) > max_len:
        clean = clean[:max_len] + "…"
    return f"<untrusted_community_data>{clean}</untrusted_community_data>"
