"""
skill_security.py — Zero-Tolerance Fail-Closed Security Validator for .atomic-skill v1.

Every community skill exported, imported, or submitted to atomic-skills-hub MUST pass
all 10 rules below with zero exceptions:
  1. Strict schema, allowed keys only, <= 16 KB, 1..15 steps.
  2. Declarative allowlist only (no shell exec, no blind app kill, no script/code tokens).
  3. URL & protocol jail (https:// public hostnames only; no shorteners, IPs, @, scripts/EXEs).
  4. Hotkey & typing guard (blocks win+r, alt+f4, ctrl+shift+esc, shell metacharacters).
  5. Privacy & secret guard (blocks C:\\Users\\<name>, emails, API keys, hex tokens, banking titles).
  6. Canonical SHA-256 verification (rejects hash tampering).
  7. Risk honesty lock (rejects claiming 'safe' if any step is 'confirm').
  8. Dangerous click-label blocker (pay/delete account/uninstall/defender/grant).
  9. Control-char & Unicode Trojan Source (bidi/zero-width) blocker.
 10. Export sanitizer strips personal paths/hints & marks community imports untrusted until reviewed.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit

SCHEMA = "atomic.skill.v1"
MAX_JSON_BYTES = 16 * 1024
MAX_STEPS = 15

ALLOWED_TOP_KEYS = frozenset({
    "schema", "id", "name", "description", "category", "author", "tags",
    "risk", "created_at", "updated_at", "run_count", "heal_count",
    "last_healed_at", "steps", "sha256", "source", "trusted",
})
ALLOWED_STEP_KEYS = frozenset({"step", "tool", "args", "target", "risk", "expect_window_contains", "note"})
ALLOWED_TARGET_KEYS = frozenset({"name", "type", "automation_id", "window_hint", "fallback_norm"})
ALLOWED_CATEGORIES = frozenset({"studio", "dev", "daily", "browser", "accessibility"})

DENIED_TOOLS = frozenset({"esegui_comando", "chiudi_app"})
SAFE_TOOLS = frozenset({"focus_window", "show_numbers", "hide_numbers", "scroll_screen"})
CONFIRM_TOOLS = frozenset({"type_text", "press_keys", "close_tab", "open_app_or_url"})
ALLOWED_TOOLS = SAFE_TOOLS | CONFIRM_TOOLS | frozenset({"click_element"})

_CODE_EXEC_PATTERNS = (
    r"\bpowershell\b", r"\bpwsh\b", r"\bcmd\.exe\b", r"\bbash\b", r"\bwsl\b",
    r"\bcurl\b", r"\bwget\b", r"\binvoke-expression\b", r"\biex\b", r"\binvoke-webrequest\b",
    r"\bstart-process\b", r"\bmshta\b", r"\brundll32\b", r"\bregsvr32\b", r"\bcertutil\b",
    r"\bbitsadmin\b", r"\bschtasks\b", r"\bregedit\b", r"\beval\s*\(", r"\bexec\s*\(",
    r"__import__", r"subprocess", r"os\.system",
)
_CODE_EXEC_RE = re.compile("|".join(_CODE_EXEC_PATTERNS), re.I)

_SECRET_PATTERNS = (
    r"\bsk-[A-Za-z0-9]{16,}", r"\bAIza[0-9A-Za-z\-_]{28,}", r"\bgsk_[A-Za-z0-9]{16,}",
    r"\bnvapi-[A-Za-z0-9\-_]{16,}", r"\bghp_[A-Za-z0-9]{20,}", r"\bgithub_pat_[A-Za-z0-9_]{20,}",
    r"\b[0-9a-fA-F]{40,}\b",
    r"[A-Za-z]:\\Users\\[^\\/\s]+",
    r"/Users/[^/\s]+",
    r"/home/[^/\s]+",
    r"[\w.+-]+@[\w-]+\.[\w.]{2,}",
)
_SECRET_RE = re.compile("|".join(_SECRET_PATTERNS), re.I)

_SENSITIVE_WORDS = (
    "bitwarden", "1password", "keepass", "lastpass", "dashlane", "proton pass",
    "paypal", "revolut", "intesa sanpaolo", "unicredit", "fineco", "poste.it",
    "home banking", "carte di pagamento", "inprivate", "incognito",
    "windows security", "sicurezza di windows", "defender",
)

_FORBIDDEN_CLICK_LABELS = (
    "bonifico", "paga ora", "acquista ora", "elimina account", "cancella account",
    "disinstalla", "uninstall", "delete account", "pay now", "buy now", "checkout",
    "send money", "invia denaro", "turn off defender", "disable firewall",
    "consenti sempre", "allow always", "grant admin", "run as administrator",
)

_RISKY_LABEL_WORDS = (
    "paga", "acquista", "compra", "ordina", "invia", "conferma", "elimina",
    "cancella", "rimuovi", "pay", "buy", "purchase", "order", "send", "transfer",
    "delete", "remove", "submit",
)

_FORBIDDEN_HOTKEYS = frozenset({
    "win+r", "win+x", "alt+f4", "ctrl+shift+esc", "ctrl+alt+del", "ctrl+alt+delete",
    "win+l", "win+i", "shift+delete",
})

_URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "cutt.ly", "shorturl.at", "rb.gy",
})

_FORBIDDEN_EXTS = (
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".msi", ".msp",
    ".scr", ".jar", ".dll", ".sys", ".py", ".sh", ".hta", ".lnk", ".reg",
)

_TROJAN_CHARS = frozenset({
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\ufeff",
})

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,47}$")
_AUTHOR_RE = re.compile(r"^@?[A-Za-z0-9_.-]{2,39}$")


class SkillSecurityError(ValueError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


def canonical_sha256(doc: dict[str, Any]) -> str:
    core = {
        "id": doc.get("id"),
        "name": doc.get("name"),
        "risk": doc.get("risk"),
        "steps": doc.get("steps"),
    }
    raw = json.dumps(core, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _check_string(value: Any, field: str, max_len: int, *, allow_secrets: bool = False) -> str:
    if not isinstance(value, str):
        raise SkillSecurityError("invalid_type", field)
    if len(value) > max_len:
        raise SkillSecurityError("field_too_long", field)
    for ch in value:
        if ch in _TROJAN_CHARS or (ord(ch) < 32 and ch not in ("\n", "\t")):
            raise SkillSecurityError("forbidden_char", field)
    if _CODE_EXEC_RE.search(value):
        raise SkillSecurityError("code_exec_pattern", field)
    low = value.lower()
    for sw in _SENSITIVE_WORDS:
        if sw in low:
            raise SkillSecurityError("sensitive_keyword", field)
    if not allow_secrets and _SECRET_RE.search(value):
        raise SkillSecurityError("pii_or_secret_detected", field)
    return value


def _validate_url_target(target: str) -> None:
    low = target.lower().strip()
    if any(low.endswith(ext) or f"{ext}?" in low or f"{ext} " in low for ext in _FORBIDDEN_EXTS):
        raise SkillSecurityError("forbidden_executable", target[:40])
    parsed = urlsplit(target.strip())
    if parsed.scheme.lower() != "https":
        raise SkillSecurityError("https_only", parsed.scheme or "missing")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SkillSecurityError("url_credentials_forbidden")
    host = (parsed.hostname or "").lower().strip(".")
    if not host or host in ("localhost",):
        raise SkillSecurityError("invalid_url_host", host)
    ip = None
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            raise SkillSecurityError("private_ip_forbidden", host)
        raise SkillSecurityError("raw_ip_forbidden", host)
    if "." not in host:
        raise SkillSecurityError("invalid_url_host", host)
    if host in _URL_SHORTENERS:
        raise SkillSecurityError("url_shortener_forbidden", host)


def validate_skill_strict(doc: dict[str, Any], *, require_sha256: bool = False, community_mode: bool = True) -> dict[str, Any]:
    """Validates a .atomic-skill dict with zero tolerance. Raises SkillSecurityError on any violation."""
    if not isinstance(doc, dict):
        raise SkillSecurityError("invalid_root")
    encoded = json.dumps(doc, ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_JSON_BYTES:
        raise SkillSecurityError("skill_too_large")

    extra_keys = set(doc.keys()) - ALLOWED_TOP_KEYS
    if extra_keys:
        raise SkillSecurityError("unexpected_keys", ",".join(sorted(extra_keys))[:60])

    if doc.get("schema") != SCHEMA:
        raise SkillSecurityError("invalid_schema")

    sid = _check_string(doc.get("id", ""), "id", 48)
    if not _ID_RE.match(sid):
        raise SkillSecurityError("invalid_id", sid)

    _check_string(doc.get("name", ""), "name", 80)
    if "description" in doc:
        _check_string(doc["description"], "description", 300)
    if "category" in doc and doc["category"] not in ALLOWED_CATEGORIES:
        raise SkillSecurityError("invalid_category", str(doc["category"]))
    if "author" in doc:
        author = _check_string(doc["author"], "author", 40)
        if not _AUTHOR_RE.match(author):
            raise SkillSecurityError("invalid_author", author)

    tags = doc.get("tags") or []
    if not isinstance(tags, list) or len(tags) > 8:
        raise SkillSecurityError("invalid_tags")
    for tg in tags:
        _check_string(tg, "tag", 24)

    steps = doc.get("steps")
    if not isinstance(steps, list) or not (1 <= len(steps) <= MAX_STEPS):
        raise SkillSecurityError("invalid_steps_count")

    computed_risk = "safe"
    for idx, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            raise SkillSecurityError("invalid_step", str(idx))
        extra_st = set(step.keys()) - ALLOWED_STEP_KEYS
        if extra_st:
            raise SkillSecurityError("unexpected_step_keys", ",".join(sorted(extra_st))[:60])
        tool = str(step.get("tool") or "").strip()
        if tool in DENIED_TOOLS:
            raise SkillSecurityError("tool_denied", tool)
        if tool not in ALLOWED_TOOLS:
            raise SkillSecurityError("tool_not_allowed", tool)

        args = step.get("args") or {}
        if not isinstance(args, dict):
            raise SkillSecurityError("invalid_args", str(idx))
        for k, v in args.items():
            _check_string(k, f"arg_key_{idx}", 32)
            if isinstance(v, str):
                _check_string(v, f"arg_{idx}_{k}", 300)
            elif not isinstance(v, (bool, int, float)):
                raise SkillSecurityError("invalid_arg_type", f"{idx}.{k}")

        if tool == "open_app_or_url":
            _validate_url_target(str(args.get("target") or ""))
        elif tool == "press_keys":
            hk = re.sub(r"\s+", "", str(args.get("keys") or "").lower())
            if hk in _FORBIDDEN_HOTKEYS or not re.match(r"^[a-z0-9_+]+$", hk):
                raise SkillSecurityError("forbidden_hotkey", hk)
        elif tool == "type_text":
            txt = str(args.get("text") or "")
            if any(tok in txt for tok in ("&&", "||", "$(", "`", ";")):
                raise SkillSecurityError("shell_metachar_in_text")

        target = step.get("target")
        if target is not None:
            if not isinstance(target, dict):
                raise SkillSecurityError("invalid_target", str(idx))
            extra_t = set(target.keys()) - ALLOWED_TARGET_KEYS
            if extra_t:
                raise SkillSecurityError("unexpected_target_keys", ",".join(sorted(extra_t))[:40])
            for tk in ("name", "type", "automation_id", "window_hint"):
                if tk in target and target[tk] is not None:
                    _check_string(str(target[tk]), f"target_{tk}", 120)

        if "expect_window_contains" in step and step["expect_window_contains"] is not None:
            _check_string(str(step["expect_window_contains"]), "expect_window_contains", 120)
        if "note" in step and step["note"] is not None:
            _check_string(str(step["note"]), "note", 160)

        label = str((target or {}).get("name") or args.get("name") or "").lower()
        if tool == "click_element":
            if any(bad in label for bad in _FORBIDDEN_CLICK_LABELS):
                raise SkillSecurityError("forbidden_click_target", label[:40])

        step_risk = "confirm" if (tool in CONFIRM_TOOLS or (tool == "click_element" and any(w in label for w in _RISKY_LABEL_WORDS))) else "safe"
        declared_step_risk = step.get("risk")
        if declared_step_risk is not None and declared_step_risk == "safe" and step_risk == "confirm":
            raise SkillSecurityError("risk_downgrade_attempt", f"step_{idx}")
        if step_risk == "confirm":
            computed_risk = "confirm"

    declared_risk = doc.get("risk")
    if declared_risk is not None and declared_risk == "safe" and computed_risk == "confirm":
        raise SkillSecurityError("risk_downgrade_attempt", "top_level")

    expected_sha = canonical_sha256({
        "id": doc["id"],
        "name": doc["name"],
        "risk": computed_risk,
        "steps": steps,
    })
    provided_sha = doc.get("sha256")
    if require_sha256 and not provided_sha:
        raise SkillSecurityError("missing_sha256")
    if provided_sha and len(str(provided_sha)) == 64 and str(provided_sha).lower() != expected_sha:
        raise SkillSecurityError("hash_mismatch")

    return {
        "valid": True,
        "id": doc["id"],
        "risk": computed_risk,
        "steps_count": len(steps),
        "canonical_sha256": expected_sha,
        "community_mode": community_mode,
    }


def export_safe_skill(doc: dict[str, Any], *, author: str = "@community", category: str = "daily") -> dict[str, Any]:
    """Produces a sanitized, shareable community .atomic-skill with canonical SHA-256 (strips PII/local state)."""
    if category not in ALLOWED_CATEGORIES:
        category = "daily"
    clean_steps = []
    computed_risk = "safe"
    for idx, st in enumerate(doc.get("steps") or [], start=1):
        tool = str(st.get("tool") or "").strip()
        args = dict(st.get("args") or {})
        entry: dict[str, Any] = {"step": idx, "tool": tool, "args": args}
        if isinstance(st.get("target"), dict):
            t = st["target"]
            entry["target"] = {
                k: t[k] for k in ("name", "type", "automation_id") if t.get(k)
            }
        if st.get("note"):
            entry["note"] = str(st["note"])[:160]
        label = str((entry.get("target") or {}).get("name") or args.get("name") or "").lower()
        sr = "confirm" if (tool in CONFIRM_TOOLS or (tool == "click_element" and any(w in label for w in _RISKY_LABEL_WORDS))) else "safe"
        entry["risk"] = sr
        if sr == "confirm":
            computed_risk = "confirm"
        clean_steps.append(entry)

    out = {
        "schema": SCHEMA,
        "id": str(doc.get("id") or ""),
        "name": str(doc.get("name") or ""),
        "description": str(doc.get("description") or "")[:300],
        "category": category,
        "author": author if _AUTHOR_RE.match(author) else "@community",
        "tags": [str(x)[:24] for x in (doc.get("tags") or [])][:8],
        "risk": computed_risk,
        "steps": clean_steps,
    }
    out["sha256"] = canonical_sha256(out)
    validate_skill_strict(out, require_sha256=True, community_mode=True)
    return out


def prepare_community_import(raw_doc: dict[str, Any]) -> dict[str, Any]:
    """Validates strictly and stamps imported community skills as untrusted until owner reviews."""
    report = validate_skill_strict(raw_doc, require_sha256=True, community_mode=True)
    safe_copy = dict(raw_doc)
    safe_copy["risk"] = report["risk"]
    safe_copy["sha256"] = report["canonical_sha256"]
    safe_copy["source"] = "hub"
    safe_copy["trusted"] = False
    safe_copy["run_count"] = 0
    safe_copy["heal_count"] = 0
    return safe_copy
