# atomic-skills-hub

**The zero-tolerance, declarative `.atomic-skill` community registry for [AtoMic](https://github.com/mimmonicotin/AtoMic) and VIVA (`$0` GitHub-as-a-Registry).**

## Why it is safe by design
- **Declarative JSON only** — no Python, no PowerShell, no executables, no shell commands.
- **10-Rule Automated Security Gate** on every PR (`tools/build_registry.py`):
  1. Strict schema & key allowlist (`<= 16 KB`, `1..15` steps).
  2. `esegui_comando`, `chiudi_app`, and code-exec keywords permanently rejected.
  3. `open_app_or_url`: `https://` public hostnames only (blocks `http://`, `file://`, raw/private IPs, shorteners, `@` creds, `.exe`/`.ps1`/`.bat`).
  4. Hotkey & shell-injection guard (`win+r`, `alt+f4`, `ctrl+shift+esc`, `&&`, `;`, `` ` ``).
  5. PII & secret scanner (blocks `C:\Users\<name>`, emails, API keys, hex tokens, banking/password titles).
  6. Canonical `SHA-256` hash verification.
  7. Risk honesty lock (blocks downgrading `confirm` steps to `safe`).
  8. Dangerous click-label blocker (payments, delete account, uninstall, Defender/admin prompts).
  9. Unicode Trojan Source (bidi / zero-width / control char) blocker.
  10. Every imported hub skill lands as `trusted: false` and starts in **Dry Run** until you approve.

See [SECURITY.md](SECURITY.md) to report any bypass immediately.
