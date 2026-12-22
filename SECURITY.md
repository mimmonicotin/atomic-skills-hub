# Security Policy (Zero Tolerance)

`atomic-skills-hub` enforces **zero-tolerance fail-closed validation** for every `.atomic-skill`.
- Any PR modifying files outside `skills/**/*.atomic-skill` with executable code is rejected.
- Any bypass of URL jailing, PII/secret filtering, risk classification, canonical SHA-256, or Unicode sanitization is treated as **Critical**.
- Copy `skill_security.py` into `tools/skill_security.py` when publishing this repo standalone so GitHub Actions runs self-contained with zero external imports.
