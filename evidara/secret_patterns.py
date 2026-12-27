"""Recognise likely secrets in public code. Matched values are never returned."""

import base64
import json
import re

PATTERNS = {
    "Stripe live secret key": r"\b[sr]k_live_[0-9A-Za-z]{20,}",
    "AI provider secret key": r"\bsk-(?:(?:proj|svcacct|ant-api\d\d)-[A-Za-z0-9_-]{32,}|[A-Za-z0-9]{40,})",
    "AWS access key ID": r"\bAKIA[0-9A-Z]{16}\b",
    "GitHub token": r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})",
    "private key": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----\s*(?:\\n)?[A-Za-z0-9+/]{20,}",
    "Supabase secret key": r"\bsb_secret_[A-Za-z0-9_-]{20,}",
    "Google API key": r"\bAIza[0-9A-Za-z_-]{35}\b",
    "Slack token": r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
    "npm access token": r"\bnpm_[A-Za-z0-9]{36}\b",
    "PyPI token": r"\bpypi-AgEI[A-Za-z0-9_-]{20,}",
}
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.(eyJ[A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+")


def _is_service_role(payload: str) -> bool:
    try:
        data = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except ValueError:
        return False
    return isinstance(data, dict) and data.get("role") == "service_role"


def secret_types(code: str) -> list[str]:
    found = [label for label, pattern in PATTERNS.items() if re.search(pattern, code)]
    if any(_is_service_role(match[1]) for match in _JWT.finditer(code)):
        found.append("Supabase service_role key")
    return found
