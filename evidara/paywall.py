"""Free vs paid report view. Payment is handled by the operator; unlock codes are derived, not stored."""

from __future__ import annotations

import hmac
import os
from hashlib import sha256

from .analyst import _priority

FREE_ISSUES = 3
LOCKED_TEXT = "Unlock the full report to see the evidence and fix steps for this finding."


def unlock_secret() -> str | None:
    secret = os.getenv("EVIDARA_UNLOCK_SECRET", "")
    return secret if len(secret) >= 16 else None


def unlock_code(scan_id: str, secret: str) -> str:
    digest = hmac.new(secret.encode(), b"unlock:" + scan_id.lower().encode(), sha256).hexdigest()[:12].upper()
    return "-".join(digest[i:i + 4] for i in range(0, 12, 4))


def code_is_valid(scan_id: str, code: str, secret: str) -> bool:
    return hmac.compare_digest(
        unlock_code(scan_id, secret).encode("utf-8"),
        code.strip().upper().encode("utf-8"),
    )


def lock(report: dict) -> dict:
    """Keep the top issues and all informational context in full; blank out the rest."""
    findings = report["findings"]
    issues = sorted((i for i, f in enumerate(findings) if f["severity"] != "info"),
                    key=lambda i: _priority(findings[i]), reverse=True)
    free = set(issues[:FREE_ISSUES])
    shown = []
    for index, item in enumerate(findings):
        if item["severity"] == "info" or index in free:
            shown.append({**item, "locked": False})
        else:
            shown.append({**item, "explanation": LOCKED_TEXT, "fix": "Locked.", "owner": "Locked",
                          "confidence": "locked", "locked": True})
    analysis = report.get("analysis")
    if analysis:
        analysis = {**analysis, "fix_first": analysis["fix_first"][:FREE_ISSUES]}
    return {**report, "findings": shown, "analysis": analysis, "locked": True,
            "locked_count": sum(item["locked"] for item in shown), "free_issue_count": len(free)}
