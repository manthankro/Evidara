"""Rule-based analyst: ranks findings and writes a plain-language summary. No AI model, no network."""

from __future__ import annotations

SEVERITY_POINTS = {"critical": 100, "high": 70, "medium": 40, "low": 15, "info": 0}
CONFIDENCE_FACTOR = {"high": 1.0, "medium": 0.85, "low": 0.6}
# Findings an outsider can use right now rank above everything else of the same severity.
URGENT_PREFIXES = ("exposed_", "committed_env", "code_secret_", "anonymous_sensitive_data", "cors_reflects_origin")
EFFORT = {
    "https": "Quick fix (usually under an hour)", "header_": "Quick fix (usually under an hour)",
    "hsts_disabled": "Quick fix (usually under an hour)", "cookie_flags": "Quick fix (usually under an hour)",
    "spf": "Quick fix (DNS change)", "dmarc": "Quick fix (DNS change)", "tls_": "Quick fix (usually under an hour)",
    "exposed_": "Urgent: act today", "committed_env": "Urgent: act today", "code_secret_": "Urgent: act today",
    "vulnerable_dependency": "Moderate (update and test)", "code_": "Needs a developer (review the code)",
    "request_loop": "Needs a developer (review the code)", "anonymous_sensitive_data": "Needs a developer (review the code)",
}
INCOMPLETE = {"dns_lookup_incomplete", "http_reachable", "redirect_limit", "http_status", "tls",
              "secret_check_incomplete", "browser_check_unavailable", "dependency_check_incomplete",
              "deep_check_incomplete"}
LIMITS = [
    "This is a point-in-time check of selected signals, not a full penetration test.",
    "Access-control and business-logic flaws (for example one user reading another's data) need manual testing.",
    "A clean result does not prove a site or app is secure.",
]
LEVEL_TEXT = {
    "critical": ("Critical issues need action now", "गंभीर समस्याओं पर तुरंत कार्रवाई करें"),
    "high": ("Important issues should be fixed soon", "महत्वपूर्ण समस्याओं को जल्द ठीक करें"),
    "medium": ("Some improvements are recommended", "कुछ सुधार सुझाए जाते हैं"),
    "low": ("No significant issues were observed in these checks", "इन जाँचों में कोई बड़ी समस्या नहीं दिखी"),
}


def _match(table: dict[str, str], check_id: str, default: str) -> str:
    for prefix, value in table.items():
        if check_id == prefix or (prefix.endswith("_") and check_id.startswith(prefix)):
            return value
    return default


def _priority(item: dict) -> float:
    score = SEVERITY_POINTS.get(item["severity"], 0) * CONFIDENCE_FACTOR.get(item["confidence"], 0.8)
    return score + (50 if item["check_id"].startswith(URGENT_PREFIXES) else 0)


def analyze(findings: list[dict], score: int, grade: str) -> dict:
    issues = [f for f in findings if f["severity"] != "info"]
    ranked = sorted(issues, key=_priority, reverse=True)
    counts = {level: sum(f["severity"] == level for f in issues) for level in ("critical", "high", "medium", "low")}
    level = next((name for name in ("critical", "high", "medium") if counts[name]), "low")
    urgent = counts["critical"] + counts["high"]

    # Deduplicate coverage notes (e.g. repeated DNS failures) preserving order.
    notes = list(dict.fromkeys(f["title"] for f in findings if f["check_id"] in INCOMPLETE))
    failed = bool(notes)
    if not any(f["check_id"] == "ownership_verified" for f in findings) and not any(
            f["check_id"] == "code_scan_scope" for f in findings):
        notes.append("Deep checks were not run because domain ownership was not verified.")
    complete = not notes

    en = [f"Score {score}/100 (grade {grade}) from the checks that ran."]
    hi = [f"जो जाँचें चलीं उनके आधार पर स्कोर {score}/100 (ग्रेड {grade}) है।"]
    if issues:
        en.append(f"{len(issues)} issue(s) found: {counts['critical']} critical, {counts['high']} high, "
                  f"{counts['medium']} medium, {counts['low']} low.")
        hi.append(f"{len(issues)} समस्याएँ मिलीं: {counts['critical']} गंभीर, {counts['high']} उच्च, "
                  f"{counts['medium']} मध्यम, {counts['low']} कम।")
        if urgent:
            en.append("Fix the critical and high items first; they are listed below in priority order.")
            hi.append("पहले गंभीर और उच्च समस्याएँ ठीक करें; वे नीचे प्राथमिकता क्रम में दी गई हैं।")
    else:
        en.append("No issues were found by these checks.")
        hi.append("इन जाँचों में कोई समस्या नहीं मिली।")
    if failed:
        en.append("Some checks could not run. Do not treat them as passed.")
        hi.append("कुछ जाँचें पूरी नहीं हो सकीं। उन्हें सुरक्षित न मानें।")
    elif not complete:
        en.append("Deep checks were not run. Verify domain ownership to include them.")
        hi.append("गहरी जाँचें नहीं चलीं। इन्हें शामिल करने के लिए डोमेन स्वामित्व सत्यापित करें।")
    en.append("This does not prove the site or app is fully secure.")
    hi.append("इसका अर्थ यह नहीं कि साइट या ऐप पूरी तरह सुरक्षित है।")

    fix_first = [{
        "rank": rank, "check_id": f["check_id"], "title": f["title"], "severity": f["severity"],
        "confidence": f["confidence"], "why": f["explanation"], "fix": f["fix"], "owner": f["owner"],
        "effort": _match(EFFORT, f["check_id"], "Moderate (needs review)"),
    } for rank, f in enumerate(ranked[:5], 1)]
    owners: dict[str, int] = {}
    for f in issues:
        owners[f["owner"]] = owners.get(f["owner"], 0) + 1
    headline_en, headline_hi = LEVEL_TEXT[level]
    return {"risk_level": level, "headline_en": headline_en, "headline_hi": headline_hi,
            "summary_en": en, "summary_hi": hi, "fix_first": fix_first,
            "by_owner": dict(sorted(owners.items(), key=lambda item: -item[1])),
            "coverage": {"complete": complete, "partial": failed, "notes": notes}, "limits": LIMITS}
