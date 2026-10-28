"""Severity scoring for the first KavachScan MVP."""

WEIGHTS = {"critical": 15, "high": 8, "medium": 4, "low": 2, "info": 0}


def score_findings(findings: list[dict]) -> tuple[int, str]:
    score = max(0, min(100, 100 - sum(WEIGHTS.get(item.get("severity", "info"), 0) for item in findings)))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return score, grade
