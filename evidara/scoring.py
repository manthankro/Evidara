"""Severity scoring for the first Evidara MVP.

Base weights are fixed per finding. A finding may carry ``occurrences``
(how many places a code-scan rule fired); repeat occurrences add a capped
bonus deduction so a repo with one ``eval()`` scores higher than a repo
with ``eval()`` in thirty files. Findings without ``occurrences`` (every
website check) score exactly as before.
"""

WEIGHTS = {"critical": 15, "high": 8, "medium": 4, "low": 2, "info": 0}


def _deduction(item: dict) -> float:
    weight: float = WEIGHTS.get(item.get("severity", "info"), 0)
    if weight == 0:
        # Unlisted vulnerable packages are summarised by one info finding;
        # count them (capped) at the medium weight they would have had.
        if item.get("check_id") == "vulnerable_dependency_more":
            occ = item.get("occurrences")
            if isinstance(occ, int) and occ > 0:
                return 4 * min(occ, 10)
        return 0
    occ = item.get("occurrences")
    if isinstance(occ, int) and occ > 1:
        weight = weight * (1 + 0.5 * min(occ - 1, 9))
    return weight


def score_findings(findings: list[dict]) -> tuple[int, str]:
    deduction = sum(_deduction(item) for item in findings)
    score = max(0, min(100, round(100 - deduction)))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return score, grade
