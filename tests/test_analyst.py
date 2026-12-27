from evidara.analyst import analyze
from evidara.checks import finding


def f(check_id, severity, confidence="high", owner="Website developer"):
    return finding(check_id, severity, check_id.replace("_", " "), "why", "do this", owner, confidence)


def test_urgent_and_confident_findings_rank_first():
    result = analyze([f("header_referrer-policy", "low"), f("dmarc", "medium"), f("https", "high"),
                      f("exposed_env_file", "critical"), f("spf", "high", "low")], 40, "F")
    order = [s["check_id"] for s in result["fix_first"]]
    assert order[0] == "exposed_env_file" and order.index("https") < order.index("spf")
    assert result["risk_level"] == "critical" and result["fix_first"][0]["effort"].startswith("Urgent")


def test_never_says_secure_and_reports_gaps():
    clean = analyze([f("tls_valid", "info")], 100, "A")
    assert clean["risk_level"] == "low" and clean["fix_first"] == []
    text = " ".join(clean["summary_en"])
    assert "does not prove" in text and "secure." not in text.replace("fully secure.", "")
    assert not clean["coverage"]["complete"] and "Deep checks were not run" in text
    assert "could not run" not in text
    partial = analyze([f("dns_lookup_incomplete", "info"), f("ownership_verified", "info")], 100, "A")
    assert partial["coverage"]["notes"] == ["dns lookup incomplete"] and "Do not treat" in " ".join(partial["summary_en"])


def test_hindi_and_owner_grouping():
    result = analyze([f("spf", "high", owner="Email administrator"), f("https", "high"), f("cms_hint", "info")], 84, "B")
    assert "84/100" in result["summary_hi"][0] and result["by_owner"] == {"Email administrator": 1, "Website developer": 1}
    assert len(result["summary_hi"]) == len(result["summary_en"])


def test_only_five_in_fix_first():
    assert len(analyze([f(f"x{i}", "low") for i in range(9)], 80, "B")["fix_first"]) == 5
