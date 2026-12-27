"""Disposable child process per scan, with a parent-enforced wall-clock deadline.

Both website scans and repository code scans run here — never in the API
process. On timeout the whole child process *group* is killed (so a browser
or git transport spawned by the child cannot outlive the deadline), and the
child receives a scrubbed environment: operator secrets that belong only to
the API process (unlock/verify secrets) are not inherited.
"""

from __future__ import annotations

import json
import logging
import math
import os
import signal
import subprocess
import sys

from .checks import run_checks as inspect_target
from .checks import validate_target

log = logging.getLogger(__name__)

MAX_OUTPUT_BYTES = 262144


class ScanDeadlineExceeded(TimeoutError):
    """No complete report was produced before the configured deadline."""


def _child_env() -> dict[str, str]:
    """Minimal environment for scanner children (allowlist, never inheriting
    EVIDARA_UNLOCK_SECRET / EVIDARA_VERIFY_SECRET / API credentials)."""
    allowed = {
        "PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR", "TEMP", "TMP",
        "SystemRoot", "windir", "PATHEXT", "COMSPEC",
        "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
        "PLAYWRIGHT_BROWSERS_PATH",
        "EVIDARA_CHROMIUM_PATH", "EVIDARA_BROWSER_ARGS",
    }
    env = {key: os.environ[key] for key in allowed if key in os.environ}
    env.setdefault("PATH", os.environ.get("PATH", ""))
    return env


def _kill_group(process: subprocess.Popen) -> None:
    try:
        if hasattr(os, "killpg"):
            os.killpg(process.pid, signal.SIGKILL)
            return
    except (ProcessLookupError, PermissionError, OSError):
        pass
    try:
        process.kill()
    except OSError:
        pass


def _execute(command: list[str], payload: dict, deadline: float) -> dict:
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True,
            start_new_session=True, env=_child_env(),
        )
    except OSError as exc:
        log.warning("scan child launch failed stage=launch error_type=%s", type(exc).__name__)
        raise RuntimeError("The scan process could not be started.") from exc
    try:
        stdout, _ = process.communicate(input=json.dumps(payload), timeout=deadline)
    except subprocess.TimeoutExpired:
        _kill_group(process)
        try:
            process.communicate(timeout=10)
        except (subprocess.TimeoutExpired, OSError):
            pass
        log.warning("scan child deadline exceeded stage=deadline")
        raise ScanDeadlineExceeded("The scan exceeded its time budget.")
    if len(stdout.encode()) > MAX_OUTPUT_BYTES:
        log.warning("scan child output too large stage=output")
        raise RuntimeError("Scan output exceeded its budget.")
    try:
        result = json.loads(stdout)
    except ValueError:
        log.warning("scan child invalid output stage=output exit=%s", process.returncode)
        raise RuntimeError("The scan process returned invalid evidence.") from None
    if process.returncode or not isinstance(result, dict):
        log.warning("scan child failed stage=execution exit=%s", process.returncode)
        raise RuntimeError("The scan process did not complete safely.")
    return result


def _validated_deadline(name: str, default: float, low: float, high: float) -> float:
    label = "code-scan deadline" if "CODE" in name else "whole-scan deadline"
    try:
        deadline = float(os.getenv(name, str(default)))
    except ValueError:
        raise RuntimeError(f"Invalid {label} configuration.") from None
    if not math.isfinite(deadline) or not low <= deadline <= high:
        raise RuntimeError(f"Invalid {label} configuration.")
    return deadline


def run_checks(url: str, timeout: float, user_agent: str, deep_token: str | None = None) -> list[dict]:
    deadline = _validated_deadline("EVIDARA_SCAN_DEADLINE_SECONDS", 90, 5, 180)
    if not math.isfinite(timeout) or not 1 <= timeout <= 30 or len(user_agent) > 200:
        raise RuntimeError("Invalid scanner configuration.")
    result = _execute(
        [sys.executable, "-m", "evidara.execution"],
        # Reserve a few seconds inside the child so optional stages can stop
        # gracefully and return core findings instead of being killed.
        {"mode": "site", "url": url, "timeout": timeout, "user_agent": user_agent,
         "deep_token": deep_token, "deadline_seconds": max(1.0, deadline - 5)},
        deadline,
    )
    if result.get("invalid_target") is True:
        raise ValueError("The target could not be validated as a public website.")
    if result.get("verification_failed") is True:
        raise PermissionError("Ownership proof was not found.")
    findings = result.get("findings")
    if not isinstance(findings, list) or any(not isinstance(f, dict) for f in findings):
        raise RuntimeError("The scan returned incomplete evidence.")
    return findings


def run_code_scan(repo_url: str) -> tuple[str, list[dict]]:
    """Run a repository scan in the disposable child with its own deadline."""
    deadline = _validated_deadline("EVIDARA_CODE_SCAN_DEADLINE_SECONDS", 120, 30, 300)
    result = _execute(
        [sys.executable, "-m", "evidara.execution"],
        {"mode": "code", "repo_url": repo_url},
        deadline,
    )
    if result.get("fetch_failed") is True:
        raise ValueError("This repository could not be fetched. It may be private, deleted, renamed or too large. "
                         "Evidara scans public repositories only — make it public and try again.")
    if result.get("invalid_repo") is True:
        raise ValueError("Enter a public GitHub repository link such as https://github.com/owner/repo.")
    domain = result.get("domain")
    findings = result.get("findings")
    if not isinstance(domain, str) or not isinstance(findings, list) \
            or any(not isinstance(f, dict) for f in findings):
        raise RuntimeError("The scan returned incomplete evidence.")
    return domain, findings


def _redact_findings(findings: list) -> list[dict]:
    """Rebuild findings with only the public contract fields.

    Enforces the child->parent boundary allowlist: even if a check ever
    attached extra data to a finding, only these fields cross processes.
    Matched secret values are never present (labels only, by design).
    """
    fields = ("check_id", "severity", "title", "explanation", "fix", "owner", "confidence")
    redacted = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        entry = {key: item.get(key, "") for key in fields}
        occurrences = item.get("occurrences")
        if isinstance(occurrences, int) and not isinstance(occurrences, bool) and occurrences > 0:
            entry["occurrences"] = min(occurrences, 100000)
        if item.get("fix_type") in ("auto", "guided", "manual"):
            entry["fix_type"] = item["fix_type"]
        redacted.append(entry)
    return redacted


def _redact_output(payload: dict) -> str:
    """Serialize a child result after applying the findings allowlist."""
    redacted = dict(payload)
    if isinstance(payload.get("findings"), list):
        redacted["findings"] = _redact_findings(payload["findings"])
    return json.dumps(redacted)


def main() -> int:
    payload: dict = {}
    try:
        payload = json.loads(sys.stdin.read(8192))
        if not isinstance(payload, dict):
            raise TypeError("Payload must be a JSON object")
        if payload.get("mode") == "code":
            from .code_scan import scan_repository

            domain, findings = scan_repository(payload["repo_url"])
            output = _redact_output({"domain": domain, "findings": findings})
            if len(output.encode()) > MAX_OUTPUT_BYTES:
                raise RuntimeError("Output budget exceeded")
            print(output)
            return 0
        url = validate_target(payload["url"])
        budget = payload.get("deadline_seconds")
        findings = inspect_target(
            url, payload["timeout"], payload["user_agent"], payload.get("deep_token"),
            budget if isinstance(budget, (int, float)) and math.isfinite(budget) else None,
        )
        output = _redact_output({"findings": findings})
        if len(output.encode()) > MAX_OUTPUT_BYTES:
            raise RuntimeError("Output budget exceeded")
        print(output)  # stdout is the parent pipe, not a log
        return 0
    except PermissionError:
        print(json.dumps({"verification_failed": True}))
        return 0
    except ValueError as exc:
        if isinstance(payload, dict) and payload.get("mode") == "code":
            # Bad link format vs. fetch failure (private/missing/too large):
            # the parent turns these into accurate user messages.
            kind = "fetch_failed" if ("could not be fetched" in str(exc) or "too large" in str(exc)) else "invalid_repo"
        else:
            kind = "invalid_target"
        print(json.dumps({kind: True}))
        return 0
    except (OSError, RuntimeError, KeyError, TypeError) as exc:
        # No raw DNS, target contents, URLs or exception details cross this boundary.
        log.warning("scan child error stage=child error_type=%s", type(exc).__name__)
        print(json.dumps({"error": "Scan did not complete safely"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
