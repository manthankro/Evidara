"""One disposable process per scan, with a parent-enforced wall-clock deadline."""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys

from .checks import run_checks as inspect_target
from .checks import validate_target


class ScanDeadlineExceeded(TimeoutError):
    """No complete report was produced before the configured deadline."""


def _execute(command: list[str], payload: dict, deadline: float) -> dict:
    try:
        completed = subprocess.run(
            command, input=json.dumps(payload), text=True, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=deadline, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        # subprocess.run kills and waits for the child before raising.
        raise ScanDeadlineExceeded("The scan exceeded its time budget.") from exc
    if len(completed.stdout.encode()) > 262144:
        raise RuntimeError("Scan output exceeded its budget.")
    try:
        result = json.loads(completed.stdout)
    except ValueError as exc:
        raise RuntimeError("The scan process returned invalid evidence.") from exc
    if completed.returncode or not isinstance(result, dict):
        raise RuntimeError("The scan process did not complete safely.")
    return result


def run_checks(url: str, timeout: float, user_agent: str, deep_token: str | None = None) -> list[dict]:
    deadline = float(os.getenv("EVIDARA_SCAN_DEADLINE_SECONDS", "90"))
    if not math.isfinite(deadline) or not 5 <= deadline <= 180:
        raise RuntimeError("Invalid whole-scan deadline configuration.")
    if not math.isfinite(timeout) or not 1 <= timeout <= 30 or len(user_agent) > 200:
        raise RuntimeError("Invalid scanner configuration.")
    result = _execute(
        [sys.executable, "-m", "evidara.execution"],
        {"url": url, "timeout": timeout, "user_agent": user_agent, "deep_token": deep_token}, deadline,
    )
    if result.get("invalid_target") is True:
        raise ValueError("The target could not be validated as a public website.")
    if result.get("verification_failed") is True:
        raise PermissionError("Ownership proof was not found.")
    findings = result.get("findings")
    if not isinstance(findings, list) or any(not isinstance(f, dict) for f in findings):
        raise RuntimeError("The scan returned incomplete evidence.")
    return findings


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read(8192))
        if not isinstance(payload, dict):
            raise TypeError("Payload must be a JSON object")
        url = validate_target(payload["url"])
        findings = inspect_target(url, payload["timeout"], payload["user_agent"], payload.get("deep_token"))
        output = json.dumps({"findings": findings})
        if len(output.encode()) > 262144:
            raise RuntimeError("Output budget exceeded")
        print(output)
        return 0
    except PermissionError:
        print(json.dumps({"verification_failed": True}))
        return 0
    except ValueError:
        print(json.dumps({"invalid_target": True}))
        return 0
    except (OSError, RuntimeError, KeyError, TypeError):
        # No raw DNS, target contents, URLs or exception details cross this boundary.
        print(json.dumps({"error": "Scan did not complete safely"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
