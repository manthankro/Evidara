"""Static scan of a public GitHub repository. Findings cite file and line, never the matched value."""

from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from contextlib import nullcontext
from pathlib import Path

import httpx

from .checks import finding
from .secret_patterns import secret_types

REPO_URL = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?$")
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".next", "venv", ".venv", "__pycache__"}
CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".py", ".php", ".rb", ".go", ".java", ".html", ".vue", ".svelte"}
MAX_FILES, MAX_FILE_BYTES, MAX_REPO_BYTES = 3000, 1_000_000, 150_000_000
PLACEHOLDER = re.compile(r"example|your[_-]|xxx|changeme|placeholder|dummy|process\.env|os\.environ|<.*>", re.IGNORECASE)

SQL_PATTERN = (r"(?i)\b(?:SELECT\b.+\bFROM|INSERT\s+INTO|UPDATE\b.+\bSET|DELETE\s+FROM)\b.*"
               r"(?:\$\{|[\"']\s*\+\s*\w|\bf[\"']|[\"']\s*%\s*[\w(])")

# id, severity, confidence, title, regex, extensions (None = any code file), explanation, fix
RULES = [
    ("code_eval", "medium", "medium", "eval() or new Function() is used",
     r"\b(?:eval\s*\(|new\s+Function\s*\()", {".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue", ".svelte"},
     "Running text as code is dangerous if any part of it can come from a user.",
     "Replace it with safe parsing or direct logic."),
    ("code_html_injection", "medium", "low", "HTML is inserted from a variable",
     r"(?:\.innerHTML\s*=\s*[^'\"`\s;]|dangerouslySetInnerHTML|v-html\s*=)", None,
     "If the value includes user input, attackers can run scripts in other users' browsers (XSS).",
     "Use textContent or sanitise with a trusted library such as DOMPurify."),
    ("code_sql_concat", "high", "medium", "A database query is built by joining text", SQL_PATTERN,
     {".js", ".ts", ".tsx", ".py", ".php", ".rb", ".java", ".mjs"},
     "Joining user input into SQL can allow SQL injection.", "Use parameterised queries."),
    ("code_tls_disabled", "medium", "high", "Certificate checking is turned off",
     r"(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0|InsecureSkipVerify\s*:\s*true)",
     None, "Connections can be intercepted without the code noticing.", "Remove it and fix the certificate instead."),
    ("code_debug_on", "low", "medium", "Debug mode is enabled in code",
     r"\bdebug\s*=\s*True\b", {".py"}, "Debug pages can reveal source code and settings.",
     "Read debug mode from an environment setting that is off in production."),
    ("code_cors_wildcard", "low", "medium", "CORS allows every origin",
     r"(?:Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|origin\s*:\s*[\"']\*[\"'])", None,
     "Any website can read responses from this API.", "Allow only trusted origins."),
]
HARDCODED = re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|auth[_-]?token|access[_-]?token)\b[\"']?\s*[:=]\s*[\"']([^\"'\s]{12,})[\"']")


def parse_repo(url: str) -> tuple[str, str]:
    url = url.strip()
    if re.match(r"^(?:www\.)?github\.com/", url, re.IGNORECASE):
        url = "https://" + url.removeprefix("www.")
    match = REPO_URL.match(url)
    if not match:
        raise ValueError("Enter a public GitHub repository link such as https://github.com/owner/repo.")
    owner, repo = match[1], match[2]
    if owner in (".", "..") or repo in (".", ".."):
        raise ValueError("Enter a public GitHub repository link such as https://github.com/owner/repo.")
    return owner, repo


def clone(owner: str, repo: str, destination: Path) -> None:
    env = {"PATH": os.environ.get("PATH", ""), "GIT_TERMINAL_PROMPT": "0", "HOME": str(destination)}
    try:
        subprocess.run([
            "git", "clone", "--depth", "1", "--no-tags", "--single-branch", "--filter=blob:limit=1m",
            "--config", "core.hooksPath=/dev/null",
            "--config", "core.symlinks=false",
            "--config", "core.fsmonitor=false",
            "--config", "submodule.recurse=false",
            "--config", "protocol.allow=https",
            "--", f"https://github.com/{owner}/{repo}.git",
            str(destination / "repo"),
        ], check=True, timeout=60, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.SubprocessError, OSError) as exc:
        raise ValueError("The repository could not be fetched. It may be private, missing or too large.") from exc


def _files(root: Path):
    total = count = 0
    for folder, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in names:
            path = Path(folder, name)
            if path.is_symlink() or not path.is_file():
                continue
            size = path.stat().st_size
            total += size
            count += 1
            if total > MAX_REPO_BYTES or count > MAX_FILES:
                raise ValueError("The repository is too large for this scan.")
            if size <= MAX_FILE_BYTES:
                yield path


def _where(hits: list[str]) -> str:
    shown = ", ".join(hits[:5]) + (f" and {len(hits) - 5} more" if len(hits) > 5 else "")
    return f"Found in: {shown}."


def scan_files(root: Path) -> list[dict]:
    hits: dict[str, list[str]] = {}
    for path in _files(root):
        rel = path.relative_to(root).as_posix()
        if re.fullmatch(r"\.env(?:\.[A-Za-z]+)?", path.name) and not path.name.endswith((".example", ".sample", ".template")):
            if re.search(r"(?m)^[A-Z][A-Z0-9_]*\s*=\s*[^\s#]+", path.read_text("utf-8", "replace")):
                hits.setdefault("committed_env", []).append(rel)
            continue
        if path.suffix.lower() not in CODE_EXT and path.name not in ("Dockerfile",):
            continue
        text = path.read_text("utf-8", "replace")
        for label in secret_types(text):
            hits.setdefault("secret:" + label, []).append(rel)
        for number, line in enumerate(text.splitlines(), 1):
            if len(line) > 2000:
                continue
            for rule_id, _s, _c, _t, pattern, exts, _e, _f in RULES:
                if (exts is None or path.suffix.lower() in exts) and re.search(pattern, line):
                    hits.setdefault(rule_id, []).append(f"{rel}:{number}")
            match = HARDCODED.search(line)
            if match and not PLACEHOLDER.search(match[1]) and not PLACEHOLDER.search(line):
                hits.setdefault("hardcoded_secret", []).append(f"{rel}:{number}")
    findings = []
    for key, where in hits.items():
        where = sorted(set(where))
        if key == "committed_env":
            findings.append(finding("committed_env_file", "critical", "An .env file is committed to the repository",
                "Environment files usually hold passwords and keys, and stay in the git history. " + _where(where),
                "Remove it, add it to .gitignore, and replace every secret it contained.", "Developer", "high"))
        elif key.startswith("secret:"):
            findings.append(finding("code_secret_" + key[7:].lower().replace(" ", "_"), "critical",
                f"Possible {key[7:]} in the code", "Text matching this secret format is in the repository. The value was not stored. " + _where(where),
                "If it is real, revoke and replace it, then load it from server-side settings.", "Developer", "medium"))
        elif key == "hardcoded_secret":
            findings.append(finding("code_hardcoded_secret", "medium", "A password or key appears to be written in the code",
                "A secret-like name is assigned a fixed value. It may be a test value. " + _where(where),
                "Move real secrets to environment settings and rotate any that were exposed.", "Developer", "low"))
        else:
            rule = next(r for r in RULES if r[0] == key)
            findings.append(finding(key, rule[1], rule[3], rule[6] + " " + _where(where), rule[7], "Developer", rule[2]))
    return findings


def _packages(root: Path) -> list[tuple[str, str, str]]:
    found: list[tuple[str, str, str]] = []
    for path in _files(root):
        try:
            if path.name == "package-lock.json":
                for key, value in json.loads(path.read_text("utf-8")).get("packages", {}).items():
                    if key.startswith("node_modules/") and value.get("version"):
                        found.append(("npm", key.rsplit("node_modules/", 1)[1], value["version"]))
            elif path.name == "requirements.txt":
                for line in path.read_text("utf-8", "replace").splitlines():
                    match = re.match(r"^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)", line.strip())
                    if match:
                        found.append(("PyPI", match[1], match[2]))
        except (ValueError, AttributeError):
            continue
    return sorted(set(found))[:1000]


def dependency_findings(root: Path, client: httpx.Client | None = None) -> list[dict]:
    packages = _packages(root)
    if not packages:
        return []
    queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in packages]
    try:
        context = nullcontext(client) if client is not None else httpx.Client(timeout=20)
        with context as http:
            reply = http.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
            reply.raise_for_status()
            payload = reply.json()
            results = payload["results"] if isinstance(payload, dict) else None
            if not isinstance(results, list):
                raise TypeError("Invalid OSV response shape")
    except (httpx.HTTPError, KeyError, ValueError, TypeError, AttributeError):
        return [finding("dependency_check_incomplete", "info", "Dependencies could not be checked",
                        "The vulnerability database could not be reached, so this is not a pass.",
                        "Retry the scan later.", "Developer", "low")]
    findings = []
    for (eco, name, version), result in zip(packages, results, strict=False):
        if not isinstance(result, dict):
            continue
        vulns = result.get("vulns", [])
        if not isinstance(vulns, list):
            continue
        ids = [v["id"] for v in vulns if isinstance(v, dict) and isinstance(v.get("id"), str)]
        if ids:
            findings.append(finding("vulnerable_dependency", "medium", f"{name} {version} has known vulnerabilities",
                f"The OSV database lists {len(ids)} advisory(ies) for this version, for example {', '.join(ids[:3])}. Whether the code is affected needs review.",
                "Upgrade to a fixed version and run your tests.", "Developer", "high"))
    findings.sort(key=lambda f: f["title"])
    if len(findings) > 15:
        extra = len(findings) - 15
        findings = [*findings[:15], finding("vulnerable_dependency_more", "info", f"{extra} more vulnerable packages",
                    "Only the first 15 are listed.", "Run a dependency audit locally for the full list.", "Developer", "high")]
    return findings


def scan_repository(url: str) -> tuple[str, list[dict]]:
    owner, repo = parse_repo(url)
    with tempfile.TemporaryDirectory() as folder:
        clone(owner, repo, Path(folder))
        root = Path(folder, "repo")
        findings = scan_files(root) + dependency_findings(root)
    findings.append(finding("code_scan_scope", "info", "What this code scan covers",
        "Pattern checks for secrets, risky code and known vulnerable packages. It does not prove the logic is correct; "
        "access-control and business-logic flaws need a manual review.", "Ask for a manual code review before launch.",
        "Developer", "high"))
    return f"github.com/{owner}/{repo}", findings
