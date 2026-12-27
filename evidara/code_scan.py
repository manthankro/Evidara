"""Static scan of a public GitHub repository. Findings cite file and line, never the matched value."""

from __future__ import annotations

import json
import logging
import os
import re
import signal
import subprocess
import tempfile
import time
from contextlib import nullcontext
from pathlib import Path

log = logging.getLogger(__name__)

import httpx

from .checks import finding
from .deep_audit import deep_findings as _deep_findings
from .frameworks import detect_stack
from .secret_patterns import assignment_secret_present, secret_types

REPO_URL = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100}?)(?:\.git)?/?$")
SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", ".next", "venv", ".venv", "__pycache__"}
CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py", ".php", ".rb", ".go", ".java", ".kt", ".cs",
            ".html", ".htm", ".vue", ".svelte", ".swift", ".scala", ".pl", ".pm"}
# Secrets live in config/data files too; scan any small text file for known
# secret formats even when code-pattern rules do not apply to it.
TEXT_EXT = CODE_EXT | {".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".config", ".xml",
                       ".sh", ".bash", ".zsh", ".ps1", ".properties", ".txt", ".env", ".pem", ".key"}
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


def _tree_size(root: Path) -> int:
    total = 0
    for folder, _dirs, names in os.walk(root):
        for name in names:
            try:
                total += Path(folder, name).stat().st_size
            except OSError:
                continue
    return total


def clone(owner: str, repo: str, destination: Path) -> None:
    """Shallow-clone with a live disk quota: poll the checkout size while git
    runs and kill the whole process group once it exceeds the scan budget,
    instead of discovering an oversized repo only after it has filled disk."""
    env = {"PATH": os.environ.get("PATH", ""), "GIT_TERMINAL_PROMPT": "0", "HOME": str(destination)}
    command = [
        "git", "clone", "--depth", "1", "--no-tags", "--single-branch", "--filter=blob:limit=1m",
        "--config", "core.hooksPath=/dev/null",
        "--config", "core.symlinks=false",
        "--config", "core.fsmonitor=false",
        "--config", "submodule.recurse=false",
        "--config", "protocol.https.allow=always",
        "--", f"https://github.com/{owner}/{repo}.git",
        str(destination / "repo"),
    ]
    try:
        process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError as exc:
        log.warning("git clone launch failed error_type=%s", type(exc).__name__)
        raise ValueError("This repository could not be fetched. It may be private, deleted, renamed or too large. Evidara scans public repositories only — make it public and try again.") from exc
    deadline = time.monotonic() + 60
    quota = MAX_REPO_BYTES + 16 * 1024 * 1024  # checkout plus .git overhead slack
    try:
        while process.poll() is None:
            if time.monotonic() > deadline or _tree_size(destination) > quota:
                break
            time.sleep(0.2)
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, AttributeError):
                process.kill()
            process.wait()
            log.warning("git clone stopped code=%s", "timeout_or_quota")
            raise ValueError("This repository could not be fetched. It may be private, deleted, renamed or too large. Evidara scans public repositories only — make it public and try again.")
        if process.returncode:
            log.warning("git clone failed stage=clone exit=%s", process.returncode)
            raise ValueError("This repository could not be fetched. It may be private, deleted, renamed or too large. Evidara scans public repositories only — make it public and try again.")
    except ValueError:
        raise
    except OSError as exc:
        log.warning("git clone failed error_type=%s", type(exc).__name__)
        raise ValueError("This repository could not be fetched. It may be private, deleted, renamed or too large. Evidara scans public repositories only — make it public and try again.") from exc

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
        suffix = path.suffix.lower()
        if suffix not in TEXT_EXT and path.name not in ("Dockerfile", ".gitignore"):
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue  # binary content mislabelled with a text suffix
        text = raw.decode("utf-8", "replace")
        for label in secret_types(text):
            hits.setdefault("secret:" + label, []).append(rel)
        if suffix not in CODE_EXT and path.name != "Dockerfile":
            # Config/data files: known-secret formats and generic hardcoded
            # credential assignments only, no code-pattern rules.
            if assignment_secret_present(text):
                hits.setdefault("secret:hardcoded credential", []).append(rel)
            continue
        for number, line in enumerate(text.splitlines(), 1):
            # Minified files are one huge line; window them instead of skipping.
            windows = [line] if len(line) <= 2000 else [line[i:i + 1000] for i in range(0, len(line), 1000)]
            for window in windows:
                for rule_id, _s, _c, _t, pattern, exts, _e, _f in RULES:
                    if (exts is None or suffix in exts) and re.search(pattern, window):
                        hits.setdefault(rule_id, []).append(f"{rel}:{number}")
                match = HARDCODED.search(window)
                if match and not PLACEHOLDER.search(match[1]) and not PLACEHOLDER.search(window):
                    hits.setdefault("hardcoded_secret", []).append(f"{rel}:{number}")
    findings = []
    for key, where in hits.items():
        where = sorted(set(where))
        occurrences = len(where)
        if key == "committed_env":
            findings.append(finding("committed_env_file", "critical", "An .env file is committed to the repository",
                "Environment files usually hold passwords and keys, and stay in the git history. " + _where(where),
                "Remove it, add it to .gitignore, and replace every secret it contained.", "Developer", "high"))
            findings[-1]["occurrences"] = occurrences
        elif key.startswith("secret:"):
            findings.append(finding("code_secret_" + key[7:].lower().replace(" ", "_"), "critical",
                f"Possible {key[7:]} in the code", "Text matching this secret format is in the repository. The value was not stored. " + _where(where),
                "If it is real, revoke and replace it, then load it from server-side settings.", "Developer", "medium"))
            findings[-1]["occurrences"] = occurrences
        elif key == "hardcoded_secret":
            findings.append(finding("code_hardcoded_secret", "medium", "A password or key appears to be written in the code",
                "A secret-like name is assigned a fixed value. It may be a test value. " + _where(where),
                "Move real secrets to environment settings and rotate any that were exposed.", "Developer", "low"))
            findings[-1]["occurrences"] = occurrences
        else:
            rule = next(r for r in RULES if r[0] == key)
            findings.append(finding(key, rule[1], rule[3], rule[6] + " " + _where(where), rule[7], "Developer", rule[2]))
            findings[-1]["occurrences"] = occurrences
    return findings


MAX_OSV_PACKAGES = 1000
OSV_BATCH = 250


def _packages_with_status(root: Path) -> tuple[list[tuple[str, str, str]], bool]:
    """Returns (packages, truncated). Truncation must be surfaced, never silent."""
    found: list[tuple[str, str, str]] = []
    for path in _files(root):
        try:
            if path.name == "package-lock.json":
                for key, value in json.loads(path.read_text("utf-8")).get("packages", {}).items():
                    if key.startswith("node_modules/") and value.get("version"):
                        found.append(("npm", key.rsplit("node_modules/", 1)[1], value["version"]))
            elif path.name == "requirements.txt":
                for line in path.read_text("utf-8", "replace").splitlines():
                    match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?==([A-Za-z0-9_.+-]+)", line.strip())
                    if match:
                        found.append(("PyPI", match[1], match[2]))
            elif path.name == "Pipfile.lock":
                data = json.loads(path.read_text("utf-8"))
                for section in ("default", "develop"):
                    for name, value in (data.get(section) or {}).items():
                        version = str(value.get("version", "")).lstrip("=")
                        if version:
                            found.append(("PyPI", name, version))
            elif path.name == "Gemfile.lock":
                for line in path.read_text("utf-8", "replace").splitlines():
                    match = re.match(r"^    ([A-Za-z0-9_.-]+) \(([0-9][^)]*)\)\s*$", line)
                    if match:
                        found.append(("RubyGems", match[1], match[2]))
            elif path.name == "Cargo.lock":
                for block in path.read_text("utf-8", "replace").split("[[package]]")[1:]:
                    name_match = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
                    version_match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', block)
                    if name_match and version_match:
                        found.append(("crates.io", name_match[1], version_match[1]))
            elif path.name == "go.mod":
                for line in path.read_text("utf-8", "replace").splitlines():
                    stripped = line.strip()
                    stripped = stripped.removeprefix("require").strip() if stripped.startswith("require ") else stripped
                    match = re.match(r"^([A-Za-z0-9_.\-/]+)\s+(v\d+\.\d+\.\d+\S*)$", stripped)
                    if match and match[1] not in ("module", "go", "toolchain", "exclude", "replace", "retract"):
                        found.append(("Go", match[1], match[2]))
            elif path.name == "pom.xml":
                text = path.read_text("utf-8", "replace")
                for block_match in re.finditer(r"<dependency>(.*?)</dependency>", text, re.DOTALL):
                    block = block_match[1]
                    group = re.search(r"<groupId>([^<]+)</groupId>", block)
                    artifact = re.search(r"<artifactId>([^<]+)</artifactId>", block)
                    version_match = re.search(r"<version>([^<]+)</version>", block)
                    if group and artifact and version_match and not version_match[1].strip().startswith("${"):
                        found.append(("Maven", f"{group[1].strip()}:{artifact[1].strip()}", version_match[1].strip()))
        except (ValueError, AttributeError):
            continue
    unique = sorted(set(found))
    return unique[:MAX_OSV_PACKAGES], len(unique) > MAX_OSV_PACKAGES


def _packages(root: Path) -> list[tuple[str, str, str]]:
    packages, _truncated = _packages_with_status(root)
    return packages


def _dependency_incomplete(reason: str) -> dict:
    return finding("dependency_check_incomplete", "info", "Dependencies could not be fully checked",
                   reason + " This is not a pass.", "Retry the scan later.", "Developer", "low")



def _first_fixed_version(vulns: list) -> str | None:
    """First fixed version advertised by OSV affected ranges, if any."""
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        for affected in vuln.get("affected") or []:
            if not isinstance(affected, dict):
                continue
            for rng in affected.get("ranges") or []:
                if not isinstance(rng, dict):
                    continue
                for event in rng.get("events") or []:
                    if isinstance(event, dict) and isinstance(event.get("fixed"), str) and event["fixed"]:
                        return event["fixed"]
    return None

def dependency_findings(root: Path, client: httpx.Client | None = None) -> list[dict]:
    packages, truncated = _packages_with_status(root)
    if not packages:
        return []
    findings = []
    if truncated:
        findings.append(_dependency_incomplete(
            f"The repository lists more than {MAX_OSV_PACKAGES} pinned packages; only the first {MAX_OSV_PACKAGES} were checked."))
    queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in packages]
    try:
        context = nullcontext(client) if client is not None else httpx.Client(timeout=20, trust_env=False)
        with context as http:
            for start in range(0, len(queries), OSV_BATCH):
                batch = queries[start:start + OSV_BATCH]
                reply = http.post("https://api.osv.dev/v1/querybatch", json={"queries": batch})
                reply.raise_for_status()
                payload = reply.json()
                results = payload["results"] if isinstance(payload, dict) else None
                if not isinstance(results, list) or len(results) != len(batch):
                    log.warning("osv result mismatch stage=batch")
                    findings.append(_dependency_incomplete("The vulnerability database returned an incomplete result set."))
                    break
                for (eco, name, version), result in zip(packages[start:start + OSV_BATCH], results, strict=True):
                    if not isinstance(result, dict):
                        continue
                    vulns = result.get("vulns", [])
                    if not isinstance(vulns, list):
                        continue
                    ids = [v["id"] for v in vulns if isinstance(v, dict) and isinstance(v.get("id"), str)]
                    if ids:
                        fixed_version = _first_fixed_version(vulns)
                        item = finding("vulnerable_dependency", "medium", f"{name} {version} has known vulnerabilities",
                            f"The OSV database lists {len(ids)} advisory(ies) for this version, for example {', '.join(ids[:3])}. Whether the code is affected needs review.",
                            "Upgrade to a fixed version and run your tests.", "Developer", "high")
                        if fixed_version:
                            item["fixed_version"] = fixed_version
                        findings.append(item)
    except (httpx.HTTPError, KeyError, ValueError, TypeError, AttributeError) as exc:
        log.warning("osv lookup failed error_type=%s", type(exc).__name__)
        findings.append(_dependency_incomplete("The vulnerability database could not be reached."))
    findings.sort(key=lambda f: f["title"])
    vulnerable = [f for f in findings if f["check_id"] == "vulnerable_dependency"]
    others = [f for f in findings if f["check_id"] != "vulnerable_dependency"]
    if len(vulnerable) > 15:
        extra = len(vulnerable) - 15
        vulnerable = [*vulnerable[:15], finding("vulnerable_dependency_more", "info", f"{extra} more vulnerable packages",
                    "Only the first 15 are listed.", "Run a dependency audit locally for the full list.", "Developer", "high")]
        vulnerable[-1]["occurrences"] = extra
    return others + vulnerable

def scan_repository(url: str) -> tuple[str, list[dict]]:
    owner, repo = parse_repo(url)
    with tempfile.TemporaryDirectory() as folder:
        clone(owner, repo, Path(folder))
        root = Path(folder, "repo")
        findings = scan_files(root) + dependency_findings(root)
        stack = detect_stack(root)
        findings = findings + _deep_findings(root)
    findings.append(finding("code_stack_detected", "info", f"Detected stack: {stack}",
        "The primary stack was detected from manifest files (package.json, requirements, etc.). "
        "Deep audit rules and fix guidance are tailored to it.",
        "Nothing to do — this is context for the findings below.", "Developer", "high"))
    findings.append(finding("code_scan_scope", "info", "What this code scan covers",
        "Pattern checks for secrets, risky code and known vulnerable packages (npm package-lock, pinned "
        "requirements.txt and Pipfile.lock via OSV). It does not prove the logic is correct; "
        "access-control and business-logic flaws need a manual review.", "Ask for a manual code review before launch.",
        "Developer", "high"))
    return f"github.com/{owner}/{repo}", findings
