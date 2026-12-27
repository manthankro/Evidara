"""Deep audit rules for code scans (Phase 1 of the vibe-coder plan).

These are production-code focused, evidence-first rules: every finding cites
file:line, carries a confidence, and declares how it can be fixed
(``auto`` = templated patch exists, ``guided`` = exact instructions,
``manual`` = human work). Test/fixture/docs trees are excluded here because
deep rules target exploitable production paths; the pattern scanner still
covers secrets everywhere. Deterministic: same repo ⇒ same findings.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .checks import finding

MAX_DEEP_FILES = 2500
MAX_DEEP_FILE_BYTES = 512 * 1024

SKIP_DIRS = {"node_modules", ".git", "dist", "build", ".next", "vendor", "__pycache__",
             ".venv", "venv", "target", ".gradle", ".cache", "coverage"}
# Deep rules target production paths; fixtures/examples would drown signal.
EXCLUDED_PARTS = {"tests", "test", "__tests__", "spec", "specs", "fixtures", "examples", "docs"}

CODE_EXT = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
            ".py", ".php", ".rb", ".java", ".go", ".cs", ".swift", ".kt", ".scala"}

# Exact vibe-coded token pattern the fix engine can safely rewrite.
MATH_RANDOM_AUTO_RE = re.compile(r"Math\.random\(\)\.toString\(36\)\.(?:slice|substring)\(2(?:,\s*\d+)?\)")

SQL_TEMPLATE_RE = re.compile(
    r"(?:\.query|execute|executemany)\s*\(\s*`[^`]{0,400}?\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]{0,400}?\$\{",
    re.IGNORECASE | re.DOTALL)
CLIENT_SECRET_ENV_RE = re.compile(
    r"\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_)[A-Z0-9_]*(?:SECRET|PRIVATE|PASSWORD|API[_-]?KEY|APIKEY|TOKEN|DB_)")
XSS_DOM_RE = re.compile(r"(?:document\.write\s*\(|insertAdjacentHTML\s*\(|\.html\s*\(\s*[A-Za-z_$])")
JWT_STORAGE_RE = re.compile(
    r"(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\"](?:[A-Za-z0-9_-]*(?:token|jwt|session|auth)[A-Za-z0-9_-]*)['\"]",
    re.IGNORECASE)
WEAK_HASH_RE = re.compile(r"\b(?:md5|sha1)\s*\(", re.IGNORECASE)
PASSWORD_CONTEXT_RE = re.compile(r"password|passwd|\bpwd\b", re.IGNORECASE)
MATH_RANDOM_RE = re.compile(r"Math\.random\s*\(")
TOKEN_CONTEXT_RE = re.compile(r"token|otp|session|secret|password|verification", re.IGNORECASE)
SENSITIVE_LOG_RE = re.compile(
    r"(?:console\.log|logger\.\w+|log\.\w+|print)\s*\([^)]*\b(?:password|passwd|secret|token|api[_-]?key)\b",
    re.IGNORECASE)
ROUTE_RE = re.compile(r"\b(?:app|router)\.(post|put|patch|delete|all)\s*\(\s*['\"]([^'\"]+)['\"]")
AUTH_TOKEN_RE = re.compile(r"auth|passport|session|jwt|verify|logged|guard|protect|middleware", re.IGNORECASE)
REDIRECT_RE = re.compile(r"(?:res\.redirect|window\.location\s*=|location\.href\s*=|\bredirect\s*\()")
SSRF_SOURCE_RE = re.compile(r"req\.(?:query|params|body)|request\.(?:args|query|params|form)|params\[|query\[")
FETCH_RE = re.compile(r"\b(?:fetch|axios(?:\.\w+)?|got|request)\s*\(")
COOKIE_RE = re.compile(r"(?:res\.cookie\s*\(|set_cookie\s*\()")
ERROR_LEAK_RE = re.compile(r"(?:err|error|e|exception)\s*\.\s*stack|traceback\.format_exc|sys\.exc_info")
UNBOUNDED_RE = re.compile(r"\.find\(\s*\{\s*\}\)|\.findAll\(\s*\)|\.objects\.all\(\)(?!\s*\[)")
LOOP_RE = re.compile(r"^\s*(?:for|while)\b")
DB_CALL_RE = re.compile(r"(?:\.query\(|session\.query|db\.session|execute\(|\.filter\(|\.objects\.(?:get|filter)|\.find\()")
RATE_LIMIT_RE = re.compile(r"rate\s*-?\s*limit|throttle|limiter", re.IGNORECASE)
AUTH_ROUTE_PATH_RE = re.compile(r"login|signin|signup|sign-up|auth|password", re.IGNORECASE)
MASS_ASSIGN_RES = [
    re.compile(r"new\s+[A-Z]\w*\s*\([^)]*\.\.\.\s*req\.(?:body|query|params)"),
    re.compile(r"\*\*\s*req\.(?:form|json|body|GET|POST|data)"),
    re.compile(r"\b(?:create|insert|assign|update)\s*\([^)]*req\.(?:body|form|json)"),
    re.compile(r"\.(?:create|update)\(\s*req\.(?:body|form|json)"),
]
JS_BLOCKING_RE = re.compile(r"\b(?:execSync|spawnSync|readFileSync|writeFileSync)\s*\(")
PY_BLOCKING_RE = re.compile(r"\btime\.sleep\s*\(")
ROUTE_PATH_PARTS = {"routes", "route", "views", "view", "handlers", "handler", "controllers", "controller", "api"}


def _routeish(rel: str) -> bool:
    return any(Path(part).stem in ROUTE_PATH_PARTS for part in Path(rel).parts)


def _where(hits: list[str]) -> str:
    shown = ", ".join(hits[:5]) + (f" and {len(hits) - 5} more" if len(hits) > 5 else "")
    return f"Found in: {shown}."


def _files(root: Path):
    count = 0
    for folder, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        rel_parts = Path(folder).relative_to(root).parts if Path(folder) != root else ()
        if any(part in EXCLUDED_PARTS for part in rel_parts):
            dirs[:] = []
            continue
        for name in names:
            count += 1
            if count > MAX_DEEP_FILES:
                return
            path = Path(folder, name)
            if path.suffix.lower() not in CODE_EXT or path.is_symlink() or not path.is_file():
                continue
            try:
                if path.stat().st_size > MAX_DEEP_FILE_BYTES:
                    continue
                raw = path.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw[:8192]:
                continue
            yield path, raw.decode("utf-8", "replace")


def deep_findings(root: Path) -> list[dict]:
    """Run deep rules over production code files under root."""
    hits: dict[str, list[str]] = {}
    auto_math_random_files: set[str] = set()

    def add(rule: str, rel: str, line_no: int) -> None:
        hits.setdefault(rule, []).append(f"{rel}:{line_no}")

    for path, text in _files(root):
        rel = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()
        lines = text.splitlines()

        # Multi-line SQL template literals first (statement may span lines).
        for match in SQL_TEMPLATE_RE.finditer(text):
            add("deep_sql_template", rel, text.count("\n", 0, match.start()) + 1)

        offsets = [0]
        for existing in lines:
            offsets.append(offsets[-1] + len(existing) + 1)
        for index, line in enumerate(lines, 1):
            window = "\n".join(lines[max(0, index - 3):index + 2])
            if suffix in (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"):
                if CLIENT_SECRET_ENV_RE.search(line):
                    add("deep_client_secret", rel, index)
                if XSS_DOM_RE.search(line):
                    add("deep_xss_dom", rel, index)
                if JWT_STORAGE_RE.search(line):
                    add("deep_jwt_localstorage", rel, index)
                if MATH_RANDOM_RE.search(line) and TOKEN_CONTEXT_RE.search(line):
                    add("deep_math_random_token", rel, index)
                    if MATH_RANDOM_AUTO_RE.search(line):
                        auto_math_random_files.add(rel)
                elif MATH_RANDOM_AUTO_RE.search(line):
                    add("deep_math_random_token", rel, index)
                    auto_math_random_files.add(rel)
                if ROUTE_RE.search(line):
                    segment = text[offsets[index - 1]:offsets[index - 1] + 320]
                    head = segment.split("=>")[0].split("async (")[0]
                    following = "\n".join(lines[index - 1:index + 5])
                    inline_check = re.search(r"req\.(user|session)|authorization|401|403", following, re.IGNORECASE)
                    if not AUTH_TOKEN_RE.search(head) and not inline_check:
                        add("deep_missing_auth", rel, index)
                if REDIRECT_RE.search(line) and SSRF_SOURCE_RE.search(line):
                    add("deep_open_redirect", rel, index)
                if FETCH_RE.search(line) and SSRF_SOURCE_RE.search(line):
                    add("deep_ssrf_hint", rel, index)
                if LOOP_RE.search(line) and DB_CALL_RE.search("\n".join(lines[index - 1:index + 5])):
                    add("deep_n_plus_one", rel, index)
                if any(pattern.search(line) for pattern in MASS_ASSIGN_RES):
                    add("deep_mass_assignment", rel, index)
                route_match = ROUTE_RE.search(line)
                if route_match and AUTH_ROUTE_PATH_RE.search(route_match.group(2)):
                    segment = text[offsets[index - 1]:offsets[index - 1] + 320]
                    if not RATE_LIMIT_RE.search(segment):
                        add("deep_no_rate_limit_auth", rel, index)
                if JS_BLOCKING_RE.search(line) and _routeish(rel):
                    add("deep_blocking_call", rel, index)
                if COOKIE_RE.search(line) and res_cookie_missing_flags(text, offsets[index - 1]):
                    add("deep_insecure_cookie", rel, index)
                if UNBOUNDED_RE.search(line):
                    add("deep_unbounded_list", rel, index)
            if suffix == ".py":
                if LOOP_RE.search(line) and DB_CALL_RE.search("\n".join(lines[index - 1:index + 5])):
                    add("deep_n_plus_one", rel, index)
                if any(pattern.search(line) for pattern in MASS_ASSIGN_RES):
                    add("deep_mass_assignment", rel, index)
                if PY_BLOCKING_RE.search(line) and _routeish(rel):
                    add("deep_blocking_call", rel, index)
                if WEAK_HASH_RE.search(line) and PASSWORD_CONTEXT_RE.search(window):
                    add("deep_weak_hash_password", rel, index)
                if "set_cookie(" in line and "httponly" not in line.lower():
                    add("deep_insecure_cookie", rel, index)
                if ".objects.all()" in line and "[" not in line:
                    add("deep_unbounded_list", rel, index)
            if WEAK_HASH_RE.search(line) and suffix != ".py" and PASSWORD_CONTEXT_RE.search(window):
                add("deep_weak_hash_password", rel, index)
            if SENSITIVE_LOG_RE.search(line):
                add("deep_sensitive_log", rel, index)
            if ERROR_LEAK_RE.search(line) and re.search(r"res\.|return|send|json|raise", line):
                add("deep_error_leak", rel, index)

        # CORS wildcard + credentials within a small window (JS/PHP/Ruby shapes).
        for index, line in enumerate(lines, 1):
            if re.search(r"credentials\s*[:=]\s*true", line, re.IGNORECASE):
                window = "\n".join(lines[max(0, index - 4):index + 3])
                if re.search(r"origin\s*[:=]\s*['\"]\*['\"]|AllowAllOrigins|allow_origins\s*=\s*\[\s*['\"]\*['\"]",
                             window, re.IGNORECASE):
                    add("deep_cors_credentials_wildcard", rel, index)

    findings: list[dict] = []
    for rule_id, (severity, confidence, fix_type, title, explanation, fix) in RULES.items():
        where = sorted(set(hits.get(rule_id, [])))
        if not where:
            continue
        if rule_id == "deep_math_random_token":
            rel_files = {w.rsplit(":", 1)[0] for w in where}
            if rel_files <= auto_math_random_files:
                fix_type = "auto"
        item = finding(rule_id, severity, title, explanation + " " + _where(where), fix,
                       "Developer", confidence)
        item["fix_type"] = fix_type
        item["occurrences"] = len(where)
        findings.append(item)
    return findings


def res_cookie_missing_flags(text: str, offset: int) -> bool:
    """True when a res.cookie(...) call at offset lacks httpOnly."""
    segment = text[offset:offset + 400]
    end = segment.find(";")
    statement = segment[:end] if end != -1 else segment[:200]
    return "httponly" not in statement.lower() and "res.cookie" in statement


RULES: dict[str, tuple[str, str, str, str, str, str]] = {
    # check_id: (severity, confidence, fix_type, title, explanation, fix)
    "deep_client_secret": ("high", "high", "guided",
        "A secret-looking value is exposed to the browser",
        "Browser-exposed env names (NEXT_PUBLIC_*, VITE_*, REACT_APP_*) are shipped to every visitor. Secret-looking names must never use these prefixes.",
        "Move the value to a server-only variable and call it from your backend. Anything the browser receives is public."),
    "deep_sql_template": ("high", "high", "guided",
        "A database query is built with interpolated values",
        "A SQL query string includes ${...} interpolation. If any interpolated value comes from a user, this is SQL injection.",
        "Use parameterised queries / prepared statements with placeholders for every value."),
    "deep_xss_dom": ("medium", "medium", "guided",
        "HTML is written to the page from a variable",
        "document.write, insertAdjacentHTML or .html() with a variable can inject attacker script (XSS) when the value contains user input.",
        "Use textContent, or sanitise with DOMPurify before inserting HTML."),
    "deep_jwt_localstorage": ("medium", "high", "guided",
        "A login token is stored in browser storage",
        "Tokens in localStorage/sessionStorage can be stolen by any XSS flaw on the page.",
        "Use an httpOnly, Secure, SameSite cookie for session tokens instead of browser storage."),
    "deep_weak_hash_password": ("high", "medium", "guided",
        "A weak hash (MD5/SHA1) is used near passwords",
        "MD5/SHA1 are far too fast for password storage; stolen hashes can be cracked quickly.",
        "Hash passwords with bcrypt, argon2 or scrypt (framework defaults), with a per-user salt."),
    "deep_math_random_token": ("medium", "high", "guided",
        "A predictable random generator is used for tokens/codes",
        "Math.random() output can be predicted, so tokens, OTPs or codes made from it can be guessed.",
        "Use crypto.randomUUID() / crypto.randomBytes() from the crypto module instead."),
    "deep_sensitive_log": ("low", "medium", "guided",
        "Sensitive values are written to logs",
        "Logging passwords, tokens or API keys copies secrets into log files and consoles where they leak.",
        "Remove secret values from log lines; log identifiers only."),
    "deep_missing_auth": ("medium", "low", "guided",
        "A mutating route shows no login check nearby",
        "This state-changing route registration shows no auth middleware/guard in its statement. Hiding a button in the UI does not protect an API route.",
        "Add authentication/authorization middleware to every mutating route and test it without logging in."),
    "deep_open_redirect": ("medium", "medium", "guided",
        "Redirect target comes from user input",
        "Redirecting to a user-supplied URL enables phishing ('trusted site' links that bounce to attacker pages).",
        "Redirect only to fixed internal paths, or validate against an allow-list of hosts."),
    "deep_ssrf_hint": ("medium", "low", "guided",
        "A server-side request URL includes user input",
        "Fetching a user-supplied URL from your server can reach internal services (SSRF).",
        "Allow-list permitted hosts/paths and block private/internal addresses before fetching."),
    "deep_insecure_cookie": ("medium", "medium", "guided",
        "A cookie is set without httpOnly protection",
        "Without httpOnly, JavaScript (including injected script) can read the cookie; review Secure/SameSite too.",
        "Set httpOnly, Secure and SameSite on session cookies."),
    "deep_error_leak": ("low", "medium", "guided",
        "Error details may be sent to clients",
        "Stack traces and raw exception text reveal internals that help attackers map your app.",
        "Log the details server-side; return a generic message with a correlation id."),
    "deep_unbounded_list": ("low", "low", "guided",
        "A full collection is loaded without a limit",
        "Loading every row/object without pagination can be slow, memory-heavy and easy to abuse for denial of service.",
        "Paginate or limit the query (page size caps, cursors) and add indexes for hot filters."),
    "deep_n_plus_one": ("medium", "low", "guided",
        "A database query runs inside a loop",
        "Querying the database on every iteration is the classic N+1 slowdown: one request becomes hundreds of queries and the app crawls under load.",
        "Fetch everything in one query (prefetch/select_related/IN-list), then loop in memory."),
    "deep_mass_assignment": ("high", "medium", "guided",
        "User input is passed straight into a record",
        "Creating/updating records directly from request data lets attackers set fields they should never control (is_admin, price, owner).",
        "Pick allowed fields explicitly (allow-list/serializer fields) and never spread raw request bodies into models."),
    "deep_no_rate_limit_auth": ("medium", "low", "guided",
        "A login/auth route shows no rate limiting",
        "Without throttling, attackers can brute-force passwords or spam signups at full speed.",
        "Add rate limiting to login, signup and password-reset routes (e.g. 5 attempts/minute per IP)."),
    "deep_blocking_call": ("low", "low", "guided",
        "A blocking call runs in a request path",
        "Synchronous sleeps/IO in request handlers freeze the worker for everyone else on the same process.",
        "Move slow work to a background job/async path, or use non-blocking equivalents."),
    "deep_cors_credentials_wildcard": ("high", "high", "guided",
        "CORS allows any origin together with credentials",
        "Wildcard origin with credentials lets any website make logged-in requests from a victim's browser.",
        "List the exact trusted origins and enable credentials only for them."),
}
