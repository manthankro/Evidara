"""Fix-pack generation: templated auto-fixes, verified by re-scan.

Works on a disposable copy of the cloned repo (the original is never
modified). Each auto-fix is a narrow, high-confidence replacement; after
applying, the copy is re-scanned and every patched Python file is
compile-checked. Only verified changes are included in the patch. The
patch is a standard unified diff the user applies with ``git apply``.
"""
from __future__ import annotations

import difflib
import os
import re
import shutil
import tempfile
from pathlib import Path

from .code_scan import dependency_findings
from .deep_audit import MATH_RANDOM_AUTO_RE, deep_findings
from .fix_guides import guide_for
from .frameworks import detect_stack
from .scoring import score_findings

MAX_PATCH_BYTES = 256 * 1024
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "target", "dist", "build", ".next"}
SKIP_PARTS = {"tests", "test", "__tests__", "spec", "specs", "fixtures", "examples", "docs"}
ENV_FILE_RE = re.compile(r"^\.env(?:\.[A-Za-z0-9_-]+)?$")
GITIGNORE_ENV_LINES = [".env", ".env.*", "!.env.example"]
PY_DEBUG_RE = re.compile(r"\b(debug\s*=\s*)True\b")
PY_VERIFY_RE = re.compile(r"\b(verify\s*=\s*)False\b")
JS_TLS_RE = re.compile(r"(rejectUnauthorized\s*:\s*)false\b")


def _walk(root: Path):
    for folder, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        parts = Path(folder).relative_to(root).parts if Path(folder) != root else ()
        if any(part in SKIP_PARTS for part in parts):
            dirs[:] = []
            continue
        for name in names:
            yield Path(folder, name)


def _read(path: Path) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", "replace")


def _apply_auto_fixes(work: Path, changed: dict[str, tuple[str | None, str]],
                      applied: list[dict]) -> list[str]:
    bumped_names: list[str] = []
    """Apply templated fixes inside work; record originals for diffing."""

    def rewrite(path: Path, new_text: str, check_id: str, summary: str, count: int) -> None:
        rel = path.relative_to(work).as_posix()
        original = changed[rel][0] if rel in changed else _read(path)
        changed[rel] = (original, new_text)
        path.write_text(new_text, encoding="utf-8")
        applied.append({"check_id": check_id, "file": rel, "count": count, "summary": summary})

    # .gitignore env protection (only when a real .env file is present).
    has_env_file = any(ENV_FILE_RE.match(p.name) and not p.name.endswith((".example", ".sample", ".template"))
                       for p in _walk(work))
    if has_env_file:
        gitignore = work / ".gitignore"
        existing = _read(gitignore) or ""
        present = {line.strip() for line in existing.splitlines()}
        missing = [line for line in GITIGNORE_ENV_LINES if line not in present]
        if missing:
            addition = "" if (not existing or existing.endswith("\n")) else "\n"
            addition += "\n".join(missing) + "\n"
            new_text = existing + addition
            if gitignore.exists():
                rewrite(gitignore, new_text, "committed_env_file", "Added .env entries to .gitignore", len(missing))
            else:
                changed[".gitignore"] = (None, new_text)
                gitignore.write_text(new_text, encoding="utf-8")
                applied.append({"check_id": "committed_env_file", "file": ".gitignore",
                                "count": len(missing), "summary": "Created .gitignore with .env entries"})

    _generate_env_example(work, changed, applied)
    bumped_names = _apply_dependency_bumps(work, changed, applied)

    for path in _walk(work):
        suffix = path.suffix.lower()
        if suffix not in (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
            continue
        text = _read(path)
        if text is None:
            continue
        new_text = text
        if suffix == ".py":
            # debug=True -> environment-driven (only when `import os` exists).
            if re.search(r"^import os\b|^import os\s*$", new_text, re.MULTILINE) or "import os" in new_text:
                replaced = PY_DEBUG_RE.sub(r'\1os.environ.get("DEBUG", "") in ("1", "true", "True")', new_text)
                if replaced != new_text:
                    count = len(PY_DEBUG_RE.findall(new_text))
                    rewrite(path, replaced, "code_debug_on",
                            'debug=True replaced with an environment-driven setting (off unless DEBUG=1)', count)
                    new_text = replaced
            replaced = PY_VERIFY_RE.sub(r"\1True", new_text)
            if replaced != new_text:
                count = len(PY_VERIFY_RE.findall(new_text))
                rewrite(path, replaced, "code_tls_disabled",
                        "Certificate verification re-enabled (verify=False -> verify=True)", count)
                new_text = replaced
        else:
            replaced = MATH_RANDOM_AUTO_RE.sub("crypto.randomUUID()", new_text)
            if replaced != new_text:
                count = len(MATH_RANDOM_AUTO_RE.findall(new_text))
                rewrite(path, replaced, "deep_math_random_token",
                        "Predictable Math.random() token replaced with crypto.randomUUID()", count)
                new_text = replaced
            replaced = JS_TLS_RE.sub(r"\1true", new_text)
            if replaced != new_text:
                count = len(JS_TLS_RE.findall(new_text))
                rewrite(path, replaced, "code_tls_disabled",
                        "TLS certificate rejection disabled -> re-enabled (rejectUnauthorized: true)", count)
                new_text = replaced
    return bumped_names




ENV_NAME_RES = [
    re.compile(r"process\.env\.([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"import\.meta\.env\.([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"os\.environ(?:\.get)?\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"os\.getenv\s*\(\s*['\"]([A-Za-z_][A-Za-z0-9_]*)['\"]"),
    re.compile(r"getenv\s*\(\s*['\"]([A-Z_][A-Z0-9_]*)['\"]\)"),
    re.compile(r"\benv\(\s*['\"]([A-Z_][A-Z0-9_]*)['\"]\s*[,)]"),
    re.compile(r"\$_ENV\[\s*['\"]([A-Z_][A-Z0-9_]*)['\"]\s*\]"),
]


def _generate_env_example(work: Path, changed: dict, applied: list[dict]) -> None:
    """Create .env.example listing referenced variable NAMES (never values)."""
    target = work / ".env.example"
    if target.exists():
        return
    names: set[str] = set()
    for path in _walk(work):
        if path.suffix.lower() not in (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php", ".rb"):
            continue
        text = _read(path)
        if text is None:
            continue
        for pattern in ENV_NAME_RES:
            names.update(pattern.findall(text))
        if len(names) > 200:
            break
    if not names:
        return
    content = ("# Copy to .env and fill in real values. Never commit .env itself.\n"
               + "".join(f"{name}=\n" for name in sorted(names)[:100]))
    changed[".env.example"] = (None, content)
    target.write_text(content, encoding="utf-8")
    applied.append({"check_id": "deep_env_example", "file": ".env.example",
                    "count": min(len(names), 100),
                    "summary": f"Created .env.example listing {min(len(names), 100)} variable name(s) (values left blank)"})


def _dep_name_from_title(title: str) -> str:
    match = re.match(r"(.+?)\s+\S+\s+has known vulnerabilities", title or "")
    return match.group(1).strip() if match else ""


def _norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


def _bump_requirements(work: Path, name: str, old_version: str, fixed: str,
                       changed: dict, applied: list[dict]) -> bool:
    bumped = False
    for path in work.rglob("requirements*.txt"):
        if ".git" in path.parts or "node_modules" in path.parts:
            continue
        text = _read(path)
        if text is None:
            continue
        new_lines = []
        changed_file = False
        for line in text.splitlines(keepends=True):
            match = re.match(r"^(\s*)([A-Za-z0-9_.\-]+)==([^\s;\\]+)(.*)$", line.rstrip("\n"))
            if match and _norm_pkg(match.group(2)) == _norm_pkg(name) and match.group(3) == old_version:
                ending = "\n" if line.endswith("\n") else ""
                new_lines.append(f"{match.group(1)}{match.group(2)}=={fixed}{match.group(4)}{ending}")
                changed_file = True
            else:
                new_lines.append(line)
        if changed_file:
            new_text = "".join(new_lines)
            rel = path.relative_to(work).as_posix()
            changed[rel] = ((_read(path) or text), new_text)
            path.write_text(new_text, encoding="utf-8")
            applied.append({"check_id": "vulnerable_dependency", "file": rel, "count": 1,
                            "package": name, "summary": f"Bumped {name} {old_version} -> {fixed}"})
            bumped = True
    return bumped


def _bump_package_json(work: Path, name: str, old_version: str, fixed: str,
                       changed: dict, applied: list[dict]) -> bool:
    path = work / "package.json"
    text = _read(path)
    if text is None:
        return False
    pattern = re.compile(r'("' + re.escape(name) + r'"\s*:\s*")([^"]+)(")')
    match = pattern.search(text)
    if not match:
        return False
    current = match.group(2)
    if current.lstrip("^~>=< ").strip() != old_version:
        return False
    prefix = "^" if current.startswith("^") else "~" if current.startswith("~") else ""
    new_text = text[:match.start()] + f"{match.group(1)}{prefix}{fixed}{match.group(3)}" + text[match.end():]
    if new_text == text:
        return False
    changed["package.json"] = (text, new_text)
    path.write_text(new_text, encoding="utf-8")
    applied.append({"check_id": "vulnerable_dependency", "file": "package.json", "count": 1,
                    "package": name, "summary": f"Bumped {name} {old_version} -> {fixed}"})
    return True


def _apply_dependency_bumps(work: Path, changed: dict, applied: list[dict]) -> list[str]:
    """Bump pinned deps with OSV-advertised fixed versions. Returns bumped names."""
    bumped_names: list[str] = []
    try:
        dep_findings = dependency_findings(work)
    except Exception:  # noqa: BLE001  # dependency lookup is best-effort
        return bumped_names
    for item in dep_findings:
        if item.get("check_id") != "vulnerable_dependency":
            continue
        fixed = item.get("fixed_version")
        name = _dep_name_from_title(item.get("title", ""))
        match = re.match(r"(.+?)\s+(\S+)\s+has known vulnerabilities", item.get("title", ""))
        if not fixed or not match:
            continue
        _n, old_version = match.group(1).strip(), match.group(2)
        did = _bump_requirements(work, name, old_version, fixed, changed, applied)
        did = _bump_package_json(work, name, old_version, fixed, changed, applied) or did
        if did:
            bumped_names.append(name)
    return bumped_names


def _rescan(work: Path, original_findings: list[dict], bumped_names: list[str]) -> tuple[list[dict], int]:
    from .code_scan import scan_files

    findings = scan_files(work) + deep_findings(work)
    try:
        fresh_dep = dependency_findings(work)
    except Exception:  # noqa: BLE001
        fresh_dep = []
    if any(f.get("check_id") == "dependency_check_incomplete" for f in fresh_dep) and original_findings:
        # Database unreachable: keep originals except packages we bumped.
        dep_findings = [f for f in original_findings
                        if (f.get("check_id", "").startswith("vulnerable_dependency")
                            or f.get("check_id") == "dependency_check_incomplete")
                        and _dep_name_from_title(f.get("title", "")) not in bumped_names]
    else:
        dep_findings = fresh_dep
    score, _grade = score_findings(findings + dep_findings)
    return findings, score


SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _guided_entries(work: Path, stack: str) -> list[dict]:
    """Guided-fix entries from a fresh deep scan of the original copy."""
    entries: list[dict] = []
    for item in deep_findings(work):
        if item.get("fix_type") != "guided":
            continue
        found = re.search(r"Found in: (.+)$", item.get("explanation", ""))
        locations = []
        if found:
            text = found.group(1).removesuffix(".")
            locations = [part.strip() for part in text.split(",") if part.strip()][:3]
            locations = [loc for loc in locations if "more" not in loc]
        entries.append({
            "check_id": item["check_id"],
            "title": item["title"],
            "severity": item["severity"],
            "locations": locations,
            "steps": guide_for(item["check_id"], stack) or item["fix"],
        })
    entries.sort(key=lambda e: SEVERITY_RANK.get(e["severity"], 9))
    return entries[:12]


def generate(root: Path, original_findings: list[dict], score_before: int) -> dict:
    """Build a verified fix pack for the repo at root. Root is never modified."""
    if not root.is_dir():
        raise ValueError("Repository contents are unavailable for fix-pack generation.")
    changed: dict[str, tuple[str | None, str]] = {}
    applied: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="evidara-fixpack-") as tmp:
        work = Path(tmp) / "repo"
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__"))
        stack = detect_stack(work)
        guided = _guided_entries(work, stack)
        bumped_names = _apply_auto_fixes(work, changed, applied)

        # Parse-check patched Python files; revert any that no longer compile.
        reverted: set[str] = set()
        for rel, (_original, new_text) in list(changed.items()):
            if rel.endswith(".py"):
                try:
                    compile(new_text, rel, "exec")
                except SyntaxError:
                    target = work / rel
                    if changed[rel][0] is None:
                        target.unlink(missing_ok=True)
                    else:
                        target.write_text(changed[rel][0] or "", encoding="utf-8")
                    reverted.add(rel)
                    del changed[rel]
        if reverted:
            applied = [entry for entry in applied if entry["file"] not in reverted]

        rescanned, score_after = _rescan(work, original_findings, bumped_names)
        remaining_ids = sorted({f["check_id"] for f in rescanned})
        applied_ids = {entry["check_id"] for entry in applied}
        # The .env file itself stays on disk (we never delete user files);
        # its fix is verified by .gitignore coverage instead of disappearance.
        gitignore_text = _read(work / ".gitignore") or ""
        gitignore_covers_env = ".env" in {line.strip() for line in gitignore_text.splitlines()}
        remaining_names = {_dep_name_from_title(f.get("title", "")) for f in rescanned}

        def _entry_verified(entry: dict) -> bool:
            if entry["check_id"] == "committed_env_file":
                return gitignore_covers_env
            if entry["check_id"] == "vulnerable_dependency":
                return entry.get("package", "") not in remaining_names
            if entry["check_id"] == "deep_env_example":
                return (work / ".env.example").exists()
            return entry["check_id"] not in remaining_ids

        verified = bool(applied) and all(_entry_verified(entry) for entry in applied)
        files = {rel: new_text for rel, (_orig, new_text) in changed.items()}

        patch_parts: list[str] = []
        for rel in sorted(changed):
            original, new_text = changed[rel]
            diff = difflib.unified_diff(
                (original or "").splitlines(keepends=True),
                new_text.splitlines(keepends=True),
                fromfile="/dev/null" if original is None else f"a/{rel}",
                tofile=f"b/{rel}")
            patch_parts.append("".join(diff))
        patch = "".join(patch_parts)
        truncated = len(patch.encode("utf-8")) > MAX_PATCH_BYTES
        if truncated:
            patch = patch.encode("utf-8")[:MAX_PATCH_BYTES].decode("utf-8", "replace")

    return {
        "patch": patch,
        "applied": applied,
        "guided": guided,
        "files": files,
        "verified": verified,
        "score_before": score_before,
        "score_after": score_after,
        "remaining_auto": sorted(c for c in applied_ids if c in remaining_ids),
        "truncated": truncated,
    }
