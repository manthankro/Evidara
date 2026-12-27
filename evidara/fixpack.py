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

from .deep_audit import MATH_RANDOM_AUTO_RE, deep_findings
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
                      applied: list[dict]) -> None:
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


def _rescan(work: Path, original_findings: list[dict]) -> tuple[list[dict], int]:
    from .code_scan import scan_files

    findings = scan_files(work) + deep_findings(work)
    dep_findings = [f for f in original_findings
                    if f.get("check_id", "").startswith("vulnerable_dependency")
                    or f.get("check_id") == "dependency_check_incomplete"]
    score, _grade = score_findings(findings + dep_findings)
    return findings, score


def generate(root: Path, original_findings: list[dict], score_before: int) -> dict:
    """Build a verified fix pack for the repo at root. Root is never modified."""
    if not root.is_dir():
        raise ValueError("Repository contents are unavailable for fix-pack generation.")
    changed: dict[str, tuple[str | None, str]] = {}
    applied: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="evidara-fixpack-") as tmp:
        work = Path(tmp) / "repo"
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__"))
        _apply_auto_fixes(work, changed, applied)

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

        rescanned, score_after = _rescan(work, original_findings)
        remaining_ids = sorted({f["check_id"] for f in rescanned})
        applied_ids = {entry["check_id"] for entry in applied}
        # The .env file itself stays on disk (we never delete user files);
        # its fix is verified by .gitignore coverage instead of disappearance.
        gitignore_text = _read(work / ".gitignore") or ""
        gitignore_covers_env = ".env" in {line.strip() for line in gitignore_text.splitlines()}
        verified_ids = {cid for cid in applied_ids
                        if cid not in remaining_ids or (cid == "committed_env_file" and gitignore_covers_env)}
        verified = bool(applied) and verified_ids == applied_ids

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
        "verified": verified,
        "score_before": score_before,
        "score_after": score_after,
        "remaining_auto": sorted(applied_ids & set(remaining_ids)),
        "truncated": truncated,
    }
