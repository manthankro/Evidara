"""Framework/stack detection for code scans.

Reads only manifest files in the cloned repo and names the primary stack,
so deep-audit fixes and guidance can be framework-specific. Pure and
deterministic: same manifests ⇒ same answer, every time.
"""
from __future__ import annotations

import json
from pathlib import Path


def _read_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text("utf-8", "replace"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _read_text(path: Path) -> str:
    try:
        return path.read_text("utf-8", "replace")[:200_000]
    except OSError:
        return ""


def detect_stack(root: Path) -> str:
    """Return a short stack label such as ``Next.js``, ``Django`` or ``Multi-stack``."""
    labels: list[str] = []

    package = _read_json(root / "package.json")
    deps: dict = {}
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        values = package.get(section)
        if isinstance(values, dict):
            deps.update({str(k).lower(): str(v) for k, v in values.items()})
    if "next" in deps:
        labels.append("Next.js")
    if "nuxt" in deps:
        labels.append("Nuxt")
    if "express" in deps:
        labels.append("Express")
    if "react" in deps and "next" not in deps:
        labels.append("React")
    if "vue" in deps and "nuxt" not in deps:
        labels.append("Vue")
    if "@nestjs/core" in deps:
        labels.append("NestJS")
    if "electron" in deps:
        labels.append("Electron")

    python_text = (_read_text(root / "requirements.txt") + "\n"
                   + _read_text(root / "pyproject.toml") + "\n"
                   + _read_text(root / "Pipfile")).lower()
    if "django" in python_text:
        labels.append("Django")
    if "fastapi" in python_text:
        labels.append("FastAPI")
    if "flask" in python_text:
        labels.append("Flask")

    composer = _read_json(root / "composer.json")
    require = composer.get("require")
    if isinstance(require, dict) and "laravel/framework" in {str(k).lower() for k in require}:
        labels.append("Laravel")
    elif isinstance(require, dict) and require:
        labels.append("PHP")

    gemfile = _read_text(root / "Gemfile").lower()
    if "rails" in gemfile:
        labels.append("Rails")

    build_files = (_read_text(root / "pom.xml") + _read_text(root / "build.gradle")
                   + _read_text(root / "build.gradle.kts")).lower()
    if "spring-boot" in build_files or "org.springframework" in build_files:
        labels.append("Spring Boot")
    elif (root / "pom.xml").exists() or (root / "build.gradle").exists():
        labels.append("Java")

    go_mod = _read_text(root / "go.mod").lower()
    if "gin-gonic" in go_mod:
        labels.append("Go (Gin)")
    elif go_mod.strip():
        labels.append("Go")

    if (root / "Cargo.toml").exists():
        labels.append("Rust")

    unique = list(dict.fromkeys(labels))
    if not unique:
        return "Unknown / mixed"
    if len(unique) == 1:
        return unique[0]
    return "Multi-stack (" + ", ".join(unique[:3]) + ")"
