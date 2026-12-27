"""Central, fail-fast validation for environment configuration.

Values are re-read at use time (so tests/operators can rotate secrets without
restarting the interpreter), but every public getter validates its range and
``validate_config`` is called at startup and on readiness checks so a bad
deployment fails loudly instead of producing misleading per-request errors.
Error messages name the variable only -- never its value.
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
import shlex
from functools import lru_cache

EMAIL_RE = re.compile(r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


class ConfigError(RuntimeError):
    """An environment variable is present but invalid. Message names it only."""


def _float_env(name: str, default: float, low: float, high: float) -> float:
    raw = os.getenv(name, "")
    if raw.strip() == "":
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} must be a number between {low:g} and {high:g}.") from None
    if not math.isfinite(value) or not low <= value <= high:
        raise ConfigError(f"{name} must be a finite number between {low:g} and {high:g}.")
    return value


def _int_env(name: str, default: int, low: int, high: int) -> int:
    raw = os.getenv(name, "")
    if raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} must be an integer between {low} and {high}.") from None
    if not low <= value <= high:
        raise ConfigError(f"{name} must be an integer between {low} and {high}.")
    return value


def max_scans_per_hour() -> int:
    return _int_env("EVIDARA_MAX_SCANS_PER_HOUR", 5, 1, 100_000)


def timeout_seconds() -> float:
    return _float_env("EVIDARA_TIMEOUT_SECONDS", 8, 1, 30)


def scan_deadline_seconds() -> float:
    return _float_env("EVIDARA_SCAN_DEADLINE_SECONDS", 90, 5, 180)


def code_scan_deadline_seconds() -> float:
    return _float_env("EVIDARA_CODE_SCAN_DEADLINE_SECONDS", 120, 30, 300)


def user_agent() -> str:
    value = os.getenv("EVIDARA_USER_AGENT", "Evidara/0.1 (authorized passive checks)")
    if not value or len(value) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ConfigError("EVIDARA_USER_AGENT must be 1-200 characters without control characters.")
    return value


def docs_enabled() -> bool:
    raw = os.getenv("EVIDARA_ENABLE_DOCS", "1").strip().lower()
    if raw in _TRUE:
        return True
    if raw in _FALSE:
        return False
    raise ConfigError("EVIDARA_ENABLE_DOCS must be true or false.")


@lru_cache(maxsize=8)
def _trusted_networks(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    networks = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            networks.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            raise ConfigError("EVIDARA_TRUSTED_PROXIES must contain IP addresses or CIDR networks.") from None
    return tuple(networks)


def trusted_proxy_networks() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    return _trusted_networks(os.getenv("EVIDARA_TRUSTED_PROXIES", ""))


def client_identity(peer: str | None, forwarded_for: str | None) -> str:
    """Real client IP, honouring X-Forwarded-For only from trusted proxies.

    Walks the chain from the closest hop outwards: an entry is adopted only
    while the hop that presented it is a trusted proxy. Anything else
    (untrusted peer, unparseable entry) stops the walk, so spoofed headers
    from direct clients are ignored.
    """
    peer = peer or "unknown"
    try:
        networks = trusted_proxy_networks()
    except ConfigError:
        return peer
    if not networks or not forwarded_for:
        return peer

    def trusted(value: str) -> bool:
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(addr in net for net in networks)

    if not trusted(peer):
        return peer
    current = peer
    for entry in reversed([p.strip() for p in forwarded_for.split(",") if p.strip()]):
        if not trusted(current):
            break
        try:
            ipaddress.ip_address(entry)
        except ValueError:
            break
        current = entry
        if not trusted(current):
            break
    return current


def _secret_ok(name: str) -> bool:
    """Unset is fine (feature off); set-but-short is an operator error."""
    value = os.getenv(name, "")
    if value and len(value) < 16:
        raise ConfigError(f"{name} must be at least 16 characters if set.")
    return bool(value)


def validate_config() -> dict:
    """Validate every setting. Returns a value-free summary for readiness."""
    max_scans_per_hour()
    timeout_seconds()
    scan_deadline_seconds()
    code_scan_deadline_seconds()
    user_agent()
    enabled_docs = docs_enabled()
    trusted_proxy_networks()
    verify_enabled = _secret_ok("EVIDARA_VERIFY_SECRET")
    unlock_enabled = _secret_ok("EVIDARA_UNLOCK_SECRET")
    email = os.getenv("EVIDARA_BOOKING_EMAIL", "").strip()
    if email and not EMAIL_RE.fullmatch(email):
        raise ConfigError("EVIDARA_BOOKING_EMAIL must be a valid email address if set.")
    browser_args = os.getenv("EVIDARA_BROWSER_ARGS", "")
    if browser_args:
        try:
            shlex.split(browser_args)
        except ValueError:
            raise ConfigError("EVIDARA_BROWSER_ARGS could not be parsed.") from None
    return {"docs_enabled": enabled_docs, "verify_enabled": verify_enabled,
            "unlock_enabled": unlock_enabled, "booking_configured": bool(email)}
