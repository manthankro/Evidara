"""GitHub App integration: turn a verified fix pack into a pull request.

Enabled only when EVIDARA_GITHUB_APP_ID and EVIDARA_GITHUB_APP_PRIVATE_KEY
are configured. Signs a short-lived JWT (RS256), exchanges it for an
installation token, creates a fix branch, commits each changed file via
the Contents API, and opens a PR for human review. Nothing is ever pushed
to the default branch, and no token is logged or returned.
"""
from __future__ import annotations

import base64
import os
import time

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

API = "https://api.github.com"


class GitHubAppError(RuntimeError):
    """Raised for any GitHub API failure (message is safe to surface)."""


def config_from_env() -> tuple[str, str] | None:
    """(app_id, private_key_pem) when GitHub App fix PRs are configured."""
    app_id = os.getenv("EVIDARA_GITHUB_APP_ID", "").strip()
    key = os.getenv("EVIDARA_GITHUB_APP_PRIVATE_KEY", "")
    if not app_id or not key.strip():
        return None
    return app_id, key.replace("\\n", "\n")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def mint_jwt(app_id: str, private_key_pem: str, now: int | None = None) -> str:
    """Mint a GitHub App JWT (RS256, 9-minute expiry with clock-skew room)."""
    import json as _json

    issued = int(time.time()) if now is None else now
    header = _b64url(_json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url(_json.dumps(
        {"iat": issued - 60, "exp": issued + 540, "iss": str(app_id)}, separators=(",", ":")).encode())
    signing_input = f"{header}.{payload}".encode("ascii")
    from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

    try:
        key = serialization.load_pem_private_key(private_key_pem.encode(), password=None)
        if not isinstance(key, RSAPrivateKey):
            raise TypeError("GitHub App keys are RSA.")
    except Exception as exc:  # config error, never leak key material
        raise GitHubAppError("GitHub App private key is invalid.") from exc
    signature = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{header}.{payload}.{_b64url(signature)}"


def _call(method: str, path: str, token: str, payload: dict | None = None) -> dict:
    """One GitHub API call; returns parsed JSON ({} for empty bodies)."""
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "Evidara-FixPR"}
    with httpx.Client(timeout=30, headers=headers, trust_env=False) as client:
        response = client.request(method, API + path, json=payload)
    if response.status_code >= 400:
        raise GitHubAppError(f"GitHub API {method} {path} failed with {response.status_code}.")
    if not response.content:
        return {}
    try:
        data = response.json()
    except ValueError as exc:
        raise GitHubAppError("GitHub API returned an unreadable response.") from exc
    return data if isinstance(data, dict) else {"data": data}


def _installation_token(app_id: str, pem: str, installation_id: str) -> str:
    jwt_token = mint_jwt(app_id, pem)
    data = _call("POST", f"/app/installations/{installation_id}/access_tokens", jwt_token, {})
    token = data.get("token")
    if not isinstance(token, str) or not token:
        raise GitHubAppError("GitHub installation token was not issued.")
    return token


def create_fix_pr(owner: str, repo: str, installation_id: str, files: dict[str, str],
                  branch: str, title: str, body: str) -> str:
    """Create a branch with the fixed files committed and open a PR.

    Returns the PR html_url. Raises GitHubAppError on any failure; callers
    surface only the generic message.
    """
    config = config_from_env()
    if config is None:
        raise GitHubAppError("GitHub App fix PRs are not configured on this server.")
    app_id, pem = config
    token = _installation_token(app_id, pem, installation_id)
    repo_path = f"/repos/{owner}/{repo}"
    info = _call("GET", repo_path, token)
    default_branch = info.get("default_branch") or "main"
    ref = _call("GET", f"{repo_path}/git/ref/heads/{default_branch}", token)
    base_sha = ((ref.get("object") or {}).get("sha") if isinstance(ref, dict) else None)
    if not isinstance(base_sha, str) or not base_sha:
        raise GitHubAppError("Could not resolve the repository default branch.")
    _call("POST", f"{repo_path}/git/refs", token,
          {"ref": f"refs/heads/{branch}", "sha": base_sha})
    for rel_path in sorted(files):
        content_b64 = base64.b64encode(files[rel_path].encode("utf-8")).decode("ascii")
        payload: dict = {"message": f"Evidara fix: {rel_path}", "content": content_b64, "branch": branch}
        try:
            existing = _call("GET", f"{repo_path}/contents/{rel_path}?ref={branch}", token)
            if isinstance(existing.get("sha"), str):
                payload["sha"] = existing["sha"]
        except GitHubAppError:
            pass  # new file: no sha needed
        _call("PUT", f"{repo_path}/contents/{rel_path}", token, payload)
    pr = _call("POST", f"{repo_path}/pulls", token,
               {"title": title, "body": body, "head": branch, "base": default_branch})
    url = pr.get("html_url")
    if not isinstance(url, str) or not url.startswith("https://github.com/"):
        raise GitHubAppError("Pull request was not created.")
    return url
