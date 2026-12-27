"""Framework-aware guided-fix steps for deep-audit findings.

Deterministic templates (no AI model): each guided rule maps to a default
remediation, with stack-specific snippets where they materially differ.
Used by the fix pack to turn findings into exact, copy-paste fixes.
"""
from __future__ import annotations

# check_id -> {stack_key: steps}; stack_key matched as substring of the
# lowercased detected stack label; "default" always applies.
GUIDES: dict[str, dict[str, str]] = {
    "deep_missing_auth": {
        "default": "Add an authentication guard to the route registration (middleware/decorator), then verify unauthenticated requests get 401/403. Hiding UI buttons does not protect APIs.",
        "express": "Add auth middleware before the handler: `app.post('/api/x', requireAuth, async (req, res) => {...})` and check `req.user` ownership inside.",
        "next": "Protect the route handler/server action: verify the session server-side (e.g. `auth()` from your auth library) and return 401 before any DB work.",
        "django": "Add `@login_required` (or DRF `IsAuthenticated` permission) to the view/viewset and test with an anonymous client.",
        "flask": "Add `@login_required` (Flask-Login) or a token-check decorator that returns 401 before the handler body runs.",
        "fastapi": "Add a `Depends(get_current_user)` dependency to the route signature; FastAPI then rejects unauthenticated calls automatically.",
        "laravel": "Put the route in the `auth:sanctum` (or `auth`) middleware group in routes/api.php.",
    },
    "deep_jwt_localstorage": {
        "default": "Stop storing session tokens in localStorage/sessionStorage. Issue an httpOnly, Secure, SameSite cookie from the server and let the browser attach it automatically.",
        "express": "Set the token with `res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax' })` and read it in auth middleware instead of localStorage.",
        "next": "Use your auth library's cookie session (or set an httpOnly cookie in a route handler); never mirror the token into localStorage.",
    },
    "deep_sql_template": {
        "default": "Replace string interpolation in SQL with placeholders: pass values separately (parameterised query) so the database never parses them as SQL.",
        "express": "Use `db.query('SELECT ... WHERE id = $1', [id])` (pg) or `?` placeholders (mysql2) — never template literals.",
        "django": "Use ORM querysets or `cursor.execute('... WHERE id = %s', [id])` with params.",
        "flask": "Use SQLAlchemy bound parameters (`db.session.execute(text('... :id'), {'id': id})`) or ORM filters.",
        "fastapi": "Use SQLAlchemy bound parameters or ORM filters; never f-string SQL.",
        "laravel": "Use `DB::select('... WHERE id = ?', [$id])` or Eloquent query builder bindings.",
    },
    "deep_client_secret": {
        "default": "Rename the variable to a server-only name (drop NEXT_PUBLIC_/VITE_/REACT_APP_ prefix), read it only in server code, and rotate the exposed value — it is already public.",
        "next": "Move the value to a server-only env var (no NEXT_PUBLIC_ prefix) and access it in route handlers/server components only; rotate the key.",
    },
    "deep_no_rate_limit_auth": {
        "default": "Add rate limiting to login/signup/password-reset endpoints (e.g. max 5 attempts/minute/IP) and alert on repeated failures.",
        "express": "Add `express-rate-limit` on auth routes: `app.use('/api/auth', rateLimit({ windowMs: 60000, max: 5 }))`.",
        "django": "Add django-ratelimit (`@ratelimit('login', key='ip', rate='5/m')`) or throttle_nfs on auth views.",
        "flask": "Add Flask-Limiter (`@limiter.limit('5 per minute')`) on login/signup routes.",
        "fastapi": "Add slowapi limiter on auth endpoints (per-IP key) and return 429 with Retry-After.",
    },
    "deep_mass_assignment": {
        "default": "Allow-list the fields users may set (serializer/schema with explicit fields); never pass the raw request body into a model constructor or update call.",
        "django": "Use a DRF Serializer with explicit fields (read-only for id/owner/is_admin) instead of `Model(**request.data)`.",
        "laravel": "Define `$fillable` on the model with only user-settable fields (or use FormRequest validated data).",
        "express": "Pick fields explicitly: `const { name, email } = req.body;` then create with only those keys.",
    },
    "deep_n_plus_one": {
        "default": "Fetch related rows in bulk (JOIN / prefetch / IN-list) before the loop; never query per iteration.",
        "django": "Use `.prefetch_related(...)` / `.select_related(...)` on the queryset so relations load in a fixed number of queries.",
        "rails": "Use `.includes(:relation)` to eager-load associations (watch bullet gem warnings).",
        "laravel": "Eager-load with `Model::with('relation')->get()` instead of lazy-loading inside loops/views.",
    },
    "deep_open_redirect": {
        "default": "Redirect only to fixed internal paths. If an external target is required, validate the host against an allow-list first.",
    },
    "deep_ssrf_hint": {
        "default": "Allow-list destination hosts/schemes, resolve and block private/internal IPs, and set strict timeouts before fetching any user-influenced URL.",
    },
    "deep_insecure_cookie": {
        "default": "Set cookies with httpOnly, Secure (HTTPS only) and SameSite=Lax/Strict for session cookies.",
        "express": "`res.cookie('session', v, { httpOnly: true, secure: true, sameSite: 'lax' })`.",
        "django": "`response.set_cookie('session', v, httponly=True, secure=True, samesite='Lax')`.",
        "flask": "`response.set_cookie('session', v, httponly=True, secure=True, samesite='Lax')`.",
    },
    "deep_xss_dom": {
        "default": "Prefer textContent/createElement. When HTML is unavoidable, sanitise with DOMPurify (tagged templates) before insertion.",
        "react": "Render values as JSX text (`{value}`) — React escapes by default; avoid `dangerouslySetInnerHTML` or sanitise with DOMPurify first.",
        "next": "Render values as JSX text; avoid `dangerouslySetInnerHTML`, or sanitise server-side with DOMPurify before rendering.",
    },
    "deep_weak_hash_password": {
        "default": "Replace MD5/SHA1 password hashing with bcrypt/argon2/scrypt via your framework's password hasher (includes per-user salt).",
        "django": "Use `django.contrib.auth.hashers.make_password()` (PBKDF2/argon2) — never hashlib directly for passwords.",
        "laravel": "Use `Hash::make($password)` (bcrypt) from the framework hasher.",
        "express": "Hash with bcrypt (`bcrypt.hash(password, 12)`) or argon2; store only the hash.",
    },
    "deep_sensitive_log": {
        "default": "Remove secret values from log statements. Log user/record IDs and a correlation id instead.",
    },
    "deep_error_leak": {
        "default": "Log full errors server-side with a correlation id; return clients a generic message (no stack traces or raw exception text).",
    },
    "deep_unbounded_list": {
        "default": "Paginate or cap the result set (limit/offset or cursor), and add indexes for hot filter columns.",
        "django": "Slice querysets (`qs[:100]`) or use DRF pagination classes with a maximum page size.",
        "laravel": "Use `->paginate(15)` or `->limit(100)` instead of `->get()` on unbounded sets.",
    },
    "deep_cors_credentials_wildcard": {
        "default": "Replace the wildcard origin with an explicit list of trusted origins; enable credentials only for those exact origins.",
        "express": "`app.use(cors({ origin: ['https://app.example.com'], credentials: true }))` — list concrete origins, never '*'.",
        "django": "Set `CORS_ALLOWED_ORIGINS` to concrete origins and `CORS_ALLOW_CREDENTIALS = True` only for them.",
        "laravel": "Set `supports_credentials` with explicit `allowed_origins` in config/cors.php.",
    },
    "deep_blocking_call": {
        "default": "Move blocking work out of the request path: background job/async task, or use the non-blocking equivalent API.",
    },
    "deep_math_random_token": {
        "default": "Generate tokens with a CSPRNG: `crypto.randomUUID()` / `crypto.randomBytes()` (Node), `secrets.token_urlsafe()` (Python).",
    },
}


def guide_for(check_id: str, stack: str) -> str | None:
    """Framework-aware steps for a check_id, or None when no guide exists."""
    guides = GUIDES.get(check_id)
    if not guides:
        return None
    label = (stack or "").lower()
    for key, steps in guides.items():
        if key != "default" and key in label:
            return steps
    return guides.get("default")
