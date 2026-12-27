"""Operator entrypoint: ``python -m evidara serve`` / ``evidara serve``.

Safe defaults for a bearer-link service: bound to loopback unless told
otherwise and access logging off (request paths contain report UUIDs).
Put a TLS reverse proxy in front for anything beyond local evaluation.
"""

from __future__ import annotations

import argparse


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="evidara", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="Run the Evidara web app")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    serve.add_argument("--reload", action="store_true", help="Development auto-reload (never on untrusted networks)")
    args = parser.parse_args(argv)
    if args.command == "serve":
        import uvicorn

        from .main import app

        print(f"Evidara listening on http://{args.host}:{args.port} (access log off)")
        uvicorn.run(app, host=args.host, port=args.port, access_log=False, reload=args.reload)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
