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
    backup = sub.add_parser("backup", help="Write a consistent SQLite backup snapshot")
    backup.add_argument("--output", required=True, help="Destination file (must not already exist)")
    args = parser.parse_args(argv)
    if args.command == "backup":
        from . import storage

        try:
            destination = storage.backup_report(args.output)
        except (FileExistsError, OSError) as exc:
            print(f"Backup failed ({type(exc).__name__}). Choose a new destination path.")
            return 1
        print(f"Backup written to {destination} ({destination.stat().st_size} bytes)")
        return 0
    if args.command == "serve":
        import uvicorn

        from .main import app

        print(f"Evidara listening on http://{args.host}:{args.port} (access log off)")
        uvicorn.run(app, host=args.host, port=args.port, access_log=False, reload=args.reload)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
