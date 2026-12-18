"""Command line interface: setup, sample data, triage, reports and serving."""

from __future__ import annotations

import argparse
import json
import secrets
import string
import sys
import zipfile
from datetime import date
from pathlib import Path

from sqlalchemy import select

from app import __version__
from app.config import ConfigError, load_config
from app.db import init_db, make_engine, make_session_factory
from app.models import Case, Client, Event, Report, User
from app.security import InvalidUsername, WeakPassword, hash_password, normalise_username
from app.timeutil import local_today

EXCLUDE_DIRS = {".venv", ".mlai", ".git", "__pycache__", "dist", "logs", "node_modules", ".pytest_cache", "Playwright"}
EXCLUDE_FILES = {"config.yaml", ".env", "The quality bar.txt"}
EXCLUDE_PATTERNS = ("soc.db", "soc.db-wal", "soc.db-shm")


def _settings(path: str | None):
    try:
        return load_config(path, require_file=bool(path))
    except ConfigError:
        raise SystemExit(
            "No config.yaml found. Run 'python -m app.cli init' first, or pass --config."
        )


def _engine_factory(settings):
    engine = make_engine(settings.config.database.url)
    init_db(engine)
    return make_session_factory(engine)


def _random_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#%^&*()-_=+"
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if any(c.islower() for c in value) and any(c.isupper() for c in value) and any(c.isdigit() for c in value):
            return value


def cmd_init(args: argparse.Namespace) -> int:
    root = Path.cwd()
    config_path = Path(args.config or "config.yaml")
    if not config_path.exists():
        example = root / "config.example.yaml"
        if not example.exists():
            raise SystemExit("config.example.yaml is missing; cannot create config.yaml.")
        config_path.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
        print(f"Created {config_path} from config.example.yaml")
    settings = load_config(config_path if config_path.exists() else None)
    for directory in (
        settings.config.reports.dir,
        settings.config.rules.dir,
        root / "logs",
    ):
        Path(directory).mkdir(parents=True, exist_ok=True)
    factory = _engine_factory(settings)
    from app.services.reputation import ensure_reputation_seeded

    with factory() as db:
        ensure_reputation_seeded(db, root / "data" / "ip_reputation.csv")
        db.commit()

    if args.admin and not args.no_admin:
        username = normalise_username(args.admin)
        password = args.password or _random_password()
        with factory() as db:
            existing = db.scalar(select(User).where(User.username == username))
            if existing:
                if not args.reset:
                    print(f"User {username} already exists; pass --reset to set a new password.")
                    return 0
                existing.password_hash = hash_password(password)
                existing.role = "admin"
                existing.is_active = True
                db.commit()
            else:
                db.add(
                    User(
                        username=username,
                        display_name=username,
                        role="admin",
                        password_hash=hash_password(password),
                    )
                )
                db.commit()
        print(f"Administrator ready: {username}")
        print(f"Password: {password}")
        print("Store this password now; it is not shown again.")

    print(f"Workspace ready: {settings.root}")
    print(f"Database: {settings.config.database.url}")
    print("Next: python -m app.cli load-sample   then   python -m app.cli serve")
    return 0


def cmd_create_user(args: argparse.Namespace) -> int:
    settings = _settings(args.config)
    factory = _engine_factory(settings)
    try:
        username = normalise_username(args.username)
        password = args.password or _random_password()
        password_hash = hash_password(password)
    except (InvalidUsername, WeakPassword) as exc:
        raise SystemExit(str(exc))
    with factory() as db:
        existing = db.scalar(select(User).where(User.username == username))
        if existing:
            raise SystemExit(f"User {username} already exists.")
        db.add(
            User(
                username=username,
                display_name=args.display_name or username,
                role=args.role,
                password_hash=password_hash,
            )
        )
        db.commit()
    print(f"Created {args.role} {username}")
    if not args.password:
        print(f"Password: {password}")
    return 0


def cmd_reset_password(args: argparse.Namespace) -> int:
    settings = _settings(args.config)
    factory = _engine_factory(settings)
    password = args.password or _random_password()
    try:
        password_hash = hash_password(password)
    except WeakPassword as exc:
        raise SystemExit(str(exc))
    with factory() as db:
        user = db.scalar(select(User).where(User.username == normalise_username(args.username)))
        if user is None:
            raise SystemExit(f"No user named {args.username}.")
        user.password_hash = password_hash
        db.commit()
    print(f"Password reset for {args.username}")
    if not args.password:
        print(f"Password: {password}")
    return 0


def cmd_generate_sample(args: argparse.Namespace) -> int:
    from app.generator import generate_sample

    settings = _settings(args.config)
    out = Path(args.out or (settings.root / "data" / "sample"))
    manifest = generate_sample(out, seed=args.seed, total_events=args.events, days=args.days, tz=settings.tz)
    print(json.dumps(manifest, indent=2)[:2000])
    print(f"\nSample written to {out}")
    return 0


def cmd_load_sample(args: argparse.Namespace) -> int:
    from app.services.sample import SampleError, load_sample

    settings = _settings(args.config)
    factory = _engine_factory(settings)
    try:
        result = load_sample(settings, factory, actor="cli")
    except SampleError as exc:
        raise SystemExit(str(exc))
    print(f"Events new: {result['events_new']}  Detections: {len(result['alert_ids'])}")
    if result["errors"]:
        print("Errors:")
        for error in result["errors"]:
            print("  ", error)
        return 1
    if args.triage:
        _triage_cases(settings, factory, mode=args.mode, only_untriaged=True)
    return 0


def _triage_cases(settings, factory, mode: str = "auto", only_untriaged: bool = True) -> int:
    from app.services.triage import TriageError, triage_case

    with factory() as db:
        stmt = select(Case).where(Case.status == "open").order_by(Case.id)
        if only_untriaged:
            stmt = stmt.where(Case.triage_state != "triaged")
        cases = list(db.scalars(stmt))
    if not cases:
        print("No cases need triage.")
        return 0
    failures = 0
    for case in cases:
        try:
            outcome = triage_case(settings, factory, case.id, mode=mode)
        except TriageError as exc:
            print(f"{case.ref}: {exc}")
            failures += 1
            continue
        verdict = outcome.verdict or "none"
        confidence = "" if outcome.confidence is None else f" {outcome.confidence:.0%}"
        print(f"{case.ref}: {outcome.triage_state} {verdict}{confidence} ({outcome.mode})")
    return 1 if failures else 0


def cmd_triage(args: argparse.Namespace) -> int:
    settings = _settings(args.config)
    factory = _engine_factory(settings)
    if args.case:
        from app.services.triage import TriageError, triage_case

        with factory() as db:
            case = db.scalar(select(Case).where(Case.ref == args.case))
            if case is None:
                raise SystemExit(f"No case with ref {args.case}.")
            case_id = case.id
        try:
            outcome = triage_case(settings, factory, case_id, mode=args.mode)
        except TriageError as exc:
            raise SystemExit(str(exc))
        print(f"{args.case}: {outcome.triage_state} {outcome.verdict} ({outcome.mode})")
        return 0
    return _triage_cases(settings, factory, mode=args.mode, only_untriaged=not args.all)


def cmd_report(args: argparse.Namespace) -> int:
    from app.services.reporting import generate_for_day

    settings = _settings(args.config)
    factory = _engine_factory(settings)
    day = date.fromisoformat(args.day) if args.day else local_today(settings.tz)
    with factory() as db:
        client = None
        if args.client and args.client != "all":
            client = db.scalar(select(Client).where(Client.slug == args.client))
            if client is None:
                raise SystemExit(f"No client with slug {args.client}.")
        results = generate_for_day(db, settings, day=day, client=client, generated_by="cli")
    for client_row, report, error in results:
        if report:
            print(f"{client_row.slug}: {report.path}")
        else:
            print(f"{client_row.slug}: failed: {error}")
    return 0 if all(report for _, report, _ in results) else 1


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from app.main import create_app

    settings = _settings(args.config)
    app = create_app(settings)
    host = args.host or settings.config.app.host
    port = args.port or settings.config.app.port
    print(f"Serving {settings.config.app.name} v{__version__} on http://{host}:{port}")
    uvicorn.run(app, host=host, port=port, log_level=settings.config.app.log_level.lower())
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    settings = _settings(args.config)
    factory = _engine_factory(settings)
    with factory() as db:
        from sqlalchemy import func

        counts = {
            "clients": db.scalar(select(func.count(Client.id))),
            "events": db.scalar(select(func.count(Event.id))),
            "cases": db.scalar(select(func.count(Case.id))),
            "open_cases": db.scalar(select(func.count(Case.id)).where(Case.status == "open")),
            "users": db.scalar(select(func.count(User.id))),
            "reports": db.scalar(select(func.count(Report.id))),
        }
    print(json.dumps(counts, indent=2))
    return 0


def cmd_build_release(args: argparse.Namespace) -> int:
    settings = _settings(args.config)
    dist = Path("dist")
    dist.mkdir(exist_ok=True)
    target = dist / f"cehpoint-soc-{__version__}.zip"
    root = settings.root

    def include(path: Path) -> bool:
        rel = path.relative_to(root)
        if any(part in EXCLUDE_DIRS for part in rel.parts):
            return False
        if rel.name in EXCLUDE_FILES or rel.name.startswith(EXCLUDE_PATTERNS):
            return False
        if rel.parts and rel.parts[0] == "reports":
            return False
        if rel.suffix == ".pyc":
            return False
        return True

    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(root.rglob("*")):
            if path.is_file() and include(path):
                archive.write(path, Path("cehpoint-soc") / path.relative_to(root))
    print(f"Wrote {target} ({target.stat().st_size / 1024:.0f} KB)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description="CehPoint SOC triage console")
    parser.add_argument("--config", help="Path to config.yaml", default=None)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="Create config.yaml, the database and an admin user")
    p.add_argument("--admin", help="Admin username to create", default="admin")
    p.add_argument("--password", help="Admin password (otherwise a random one is printed)")
    p.add_argument("--reset", action="store_true", help="Reset the admin password if the user exists")
    p.add_argument("--no-admin", action="store_true", help="Only prepare the database and folders")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("create-user", help="Add an analyst or admin")
    p.add_argument("--username", required=True)
    p.add_argument("--password")
    p.add_argument("--display-name")
    p.add_argument("--role", choices=["analyst", "admin"], default="analyst")
    p.set_defaults(func=cmd_create_user)

    p = sub.add_parser("reset-password", help="Set a new password for a user")
    p.add_argument("--username", required=True)
    p.add_argument("--password")
    p.set_defaults(func=cmd_reset_password)

    p = sub.add_parser("generate-sample", help="Regenerate the bundled sample events")
    p.add_argument("--out")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--events", type=int, default=20000)
    p.add_argument("--days", type=int, default=3)
    p.set_defaults(func=cmd_generate_sample)

    p = sub.add_parser("load-sample", help="Load the bundled sample bundle into the database")
    p.add_argument("--triage", action="store_true", help="Triage the new cases afterwards")
    p.add_argument("--mode", choices=["auto", "fallback"], default="fallback")
    p.set_defaults(func=cmd_load_sample)

    p = sub.add_parser("triage", help="Run the agent on cases")
    p.add_argument("--case", help="Case ref, e.g. INC-001")
    p.add_argument("--all", action="store_true", help="Re-triage cases that already have a verdict")
    p.add_argument("--mode", choices=["auto", "fallback"], default="auto")
    p.set_defaults(func=cmd_triage)

    p = sub.add_parser("report", help="Generate a daily client report")
    p.add_argument("--day", help="YYYY-MM-DD (default: today)")
    p.add_argument("--client", default="all", help="Client slug or 'all'")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("status", help="Print record counts")
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("serve", help="Run the web console")
    p.add_argument("--host")
    p.add_argument("--port", type=int)
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("build-release", help="Write dist/cehpoint-soc-<version>.zip")
    p.set_defaults(func=cmd_build_release)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
