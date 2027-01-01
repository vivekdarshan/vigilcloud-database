"""A private PostgreSQL for local development, on 127.0.0.1:5434 only.

    uv run python scripts/local_db.py setup     first time: create, start, migrate, seed
    uv run python scripts/local_db.py start     after a reboot
    uv run python scripts/local_db.py stop
    uv run python scripts/local_db.py status
    uv run python scripts/local_db.py migrate   after adding a migration or changing seeds
    uv run python scripts/local_db.py backup    writes .local/backups/<time>.dump
    uv run python scripts/local_db.py restore <file> <new database>

The PostgreSQL binaries come from the pixeltable-pgserver package. To use your
own (they need pgvector), set PG_BIN to their bin folder.
"""

import argparse
import os
import re
import secrets
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from alembic import command
from alembic.config import Config

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from seed import seed  # noqa: E402

API = ROOT.parent / "vigilcloud-api"
LOCAL = ROOT / ".local"
DATA = LOCAL / "data"
LOG = LOCAL / "postgres.log"
HOST, PORT, DATABASE = "127.0.0.1", 5434, "cspm_db"


def binary(name: str) -> str:
    folder = os.environ.get("PG_BIN")
    if not folder:
        import pixeltable_pgserver

        folder = str(Path(pixeltable_pgserver.__file__).parent / "pginstall" / "bin")
    return str(Path(folder) / (f"{name}.exe" if os.name == "nt" else name))


def env_value(name: str) -> str:
    path = ROOT / ".env"
    if not path.exists():
        raise SystemExit("There is no local database yet. Run: local_db.py setup")
    for line in path.read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition("=")
        if key == name:
            return value
    raise SystemExit(f"{name} is missing from {path}.")


def psql(password: str, database: str, sql: str) -> None:
    # Secrets go through stdin, so they never appear in the process list
    subprocess.run(
        [binary("psql"), "-q", "-X", "-v", "ON_ERROR_STOP=1", "-h", HOST, "-p", str(PORT),
         "-U", "postgres", "-d", database],
        input=sql, text=True, encoding="utf-8", check=True,
        env={**os.environ, "PGPASSWORD": password},
    )  # fmt: skip


def is_running() -> bool:
    ready = subprocess.run([binary("pg_isready"), "-q", "-h", HOST, "-p", str(PORT)], check=False)
    return ready.returncode == 0


def start() -> None:
    if not DATA.exists():
        raise SystemExit("There is no local database yet. Run: local_db.py setup")
    if not is_running():
        # No socket file: Linux packages put it in a folder that only root can write to
        # Without its own handles, the server would hold this console open
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        subprocess.Popen(
            [binary("pg_ctl"), "start", "-D", str(DATA), "-l", str(LOG),
             "-o", f"-p {PORT} -c listen_addresses={HOST} -c unix_socket_directories="],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=flags,
        )  # fmt: skip
        for _ in range(60):
            if is_running():
                break
            time.sleep(0.5)
        else:
            raise SystemExit(f"PostgreSQL did not start. See {LOG}.")
    print(f"Running on {HOST}:{PORT}.")


def stop() -> None:
    subprocess.run([binary("pg_ctl"), "stop", "-D", str(DATA), "-m", "fast"], check=True)


def migrate() -> None:
    url = env_value("MIGRATION_DATABASE_URL")
    config = Config(str(ROOT / "alembic.ini"))
    config.attributes["url"] = url
    command.upgrade(config, "head")
    seed(url)
    print("Migrations and seed data are up to date.")


def write_env(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    path.chmod(0o600)


def setup() -> None:
    for path in (DATA, ROOT / ".env", API / ".env", API / ".env.test"):
        if path.exists():
            raise SystemExit(f"{path} already exists. Use start and migrate, or remove it first.")
    admin, owner, app, worker = (secrets.token_hex(24) for _ in range(4))
    LOCAL.mkdir(exist_ok=True)
    password_file = LOCAL / "pw.tmp"
    write_env(password_file, [admin])
    try:
        subprocess.run(
            [binary("initdb"), "-D", str(DATA), "-U", "postgres", "-E", "UTF8", "--locale=C",
             "--auth=scram-sha-256", f"--pwfile={password_file}"],
            check=True, stdout=subprocess.DEVNULL,
        )  # fmt: skip
    finally:
        password_file.unlink()

    def url(user: str, password: str, database: str) -> str:
        return f"postgresql+psycopg://{user}:{password}@{HOST}:{PORT}/{database}"

    write_env(
        ROOT / ".env",
        [
            f"MIGRATION_DATABASE_URL={url('cspm_owner', owner, DATABASE)}",
            "# Local administrator, for backups and restores only",
            f"ADMIN_PASSWORD={admin}",
        ],
    )
    write_env(
        API / ".env",
        [
            "# Local development settings. See .env.example for every option.",
            "ENVIRONMENT=development",
            f"API_DATABASE_URL={url('cspm_app', app, DATABASE)}",
            f"WORKER_DATABASE_URL={url('cspm_worker', worker, DATABASE)}",
            f"JWT_SECRET={secrets.token_hex(48)}",
            "# The AWS account the platform scans from. Required to connect accounts.",
            "AWS_PRINCIPAL_ACCOUNT_ID=",
        ],
    )
    # Tests use their own database, never the development one
    write_env(
        API / ".env.test",
        [
            f"TEST_ADMIN_DATABASE_URL={url('postgres', admin, 'postgres')}",
            f"TEST_OWNER_DATABASE_URL={url('cspm_owner', owner, 'cspm_test')}",
            f"TEST_API_DATABASE_URL={url('cspm_app', app, 'cspm_test')}",
            f"TEST_WORKER_DATABASE_URL={url('cspm_worker', worker, 'cspm_test')}",
        ],
    )

    start()
    variables = (
        f"\\set db {DATABASE}\n\\set owner_pw {owner}\n\\set app_pw {app}\n"
        f"\\set worker_pw {worker}\n"
    )
    bootstrap = ROOT / "bootstrap"
    psql(admin, "postgres", variables + (bootstrap / "roles.sql").read_text(encoding="utf-8"))
    psql(admin, DATABASE, (bootstrap / "database.sql").read_text(encoding="utf-8"))
    migrate()


def backup() -> None:
    # As the administrator: FORCE row-level security hides rows from the owner,
    # so a dump by cspm_owner would fail
    target = LOCAL / "backups" / f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}.dump"
    target.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [binary("pg_dump"), "-Fc", "-h", HOST, "-p", str(PORT), "-U", "postgres",
         "-f", str(target), DATABASE],
        check=True, env={**os.environ, "PGPASSWORD": env_value("ADMIN_PASSWORD")},
    )  # fmt: skip
    print(f"Wrote {target}")


def restore(file: str, database: str) -> None:
    """Into a new database only, so a restore can never overwrite live data."""
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,62}", database) or database == DATABASE:
        raise SystemExit("Give the name of a new database: lowercase letters, digits and _.")
    password = env_value("ADMIN_PASSWORD")
    psql(password, "postgres", f'CREATE DATABASE "{database}" OWNER cspm_owner;')
    psql(password, "postgres", f'REVOKE ALL ON DATABASE "{database}" FROM PUBLIC;')
    # A dump doesn't hold the database's own permissions
    psql(
        password,
        "postgres",
        f'GRANT CONNECT ON DATABASE "{database}" TO cspm_app, cspm_worker;',
    )
    subprocess.run(
        [binary("pg_restore"), "--exit-on-error", "-h", HOST, "-p", str(PORT), "-U", "postgres",
         "-d", database, file],
        check=True, env={**os.environ, "PGPASSWORD": password},
    )  # fmt: skip
    print(f"Restored into {database}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Local PostgreSQL for development")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("setup", "start", "stop", "status", "migrate", "backup"):
        commands.add_parser(name)
    restore_parser = commands.add_parser("restore")
    restore_parser.add_argument("file")
    restore_parser.add_argument("database")
    args = parser.parse_args()
    if args.command == "restore":
        restore(args.file, args.database)
    elif args.command == "status":
        print("Running." if is_running() else "Stopped.")
    else:
        {"setup": setup, "start": start, "stop": stop, "migrate": migrate, "backup": backup}[
            args.command
        ]()
