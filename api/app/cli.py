"""Operator CLI.

    python -m app.cli provision-app-role     # run as the database owner (compose `migrate`)

Account creation and demo seeding arrive in M1. Secrets are read from the environment and
never accepted as command-line arguments, which would leak into shell history and process
listings.
"""

from __future__ import annotations

import argparse
import os
import sys

from app.config import load_settings
from app.db import Database
from app.db_roles import RoleConfigError, provision_app_role


def provision_app_role_cmd(database: Database) -> int:
    role = os.environ.get("CLOUDSCOPE_APP_DB_USER", "cloudscope_app")
    password = os.environ.get("CLOUDSCOPE_APP_DB_PASSWORD", "")
    try:
        provision_app_role(database.engine, role, password)
    except RoleConfigError as exc:
        print(f"Could not provision runtime role: {exc}", file=sys.stderr)
        return 1
    print(f"Runtime database role '{role}' provisioned (least privilege).")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "provision-app-role",
        help="create/update the least-privilege runtime DB role (run as the DB owner)",
    )
    parser.parse_args(argv)

    database = Database(load_settings())
    try:
        return provision_app_role_cmd(database)
    finally:
        database.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
