"""Local CLI utility to promote or demote a ZeroRisk user's role safely."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

BACKEND_DIR = str(Path(__file__).resolve().parents[1])
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from sqlalchemy import select  # noqa: E402

from app.database import SessionLocal  # noqa: E402
from app.models import User, UserRole  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Set a ZeroRisk user's RBAC role.")
    parser.add_argument("--email", required=True, help="Account email address.")
    parser.add_argument(
        "--role",
        required=True,
        choices=[r.value for r in UserRole],
        help="Target role (User, Analyst, or Admin).",
    )
    args = parser.parse_args()

    normalized_email = args.email.strip().lower()
    target_role = UserRole(args.role)

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == normalized_email))
        if user is None:
            print(f"Error: user '{normalized_email}' not found.", file=sys.stderr)
            return 1
        previous_role = user.role.value
        user.role = target_role
        db.commit()
        print(f"Updated '{normalized_email}' role: {previous_role} -> {target_role.value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
