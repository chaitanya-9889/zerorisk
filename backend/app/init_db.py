"""Database initialization helper to create all core ZeroRisk tables."""

from sqlalchemy import inspect, text

from .database import Base, engine
from .models import Report, ReportChannel, ReviewLog, RiskFeature, User, WhoisData  # noqa: F401


def _sync_report_channel_constraint() -> None:
    """Update an existing reports.channel CHECK constraint if 'image' is not yet allowed."""
    inspector = inspect(engine)
    if not inspector.has_table("reports"):
        return

    allowed_values = ", ".join(f"'{member.value}'" for member in ReportChannel)
    for check in inspector.get_check_constraints("reports"):
        name = check.get("name")
        sqltext = (check.get("sqltext") or "").lower()
        if not name or "channel" not in sqltext or "'image'" in sqltext:
            continue

        quoted_name = engine.dialect.identifier_preparer.quote(name)
        with engine.begin() as conn:
            if engine.dialect.name == "postgresql":
                conn.execute(text(f"ALTER TABLE reports DROP CONSTRAINT IF EXISTS {quoted_name}"))
                conn.execute(
                    text(
                        f"ALTER TABLE reports ADD CONSTRAINT ck_reports_channel "
                        f"CHECK (channel IN ({allowed_values}))"
                    )
                )


def init_db() -> None:
    """Create all ORM tables in the configured database and sync channel constraints."""
    Base.metadata.create_all(bind=engine)
    _sync_report_channel_constraint()


if __name__ == "__main__":
    init_db()
    print("Database tables initialized successfully.")
