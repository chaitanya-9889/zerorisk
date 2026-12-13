"""Shared enum types and SQLAlchemy column helper for domain-restricted fields."""

from enum import Enum as PyEnum

from sqlalchemy import Enum as SAEnum


class UserRole(str, PyEnum):
    """Role-based access control levels."""

    USER = "User"
    ANALYST = "Analyst"
    ADMIN = "Admin"


class ReportChannel(str, PyEnum):
    """Supported submission channels for scam analysis."""

    URL = "url"
    SMS = "sms"
    EMAIL = "email"
    IMAGE = "image"


class ReportStatus(str, PyEnum):
    """Strict 5-state lifecycle for submitted reports."""

    SUBMITTED = "Submitted"
    AUTO_SCORED = "Auto-scored"
    UNDER_REVIEW = "Under Review"
    CONFIRMED = "Confirmed"
    FALSE_POSITIVE = "False Positive"


def str_enum_type(enum_cls: type[PyEnum], length: int = 32) -> SAEnum:
    """Create a portable VARCHAR + CHECK constraint SQLAlchemy Enum type."""
    return SAEnum(
        enum_cls,
        native_enum=False,
        values_callable=lambda cls: [member.value for member in cls],
        length=length,
        validate_strings=True,
    )
