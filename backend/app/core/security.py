"""Password hashing, JWT issuance/verification, and FastAPI RBAC dependencies."""

from __future__ import annotations

import os
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from dotenv import load_dotenv
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from ..database import ENV_PATH, get_db
from ..models import User, UserRole

load_dotenv(dotenv_path=ENV_PATH)

_PYTEST_ONLY_SECRET = "zerorisk-pytest-only-signing-key-do-not-use-in-prod"
_INVALID_JWT_PLACEHOLDERS: frozenset[str] = frozenset(
    {"dev-secret", "changeme", "change-me", "your-secret-key", "secret"}
)
JWT_ALGORITHM = "HS256"
try:
    ACCESS_TOKEN_EXPIRE_MINUTES = max(5, min(60 * 24, int(os.getenv("JWT_EXPIRE_MINUTES", "720"))))
except ValueError:
    ACCESS_TOKEN_EXPIRE_MINUTES = 720

_bearer_scheme = HTTPBearer(auto_error=False)


def _is_weak_or_placeholder_secret(secret: str) -> bool:
    if not secret or len(secret) < 16:
        return True
    lowered = secret.lower()
    return lowered.startswith("replace-with-") or lowered in _INVALID_JWT_PLACEHOLDERS


def get_jwt_secret() -> str:
    """Return a validated JWT signing secret, failing closed outside explicit pytest runs."""
    secret = os.getenv("JWT_SECRET_KEY", "").strip()
    if not _is_weak_or_placeholder_secret(secret):
        return secret

    if not secret and (
        "PYTEST_CURRENT_TEST" in os.environ or os.getenv("ZERORISK_TESTING") == "1"
    ):
        return _PYTEST_ONLY_SECRET

    raise RuntimeError(
        "JWT_SECRET_KEY environment variable must be set to a strong secret before starting ZeroRisk."
    )


def validate_runtime_secrets() -> None:
    """Fail-closed startup check ensuring required production secrets are configured."""
    get_jwt_secret()


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using bcrypt."""
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt())
    return hashed.decode("utf-8")


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            password_hash.encode("utf-8"),
        )
    except ValueError:
        return False


def create_access_token(
    user: User,
    expires_delta: timedelta | None = None,
) -> str:
    """Create a signed HS256 JWT containing sub, email, role, and exp claims."""
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "role": user.role.value,
        "exp": expire,
    }
    return jwt.encode(payload, get_jwt_secret(), algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, object]:
    """Decode and validate an HS256 JWT token."""
    try:
        return jwt.decode(token, get_jwt_secret(), algorithms=[JWT_ALGORITHM])
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Resolve and return the authenticated User from a Bearer JWT, or raise 401."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = decode_access_token(credentials.credentials)
    sub = payload.get("sub")
    try:
        user_id = int(str(sub))
    except (TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token subject",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user no longer exists",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_roles(*allowed_roles: UserRole | str) -> Callable[[User], User]:
    """Return a FastAPI dependency enforcing that the current user holds an allowed role."""
    normalized = {
        role.value if isinstance(role, UserRole) else str(role)
        for role in allowed_roles
    }

    def _role_guard(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role.value not in normalized:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to access this resource",
            )
        return current_user

    return _role_guard
