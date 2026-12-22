"""ZeroRisk FastAPI application entrypoint, CORS configuration, and router registry."""

import os
import sys
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

REPO_ROOT = str(Path(__file__).resolve().parents[2])
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from ml.predictor import warm_up_models  # noqa: E402

from .core.security import validate_runtime_secrets  # noqa: E402
from .database import get_db  # noqa: E402
from .init_db import init_db  # noqa: E402
from .routers import admin, analyst, auth, reports, whois  # noqa: E402

DEFAULT_CORS_ORIGINS: tuple[str, ...] = (
    "http://localhost:5173",
    "http://127.0.0.1:5173",
)


def _get_allowed_cors_origins() -> list[str]:
    """Merge local Vite defaults with CORS_ORIGINS URLs and exact ALLOWED_EXTENSION_IDS."""
    origins: list[str] = list(DEFAULT_CORS_ORIGINS)
    raw_origins = os.getenv("CORS_ORIGINS", "")
    for entry in raw_origins.split(","):
        cleaned = entry.strip().rstrip("/")
        if cleaned and cleaned not in origins:
            origins.append(cleaned)

    raw_ext_ids = os.getenv("ALLOWED_EXTENSION_IDS", "")
    for ext_id in raw_ext_ids.split(","):
        cleaned_id = ext_id.strip().lower()
        if cleaned_id and cleaned_id.isalnum():
            ext_origin = f"chrome-extension://{cleaned_id}"
            if ext_origin not in origins:
                origins.append(ext_origin)
    return origins


class _DynamicCORSMiddleware(CORSMiddleware):
    """Evaluate exact origin allowlist dynamically so ALLOWED_EXTENSION_IDS updates apply cleanly."""

    def is_allowed_origin(self, origin: str) -> bool:
        return origin in _get_allowed_cors_origins()


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None, None]:
    """Validate runtime secrets, initialize database tables, and warm ML artifacts at startup."""
    validate_runtime_secrets()
    init_db()
    warm_up_models()
    yield


app = FastAPI(
    title="ZeroRisk API",
    version="0.2.0",
    description="Explainable phishing and scam detection backend for web portal and Chrome extension.",
    lifespan=lifespan,
)

app.add_middleware(
    _DynamicCORSMiddleware,
    allow_origins=_get_allowed_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(whois.router)
app.include_router(reports.router)
app.include_router(analyst.router)
app.include_router(admin.router)


@app.get("/health", tags=["Health"])
def health_check() -> dict[str, str]:
    """Lightweight liveness check."""
    return {"status": "ok"}


@app.get("/health/db", tags=["Health"])
def database_health_check(db: Session = Depends(get_db)) -> dict[str, str]:
    """Verify connectivity to Neon PostgreSQL with a lightweight SELECT 1 query."""
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database connection failed",
        ) from exc
    return {"status": "ok", "database": "connected"}
