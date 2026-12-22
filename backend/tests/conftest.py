"""Ensure repo root/backend are on sys.path and test-only env flags are set before app imports."""

import os
import sys
from pathlib import Path

import pytest

os.environ.setdefault("ZERORISK_TESTING", "1")
os.environ.setdefault("JWT_SECRET_KEY", "zerorisk-pytest-only-signing-key-do-not-use-in-prod")

BACKEND_DIR = str(Path(__file__).resolve().parents[1])
REPO_ROOT = str(Path(__file__).resolve().parents[2])
for path in (REPO_ROOT, BACKEND_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

from app.core.rate_limit import reset_rate_limiter  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_in_memory_rate_limiter() -> None:
    """Keep sliding-window rate-limit state isolated between sequential pytest cases."""
    reset_rate_limiter()
    yield
    reset_rate_limiter()
