import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ROOT_DIR / "backend"

for path in (str(ROOT_DIR), str(BACKEND_DIR)):
    if path not in sys.path:
        sys.path.insert(0, path)

from backend.app.main import app  # noqa: E402


class StripApiPrefixMiddleware:
    """Allow FastAPI routes to be served under /api/* on Vercel without modifying routers."""

    def __init__(self, asgi_app):
        self.asgi_app = asgi_app

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket"):
            path = scope.get("path", "")
            if path == "/api" or path.startswith("/api/"):
                new_scope = dict(scope)
                new_scope["path"] = path[4:] or "/"
                raw_path = scope.get("raw_path")
                if isinstance(raw_path, bytes) and (
                    raw_path == b"/api" or raw_path.startswith(b"/api/")
                ):
                    new_scope["raw_path"] = raw_path[4:] or b"/"
                root_path = scope.get("root_path", "").rstrip("/")
                new_scope["root_path"] = f"{root_path}/api"
                await self.asgi_app(new_scope, receive, send)
                return
        await self.asgi_app(scope, receive, send)


app.add_middleware(StripApiPrefixMiddleware)