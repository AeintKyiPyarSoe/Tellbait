"""
Main FastAPI Application Entry Point for Scam Detection System Using Computer Vision.

Tellbait is a single-user application that runs on the user's own computer. The middleware below
makes sure that only the local browser UI can talk to the API:
  * Host header allow-list  -> blocks DNS-rebinding attacks from malicious websites
  * Origin / Sec-Fetch-Site -> blocks cross-site requests (CSRF) to state-changing endpoints
  * No CORS headers at all  -> other websites cannot read scan results or history
  * Security headers + CSP  -> limits the impact of any injected content in the UI
"""

import asyncio
import logging
import os
import threading
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse, Response
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.config import settings
from backend.database.connection import init_db, SessionLocal
from backend.database.purge_daemon import run_purge_cycle
from backend.routers.scan import router as scan_router
from backend.routers.feedback import router as feedback_router
from backend.routers.samples import router as samples_router
from backend.services.ocr_engine import warm_up as warm_up_ocr

logger = logging.getLogger("tellbait")

# Hostnames the server answers to. Extend with TELLBAIT_ALLOWED_HOSTS="host1,host2" if you
# deliberately expose the app on another name (put it behind HTTPS and authentication first).
ALLOWED_HOSTS = ["127.0.0.1", "localhost", "[::1]", "::1", "testserver"] + [
    h.strip() for h in os.getenv("TELLBAIT_ALLOWED_HOSTS", "").split(",") if h.strip()
]

CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)

# The interactive API documentation pages load their viewer from a CDN, so they get no CSP
_DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")

# Multipart overhead allowance on top of the image size limit
_MAX_REQUEST_BYTES = settings.MAX_UPLOAD_SIZE_BYTES + 1024 * 1024


def _purge_once() -> None:
    try:
        with SessionLocal() as db:
            run_purge_cycle(db)
    except Exception:
        logger.exception("Privacy purge cycle failed")


async def _purge_loop() -> None:
    """Background privacy daemon: deletes expired screenshots and old scan records periodically."""
    while True:
        await asyncio.sleep(settings.PURGE_INTERVAL_SECONDS)
        await asyncio.to_thread(_purge_once)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup: Initialize Database tables and seeds, then clean up anything that expired while offline
    init_db()
    await asyncio.to_thread(_purge_once)
    purge_task = asyncio.create_task(_purge_loop())
    threading.Thread(target=warm_up_ocr, name="ocr-warm-up", daemon=True).start()
    try:
        yield
    finally:
        purge_task.cancel()


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.PROJECT_VERSION,
    description="Tellbait: Instant AI Scam & Phishing Verification Platform powered by Computer Vision & Multilingual OCR.",
    lifespan=lifespan
)


def _origin_host(value: str) -> str:
    try:
        return (urlsplit(value).hostname or "").lower()
    except ValueError:
        return ""


def _is_own_origin(value: str, request: Request) -> bool:
    """
    True only for pages served by this very server: an allowed host name *and* the same port as the
    request was sent to, so another program's page on http://localhost:3000 is refused too.
    """
    host = _origin_host(value)
    if host not in {h.strip("[]") for h in ALLOWED_HOSTS}:
        return False
    try:
        origin = urlsplit(value)
        target = urlsplit(f"{origin.scheme}://{request.headers.get('host', '')}")
        default = 443 if origin.scheme == "https" else 80
        return (origin.port or default) == (target.port or default)
    except ValueError:
        return False


@app.middleware("http")
async def security_middleware(request: Request, call_next):
    # 1. Reject oversized bodies before reading them
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > _MAX_REQUEST_BYTES:
        return JSONResponse(status_code=413, content={"detail": "Request body is too large."})

    # 2. Cross-site request protection for anything that changes state
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        fetch_site = request.headers.get("sec-fetch-site")
        if (origin and not _is_own_origin(origin, request)) or fetch_site in ("cross-site", "same-site"):
            return JSONResponse(status_code=403, content={"detail": "Cross-site requests are not allowed."})

    response = await call_next(request)

    # 3. Security headers
    path = request.url.path
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if not path.startswith(_DOCS_PATHS):
        response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
    if path.startswith(settings.API_V1_STR):
        # Scan results contain private message content: never cache them
        response.headers.setdefault("Cache-Control", "no-store")
    return response


# Host header allow-list (added last so it runs first)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)

# Register API Routers
app.include_router(scan_router, prefix=settings.API_V1_STR)
app.include_router(feedback_router, prefix=settings.API_V1_STR)
app.include_router(samples_router, prefix=settings.API_V1_STR)

# Serve Frontend static assets
frontend_dir = settings.FRONTEND_DIR
if frontend_dir.exists():
    app.mount("/static", StaticFiles(directory=str(frontend_dir)), name="static")


@app.get("/", include_in_schema=False)
def serve_index():
    """Serves the primary UI single page application."""
    index_path = settings.FRONTEND_DIR / "index.html"
    if index_path.exists():
        return FileResponse(index_path, headers={"Cache-Control": "no-cache"})
    return {"message": "Tellbait API is running. Access /docs for API documentation."}


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    """Serves a shield SVG favicon to avoid browser 404 log noise."""
    svg_icon = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y=".9em" font-size="90">🛡️</text></svg>'
    return Response(content=svg_icon, media_type="image/svg+xml")


@app.get("/api/v1/health")
def health_check():
    """System status and health check."""
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "version": settings.PROJECT_VERSION
    }
