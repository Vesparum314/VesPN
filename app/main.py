"""FastAPI panel (server A): client self-service + admin node management.

This module only assembles the app: error handlers, middleware, static files,
startup. The handlers live in app/routers (one module per section), the shared
web bits (templates, render, flash, staff checks) in app/web.py, and the logic
they call in the domain modules (pool, relay, chain, nodes, monitor, …)."""

from __future__ import annotations

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.sessions import SessionMiddleware
from starlette.status import HTTP_303_SEE_OTHER

from .config import settings
from .db import init_db
from .models import ROLE_ADMIN, User
from .routers import (
    auth,
    client,
    admin_nodes,
    admin_routes,
    admin_pools,
    admin_park,
    admin_monitoring,
    admin_users,
    admin_content,
    admin_impact,
    admin_ops,
)
from .security import current_user, hash_password
from .web import BASE_DIR, THEME_STATIC, log, templates  # noqa: F401  (templates: tests use it)

# No /docs, /redoc, /openapi.json: a public map of every admin endpoint (and a page
# that names the product) only helps someone probing the panel.
app = FastAPI(title="panel", docs_url=None, redoc_url=None, openapi_url=None)


# Errors as bare status codes, not FastAPI's JSON ({"detail": ...} and, for a bad
# form, the list of expected field names) — that JSON fingerprints the framework.
@app.exception_handler(StarletteHTTPException)
async def _http_error(request: Request, exc: StarletteHTTPException):
    return Response(status_code=exc.status_code, headers=getattr(exc, "headers", None))


@app.exception_handler(RequestValidationError)
async def _validation_error(request: Request, exc: RequestValidationError):
    return Response(status_code=400)


_PW_EXEMPT = {"/login", "/logout", "/change-password", "/healthz"}


async def _enforce_password_change(request: Request, call_next):
    """Users flagged must_change_password are pinned to /change-password."""
    path = request.url.path
    if path in _PW_EXEMPT or path.startswith(("/static", "/theme")):
        return await call_next(request)
    try:
        uid = request.session.get("uid")
    except Exception:
        uid = None
    if uid:
        from .db import SessionLocal

        db = SessionLocal()
        try:
            u = current_user(request, db)
            if u and u.must_change_password:
                return RedirectResponse("/change-password", status_code=HTTP_303_SEE_OTHER)
        finally:
            db.close()
    return await call_next(request)


# Added before SessionMiddleware so that one wraps this (request.session is ready
# by the time this inner middleware runs).
app.add_middleware(BaseHTTPMiddleware, dispatch=_enforce_password_change)
app.add_middleware(
    SessionMiddleware,
    secret_key=settings.secret_key,
    session_cookie=settings.session_cookie,
    https_only=settings.session_https_only,
    same_site="lax",
)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
if THEME_STATIC:
    app.mount("/theme", StaticFiles(directory=THEME_STATIC), name="theme")


# --- startup ------------------------------------------------------------
@app.on_event("startup")
def _startup() -> None:
    init_db()
    if settings.secret_key_ephemeral:
        log.warning("PANEL_SECRET_KEY is not set — using an ephemeral key; "
                    "sessions and stored node secrets will NOT survive a restart.")
    from .db import SessionLocal

    db = SessionLocal()
    try:
        if db.query(User).count() == 0:
            pw = settings.admin_password
            if not pw:
                import secrets as _s

                pw = _s.token_urlsafe(12)
                log.warning("No ADMIN_PASSWORD set. Created admin %r with password: %s",
                            settings.admin_username, pw)
            db.add(User(username=settings.admin_username, password_hash=hash_password(pw), role=ROLE_ADMIN))
            db.commit()
            log.info("Bootstrapped admin user %r", settings.admin_username)
    finally:
        db.close()

    # Telegram bot (daily backup+stats, hourly monitoring+alerts). Dormant unless
    # TG_BOT_TOKEN + TG_ADMIN_CHAT are configured.
    try:
        from . import tgbot
        tgbot.start_bot()
    except Exception as e:  # never let the bot break panel startup
        log.warning("Telegram bot did not start: %s", e)

    # Speed monitoring (app/speed.py): idle until switched on at «Скорость».
    try:
        from . import speed
        speed.start()
    except Exception as e:
        log.warning("speed monitoring did not start: %s", e)


@app.get("/healthz")
def healthz() -> dict:
    return {"ok": True}


# Handlers, by section (app/routers). Order matters only between a literal path and
# a parameterised one under the same prefix — those live in one module, in order.
app.include_router(auth.router)
app.include_router(client.router)
app.include_router(admin_nodes.router)
app.include_router(admin_routes.router)
app.include_router(admin_pools.router)
app.include_router(admin_park.router)
app.include_router(admin_monitoring.router)
app.include_router(admin_users.router)
app.include_router(admin_content.router)
app.include_router(admin_impact.router)
app.include_router(admin_ops.router)
