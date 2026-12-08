"""Shared by the HTTP handlers (app/routers): templates (with the optional theme),
rendering, flash messages, QR images and the staff/admin checks."""

from __future__ import annotations

import base64
import io
import logging
import time
from pathlib import Path

import qrcode
from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from jinja2 import ChoiceLoader, FileSystemLoader
from sqlalchemy.orm import Session

from .config import settings
from .models import Announcement, Node, User
from .security import current_user

log = logging.getLogger("vpnpanel")
logging.basicConfig(level=logging.INFO)

BASE_DIR = Path(__file__).parent

# --- optional theme (see config.theme_dir) ----------------------------------
THEME_DIR: Path | None = Path(settings.theme_dir) if settings.theme_dir else None
if THEME_DIR is not None and not THEME_DIR.is_dir():
    log.warning("THEME_DIR=%s is not a directory — using the stock look.", THEME_DIR)
    THEME_DIR = None
THEME_TEMPLATES = THEME_DIR / "templates" if THEME_DIR and (THEME_DIR / "templates").is_dir() else None
THEME_STATIC = THEME_DIR / "static" if THEME_DIR and (THEME_DIR / "static").is_dir() else None


templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))
if THEME_TEMPLATES:
    # Theme templates win; anything the theme doesn't ship falls back to the stock ones.
    templates.env.loader = ChoiceLoader([FileSystemLoader(str(THEME_TEMPLATES)), templates.env.loader])
templates.env.globals["brand"] = settings.brand_name
templates.env.globals["theme_css"] = bool(THEME_STATIC and (THEME_STATIC / "theme.css").is_file())


def _asset_version() -> str:
    """Cache-busting token for CSS/JS: the newest mtime of the stylesheet(s) and scheme.js, read at
    startup. A deploy (or a theme `restart`) changes it, so the browser/Cloudflare
    fetch the fresh file instead of showing a stale one."""
    paths = [BASE_DIR / "static" / "style.css", BASE_DIR / "static" / "scheme.js"]
    if THEME_STATIC:
        paths.append(THEME_STATIC / "theme.css")
    try:
        return str(int(max(p.stat().st_mtime for p in paths if p.exists())))
    except Exception:
        return str(int(time.time()))


templates.env.globals["asset_v"] = _asset_version()
if THEME_DIR:
    log.info("Theme: %s (templates=%s, theme.css=%s)", THEME_DIR, bool(THEME_TEMPLATES),
             templates.env.globals["theme_css"])


def _hbytes(n) -> str:
    """Human-readable byte size for templates (1536 -> '1.5 KB')."""
    try:
        v = float(n or 0)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if v < 1024 or unit == "TB":
            return f"{v:.0f} {unit}" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1024
    return f"{v:.1f} TB"


templates.env.filters["hbytes"] = _hbytes


def _rbytes(n) -> str:
    """Byte size in Russian units (2.5 GB -> '2,5 ГБ')."""
    v = float(n or 0)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if v < 1024 or unit == "ТБ":
            if unit == "Б":
                return f"{v:.0f} Б"
            return (f"{v:.1f}" if v < 100 else f"{v:.0f}").replace(".", ",") + " " + unit
        v /= 1024
    return f"{v:.0f} ТБ"


templates.env.filters["rbytes"] = _rbytes


def _since(iso) -> str:
    """'2026-12-06T11:20:00+00:00' -> 'с 06.12 14:20 · 2 сут' (Moscow time, how long)."""
    from datetime import datetime, timedelta, timezone

    try:
        t = datetime.fromisoformat(str(iso))
    except (TypeError, ValueError):
        return ""
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    msk = t.astimezone(timezone(timedelta(hours=3)))
    secs = max(0, int((datetime.now(timezone.utc) - t).total_seconds()))
    if secs < 3600:
        dur = f"{secs // 60} мин"
    elif secs < 48 * 3600:
        dur = f"{secs // 3600} ч"
    else:
        dur = f"{secs // 86400} сут"
    return f"с {msk:%d.%m %H:%M} · {dur}"


templates.env.filters["since"] = _since
# '… → '08.12 14:20 МСК · 17 мин назад'
templates.env.filters["ago"] = lambda iso: (lambda s: s[2:].replace(" · ", " МСК · ", 1) + " назад" if s else "")(_since(iso))


# --- flash helpers ------------------------------------------------------
def flash(request: Request, message: str, category: str = "info") -> None:
    request.session.setdefault("_flash", []).append({"m": message, "c": category})


def pop_flash(request: Request) -> list[dict]:
    return request.session.pop("_flash", [])


def active_announcements(request: Request) -> list:
    """Active admin→client announcements this viewer should see (newest first):
    untargeted ones (for everybody) plus ones targeting a group the viewer is in."""
    from .db import SessionLocal

    try:
        uid = request.session.get("uid")
    except Exception:
        uid = None
    if not uid:
        return []
    db = SessionLocal()
    try:
        user = current_user(request, db)
        if not user:
            return []
        rows = (
            db.query(Announcement)
            .filter_by(active=True)
            .order_by(Announcement.created_at.desc())
            .all()
        )
        return [a for a in rows if a.visible_to(user)]
    except Exception:
        return []
    finally:
        db.close()


def render(request: Request, name: str, **ctx) -> HTMLResponse:
    ctx.setdefault("flashes", pop_flash(request))
    ctx.setdefault("announcements", active_announcements(request))
    # Starlette's current API wants `request` as the first positional arg.
    return templates.TemplateResponse(request, name, ctx)


def qr_data_uri(text: str) -> str:
    img = qrcode.make(text)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def active_node(db: Session) -> Node | None:
    return db.query(Node).filter_by(is_active=True).first()


def require_staff(request: Request, db: Session) -> User | None:
    """admin|operator — may access the admin area and manage the fleet, clients,
    groups and routes."""
    user = current_user(request, db)
    return user if (user and user.is_staff) else None


def require_admin(request: Request, db: Session) -> User | None:
    """admin only — the one power an operator lacks: managing people's roles."""
    user = current_user(request, db)
    return user if (user and user.is_admin) else None

