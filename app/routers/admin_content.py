"""Admin: announcements to clients and recommended client apps."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.status import HTTP_303_SEE_OTHER

from .. import appconfig
from ..db import get_db
from ..web import flash, render, require_staff
from ..models import ALL_PROTOCOLS, PROTOCOL_LABELS, APP_PLATFORMS, Announcement, ClientApp, Group

router = APIRouter()


# --- admin: notifications (admin -> clients) ----------------------------
@router.get("/admin/notifications", response_class=HTMLResponse)
def admin_notifications(request: Request, db: Session = Depends(get_db)):
    admin = require_staff(request, db)
    if not admin:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    items = db.query(Announcement).order_by(Announcement.created_at.desc()).all()
    groups = db.query(Group).order_by(Group.name).all()
    from datetime import datetime, timezone

    return render(request, "admin_notifications.html", user=admin, items=items, groups=groups,
                  now_naive=datetime.now(timezone.utc).replace(tzinfo=None))


@router.post("/admin/notifications")
def admin_add_notification(
    request: Request, text: str = Form(""),
    group_ids: list[int] = Form(default=[]),
    db: Session = Depends(get_db),
):
    staff = require_staff(request, db)
    if not staff:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    text = text.strip()
    if not text:
        flash(request, "Пустое уведомление", "error")
    else:
        a = Announcement(text=text, active=True, created_by=staff.id)
        if group_ids:
            a.groups = db.query(Group).filter(Group.id.in_(group_ids)).all()
        db.add(a)
        db.commit()
        target = "всем клиентам" if not group_ids else f"группам: {', '.join(g.name for g in a.groups)}"
        flash(request, f"Уведомление опубликовано — {target}", "success")
    return RedirectResponse("/admin/notifications", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/notifications/{item_id}/toggle")
def admin_toggle_notification(request: Request, item_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    a = db.get(Announcement, item_id)
    if a:
        a.active = not a.active
        db.commit()
        flash(request, "Показано клиентам" if a.active else "Снято с показа (осталось в журнале)", "success")
    return RedirectResponse("/admin/notifications", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/notifications/{item_id}/delete")
def admin_delete_notification(request: Request, item_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    a = db.get(Announcement, item_id)
    if a:
        db.delete(a)
        db.commit()
        flash(request, "Уведомление удалено из журнала", "success")
    return RedirectResponse("/admin/notifications", status_code=HTTP_303_SEE_OTHER)


# --- admin: recommended client apps (shown in the «add device» form) ------
def _app_fields(protocol: str, platform: str, name: str, version: str, url: str, note: str,
                position: str) -> tuple[dict | None, str]:
    """Validate a client-app form; (fields, '') or (None, error)."""
    name, url = name.strip(), url.strip()
    if protocol not in ALL_PROTOCOLS:
        return None, "Выберите протокол"
    if platform not in APP_PLATFORMS:
        return None, "Выберите платформу"
    if not name:
        return None, "Укажите название приложения"
    if not (url.startswith("https://") or url.startswith("http://")):
        return None, "Ссылка должна начинаться с https://"
    pos = int(position) if position.strip().lstrip("-").isdigit() else 100
    return {"protocol": protocol, "platform": platform, "name": name[:64],
            "version": version.strip()[:32], "url": url[:512], "note": note.strip()[:255],
            "position": pos}, ""


@router.get("/admin/apps", response_class=HTMLResponse)
def admin_apps(request: Request, db: Session = Depends(get_db)):
    admin = require_staff(request, db)
    if not admin:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    apps = db.query(ClientApp).order_by(ClientApp.protocol, ClientApp.position, ClientApp.id).all()
    return render(request, "admin_apps.html", user=admin, apps=apps, protocols=ALL_PROTOCOLS,
                  protocol_labels=PROTOCOL_LABELS, platforms=APP_PLATFORMS,
                  desc=appconfig.proto_desc(db), desc_default=appconfig.PROTO_DESC_DEFAULT)


@router.post("/admin/apps/descriptions")
def admin_proto_descriptions(
    request: Request, vless: str = Form(""), naive: str = Form(""), awg: str = Form(""),
    db: Session = Depends(get_db),
):
    """One-line protocol descriptions on the «Мои устройства» form (empty = default)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    for p, text in (("vless", vless), ("naive", naive), ("awg", awg)):
        appconfig.set_proto_desc(db, p, text)
    flash(request, "Описания протоколов сохранены", "success")
    return RedirectResponse("/admin/apps", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/apps")
def admin_add_app(
    request: Request, protocol: str = Form(""), platform: str = Form(""), name: str = Form(""),
    version: str = Form(""), url: str = Form(""), note: str = Form(""), position: str = Form("100"),
    db: Session = Depends(get_db),
):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    f, err = _app_fields(protocol, platform, name, version, url, note, position)
    if err:
        flash(request, err, "error")
    else:
        db.add(ClientApp(**f))
        db.commit()
        flash(request, f"«{f['name']}» добавлено в рекомендованные для {PROTOCOL_LABELS[f['protocol']]}", "success")
    return RedirectResponse("/admin/apps", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/apps/{app_id}")
def admin_edit_app(
    request: Request, app_id: int, protocol: str = Form(""), platform: str = Form(""),
    name: str = Form(""), version: str = Form(""), url: str = Form(""), note: str = Form(""),
    position: str = Form("100"), db: Session = Depends(get_db),
):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    a = db.get(ClientApp, app_id)
    f, err = _app_fields(protocol, platform, name, version, url, note, position)
    if a is None:
        return RedirectResponse("/admin/apps", status_code=HTTP_303_SEE_OTHER)
    if err:
        flash(request, err, "error")
    else:
        for k, v in f.items():
            setattr(a, k, v)
        db.commit()
        flash(request, f"«{a.name}» сохранено", "success")
    return RedirectResponse("/admin/apps", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/apps/{app_id}/toggle")
def admin_toggle_app(request: Request, app_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    a = db.get(ClientApp, app_id)
    if a:
        a.enabled = not a.enabled
        db.commit()
        flash(request, f"«{a.name}» {'показывается клиентам' if a.enabled else 'скрыто от клиентов'}", "success")
    return RedirectResponse("/admin/apps", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/apps/{app_id}/delete")
def admin_delete_app(request: Request, app_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    a = db.get(ClientApp, app_id)
    if a:
        db.delete(a)
        db.commit()
        flash(request, f"«{a.name}» удалено из списка", "success")
    return RedirectResponse("/admin/apps", status_code=HTTP_303_SEE_OTHER)
