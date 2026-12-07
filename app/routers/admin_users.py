"""Admin: users, groups, retiring devices, passwords."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.status import HTTP_303_SEE_OTHER

from .. import appconfig
from ..db import get_db
from ..security import PASSWORD_RULES, hash_password, password_problem
from ..web import flash, render, require_admin, require_staff
from .. import pool as pool_ops
from ..models import (
    PROTO_NAIVE, PROTO_VLESS, PROTOCOL_LABELS, ROLE_ADMIN, ROLE_CLIENT, ROLE_OPERATOR,
    RETIRE_NOSUB, RETIRE_ROUTE, USER_ROLES, Device, Group, IssuedConfig, Route, User,
)

router = APIRouter()


# --- admin: groups (managed on the «Пользователи и группы» page) --------
@router.get("/admin/groups", response_class=HTMLResponse)
def admin_groups(request: Request, db: Session = Depends(get_db)):
    # groups were merged into the users page; keep the old URL working
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/groups")
def admin_add_group(request: Request, name: str = Form(...), db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    name = name.strip()
    if not name:
        flash(request, "Укажите имя группы", "error")
    elif db.query(Group).filter_by(name=name).first():
        flash(request, "Группа с таким именем уже есть", "error")
    else:
        db.add(Group(name=name))
        db.commit()
        flash(request, f"Группа «{name}» создана", "success")
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/groups/{group_id}/delete")
def admin_delete_group(request: Request, group_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    group = db.get(Group, group_id)
    if group:
        db.delete(group)
        db.commit()
        flash(request, "Группа удалена", "success")
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


@router.get("/admin/users", response_class=HTMLResponse)
def admin_users(request: Request, db: Session = Depends(get_db)):
    admin = require_staff(request, db)
    if not admin:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    users = db.query(User).order_by(User.id).all()
    groups = db.query(Group).order_by(Group.name).all()
    acc: dict = {}
    no_access = {u.id: sum(1 for d in u.devices if not pool_ops.device_routes(db, d, acc)) for u in users}
    retiring = (db.query(Device).filter(Device.retire_at.isnot(None))
                .order_by(Device.user_id, Device.name).all())
    return render(request, "admin_users.html", user=admin, users=users, groups=groups,
                  temp_password=appconfig.temp_password(db), rules=PASSWORD_RULES,
                  no_access=no_access, retiring=retiring,
                  routes=db.query(Route).order_by(Route.name).all(), protocol_labels=PROTOCOL_LABELS)


def _parse_day(s: str):
    from datetime import datetime, timezone

    try:
        return datetime.strptime(s.strip(), "%Y-%m-%d").replace(hour=12, tzinfo=timezone.utc)
    except ValueError:
        return None


@router.post("/admin/devices/retire/mark")
def admin_retire_mark(
    request: Request, route_id: int = Form(...), day: str = Form(""), db: Session = Depends(get_db),
):
    """The route is going away: it's hidden from new devices and never taken as a home.
    Marked «будет удалено <day>»:
      * devices tied to it — AmneziaWG, «one route», and subscription devices whose owner
        has no other route of the protocol (reason «route»);
      * subscription devices whose ISSUED config still points at it (a single link from
        before subscriptions — the mode says «subscription», the app holds the old link)
        and whose subscription no app has fetched (reason «nosub»: adding the
        subscription clears it, and the device keeps working on the other routes).
    Other subscription devices just get another home route. Safe to run again."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    when = _parse_day(day)
    route = db.get(Route, route_id)
    if route is None or when is None:
        flash(request, "Выберите маршрут и дату", "error")
    else:
        route.retiring = True
        db.commit()
        on_link = {c.device_id for c in db.query(IssuedConfig).filter_by(route_id=route.id).all()}
        cand = {d.id: d for d in db.query(Device).filter(
            (Device.route_id == route.id) | (Device.id.in_(on_link))).all()}
        n_route = n_link = moved = 0
        for d in cand.values():
            if d.pinned:
                if d.route_id == route.id:
                    d.retire_at, d.retire_reason = when, RETIRE_ROUTE
                    n_route += 1
                continue
            if d.route_id == route.id:
                pool_ops.ensure_home_route(db, d)
                if d.route_id == route.id:  # nowhere to go
                    d.retire_at, d.retire_reason = when, RETIRE_ROUTE
                    n_route += 1
                    continue
                moved += 1
            if d.id in on_link and d.sub_fetched_at is None and d.retire_reason != RETIRE_ROUTE:
                d.retire_at, d.retire_reason = when, RETIRE_NOSUB
                n_link += 1
        db.commit()
        flash(request, f"Маршрут «{route.name}» уходит: скрыт из формы. Помечено привязанных к нему (AmneziaWG, "
                       f"«один маршрут», подписки без другого маршрута): {n_route}; со старой ссылкой на него, "
                       f"подписку не загружали (снимется само, если добавят подписку): {n_link}. "
                       f"Сменён домашний маршрут: {moved}.", "success")
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/devices/retire/nosub")
def admin_retire_nosub(request: Request, day: str = Form(""), db: Session = Depends(get_db)):
    """Mark every VLESS/NaiveProxy device whose subscription no app has fetched yet.
    The mark clears itself on the first fetch (see /s/<token>), so by the date only
    devices that live on a single link are left. Already marked devices are skipped."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    when = _parse_day(day)
    if when is None:
        flash(request, "Укажите дату", "error")
        return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)
    n = 0
    for d in (db.query(Device).filter(Device.protocol.in_((PROTO_VLESS, PROTO_NAIVE)),
                                      Device.sub_fetched_at.is_(None), Device.retire_at.is_(None)).all()):
        d.retire_at = when
        d.retire_reason = RETIRE_NOSUB
        n += 1
    db.commit()
    flash(request, f"Помечено устройств без подписки: {n}. Метка снимется сама, когда приложение "
                   f"загрузит подписку.", "success")
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/devices/{device_id}/retire")
def admin_retire_one(request: Request, device_id: int, day: str = Form(""), db: Session = Depends(get_db)):
    """Mark (a date) or unmark (empty) one device."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    d = db.get(Device, device_id)
    if d is not None:
        d.retire_at = _parse_day(day) if day.strip() else None
        d.retire_reason = RETIRE_ROUTE if d.retire_at else None
        db.commit()
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/devices/retire/clear")
def admin_retire_clear(request: Request, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    n = (db.query(Device).filter(Device.retire_at.isnot(None))
         .update({Device.retire_at: None, Device.retire_reason: None}))
    db.query(Route).filter(Route.retiring.is_(True)).update({Route.retiring: False})
    db.commit()
    flash(request, f"Пометки сняты: {n}", "success")
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/devices/retire/delete")
def admin_retire_delete(request: Request, db: Session = Depends(get_db)):
    """Delete every marked device; the sync that follows takes their accounts and peers
    off the servers (one pass per pool instead of SSH per device)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    gone = db.query(Device).filter(Device.retire_at.isnot(None)).all()
    for d in gone:
        db.delete(d)
    db.commit()
    pool_ops.reconcile_pools_async(None)
    flash(request, f"Удалено устройств: {len(gone)}. Учётки уходят с серверов в фоне.", "success")
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/users/temp-password")
def admin_set_temp_password(request: Request, password: str = Form(""), db: Session = Depends(get_db)):
    """Change the shared temporary password (admin only). Accounts still on the old
    one keep it — and their «временный» flag — until they set their own."""
    if not require_admin(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    password = password.strip()
    problem = password_problem(password)
    if problem:
        flash(request, f"Временный пароль не изменён: {problem[0].lower()}{problem[1:]}", "error")
    elif password == appconfig.temp_password(db):
        flash(request, "Это и есть текущий временный пароль", "info")
    else:
        appconfig.set_temp_password(db, password)
        flash(request, "Временный пароль изменён — его получат новые и сброшенные учётки. Кто ещё "
                       "не сменил старый временный, входит с ним, как раньше.", "success")
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/users/{user_id}/reset-password")
def admin_reset_password(request: Request, user_id: int, db: Session = Depends(get_db)):
    """Reset an account to the temporary password (admin only): its sessions end and
    the owner must set a password of their own at the next sign-in."""
    admin = require_admin(request, db)
    if not admin:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    target = db.get(User, user_id)
    if not target:
        flash(request, "Пользователь не найден", "error")
    elif target.id == admin.id:
        flash(request, "Свой пароль меняйте через «Сменить пароль»", "error")
    else:
        temp = appconfig.temp_password(db)
        target.password_hash = hash_password(temp)
        target.must_change_password = True
        target.session_epoch = (target.session_epoch or 0) + 1  # sign out everywhere
        db.commit()
        flash(request, f"Пароль «{target.username}» сброшен на временный: {temp} — при входе "
                       f"зададут свой. Открытые сессии завершены.", "success")
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/users")
def admin_add_user(
    request: Request,
    username: str = Form(...),
    role: str = Form(ROLE_CLIENT),
    db: Session = Depends(get_db),
):
    staff = require_staff(request, db)
    if not staff:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    username = username.strip()
    role = role if role in USER_ROLES else ROLE_CLIENT
    if role in (ROLE_ADMIN, ROLE_OPERATOR) and not staff.is_admin:
        flash(request, "Заводить операторов/админов может только админ", "error")
    elif not username:
        flash(request, "Укажите логин", "error")
    elif db.query(User).filter_by(username=username).first():
        flash(request, "Пользователь уже существует", "error")
    else:
        temp = appconfig.temp_password(db)
        db.add(User(
            username=username,
            password_hash=hash_password(temp),
            role=role,
            created_by=staff.id,
            must_change_password=True,
        ))
        db.commit()
        flash(request,
              f"Пользователь «{username}» (роль: {role}) создан. Временный пароль: "
              f"{temp} — сменит при первом входе.", "success")
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/users/{user_id}/role")
def admin_set_user_role(
    request: Request, user_id: int, role: str = Form(...), db: Session = Depends(get_db)
):
    """Change a user's role — admin only (the one power operators lack)."""
    admin = require_admin(request, db)
    if not admin:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    target = db.get(User, user_id)
    if not target or role not in USER_ROLES:
        flash(request, "Пользователь не найден или роль неверна", "error")
    elif target.role == ROLE_ADMIN and role != ROLE_ADMIN and _admin_count(db) <= 1:
        flash(request, "Нельзя снять последнего админа", "error")
    else:
        target.role = role
        db.commit()
        pool_ops.reconcile_pools_async(None)  # access changed: accounts on/off the servers
        flash(request, f"Роль «{target.username}»: {role}", "success")
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/users/{user_id}/group")
def admin_toggle_user_group(
    request: Request, user_id: int,
    group_id: int = Form(...), action: str = Form("add"),
    db: Session = Depends(get_db),
):
    """Add or remove ONE group on a user — the per-user, scalable way to manage
    membership (a chip to drop, a dropdown to add), instead of a users×groups grid."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    target = db.get(User, user_id)
    group = db.get(Group, group_id)
    if target and group:
        if action == "remove" and group in target.groups:
            target.groups.remove(group)
            db.commit()
            pool_ops.reconcile_pools_async(None)  # access changed: accounts on/off the servers
            flash(request, f"«{target.username}» убран из «{group.name}»", "success")
        elif action == "add" and group not in target.groups:
            target.groups.append(group)
            db.commit()
            pool_ops.reconcile_pools_async(None)  # access changed: accounts on/off the servers
            flash(request, f"«{target.username}» добавлен в «{group.name}»", "success")
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)


def _admin_count(db: Session) -> int:
    return db.query(User).filter_by(role=ROLE_ADMIN).count()


@router.post("/admin/users/{user_id}/delete")
def admin_delete_user(request: Request, user_id: int, db: Session = Depends(get_db)):
    staff = require_staff(request, db)
    if not staff:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    target = db.get(User, user_id)
    if not target:
        flash(request, "Пользователь не найден", "error")
    elif target.id == staff.id:
        flash(request, "Нельзя удалить самого себя", "error")
    elif target.is_staff and not staff.is_admin:
        flash(request, "Удалять операторов/админов может только админ", "error")
    elif target.role == ROLE_ADMIN and _admin_count(db) <= 1:
        flash(request, "Нельзя удалить последнего админа", "error")
    else:
        db.delete(target)
        db.commit()
        pool_ops.reconcile_pools_async(None)  # access changed: accounts on/off the servers
        flash(request, "Пользователь удалён", "success")
    return RedirectResponse("/admin/users", status_code=HTTP_303_SEE_OTHER)
