"""Login, logout and the forced password change."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.status import HTTP_303_SEE_OTHER

from .. import appconfig
from ..db import get_db
from ..ratelimit import login_throttle
from ..security import (
    PASSWORD_RULES, current_user, hash_password, login_session, logout_session,
    password_problem, verify_password,
)
from ..web import flash, log, render
from ..models import User

router = APIRouter()


# --- auth ---------------------------------------------------------------
@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request, db: Session = Depends(get_db)):
    if current_user(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    return render(request, "login.html")


@router.post("/login")
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    ip = request.client.host if request.client else "?"
    wait = login_throttle.retry_after(ip, username)
    if wait:
        # refused before the password is even checked — a blocked client learns nothing
        log.warning("login throttled from %s (user %r, retry in %ss)", ip, username, wait)
        flash(request, f"Слишком много неудачных попыток. Повторите через {(wait + 59) // 60} мин.", "error")
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)
    user = db.query(User).filter_by(username=username).first()
    if not user or not verify_password(password, user.password_hash):
        login_throttle.fail(ip, username)
        log.warning("login failed from %s (user %r)", ip, username)
        flash(request, "Неверный логин или пароль", "error")
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)
    login_throttle.success(ip, username)
    # A password set before the current rules (or a weak ADMIN_PASSWORD) is still
    # accepted once, but the user is sent to /change-password to replace it.
    if not user.must_change_password and password_problem(password, user.username):
        user.must_change_password = True
        db.commit()
        flash(request, f"Пароль не соответствует требованиям ({PASSWORD_RULES}) — задайте новый.", "info")
    login_session(request, user)
    return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)


@router.get("/logout")
def logout(request: Request):
    logout_session(request)
    return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)


@router.get("/change-password", response_class=HTMLResponse)
def change_password_form(request: Request, db: Session = Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)
    return render(request, "change_password.html", user=user, forced=user.must_change_password,
                  rules=PASSWORD_RULES)


@router.post("/change-password")
def change_password_submit(
    request: Request,
    new_password: str = Form(...),
    confirm: str = Form(...),
    db: Session = Depends(get_db),
):
    user = current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)
    problem = password_problem(new_password, user.username)
    if problem:
        flash(request, problem, "error")
    elif new_password != confirm:
        flash(request, "Пароли не совпадают", "error")
    elif new_password == appconfig.temp_password(db):
        flash(request, "Выберите пароль, отличный от временного", "error")
    else:
        user.password_hash = hash_password(new_password)
        user.must_change_password = False
        user.session_epoch = (user.session_epoch or 0) + 1  # sign out every other session
        db.commit()
        login_session(request, user)  # …but keep this one
        flash(request, "Пароль изменён", "success")
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    return RedirectResponse("/change-password", status_code=HTTP_303_SEE_OTHER)
