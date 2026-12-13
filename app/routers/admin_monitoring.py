"""Admin: monitoring, gate journal, speed, DNS providers, traffic."""

from __future__ import annotations

from datetime import timedelta, timezone

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.status import HTTP_303_SEE_OTHER

from .. import appconfig, monitor
from ..config import settings
from ..db import get_db
from ..web import flash, log, render, require_staff
from .. import traffic as traffic_ops
from ..models import DNS_KINDS, PROTOCOL_LABELS, ROLE_GATE, DnsProvider, Node, RouteProto

router = APIRouter()


# --- admin: monitoring --------------------------------------------------
@router.get("/admin/monitor", response_class=HTMLResponse)
def admin_monitor(request: Request, db: Session = Depends(get_db)):
    admin = require_staff(request, db)
    if not admin:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    nodes_all = db.query(Node).order_by(Node.id).all()
    history = [(n, monitor.node_history(db, n.id, limit=12)) for n in nodes_all]
    return render(request, "admin_monitor.html", user=admin,
                  snap=monitor.get_state(db), tg=appconfig.tg_config(db), history=history,
                  acks=monitor.acks(db), mutes=monitor.mutes(db), checking=monitor.check_running())


@router.post("/admin/monitor/ack")
def admin_monitor_ack(request: Request, route_id: int = Form(...), on: str = Form("1"),
                      db: Session = Depends(get_db)):
    """«Чиним»: clients of the route see that the outage is known. Cleared by itself
    once the route works again (monitor._clear_acks)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    monitor.set_ack(db, route_id, on == "1")
    flash(request, "Клиенты маршрута видят «уже чиним»" if on == "1" else "Отметка «чиним» снята", "success")
    return RedirectResponse("/admin/monitor", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/monitor/mute")
def admin_monitor_mute(request: Request, key: str = Form(...), days: int = Form(7),
                       db: Session = Depends(get_db)):
    """No Telegram alerts about one card for `days` (0 = remind again)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    monitor.set_mute(db, key.strip()[:64], max(0, min(int(days), 90)))
    flash(request, f"Без напоминаний {days} дн." if days else "Напоминания возвращены", "success")
    return RedirectResponse("/admin/monitor", status_code=HTTP_303_SEE_OTHER)


@router.get("/admin/journal", response_class=HTMLResponse)
def admin_journal(request: Request, days: int = 30, db: Session = Depends(get_db)):
    """Gate journal: per gate — reachable from the Hub / from abroad, since when,
    traffic and clients while it lived, recent flips (see app/journal.py)."""
    from .. import journal

    admin = require_staff(request, db)
    if not admin:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    days = max(1, min(int(days), 90))
    gates = db.query(Node).filter(Node.role == ROLE_GATE).order_by(Node.id).all()
    reports = [journal.gate_report(db, g, days) for g in gates]
    return render(request, "admin_journal.html", user=admin, reports=reports, days=days,
                  every=settings.journal_minutes)


@router.post("/admin/journal/run")
def admin_journal_run(request: Request, db: Session = Depends(get_db)):
    """Take a journal sample now (in the background: one SSH per gate)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    import threading
    from .. import tgbot

    threading.Thread(target=tgbot._journal_cycle, name="journal-now", daemon=True).start()
    flash(request, "Замер запущен — обновите страницу через минуту", "success")
    return RedirectResponse("/admin/journal", status_code=HTTP_303_SEE_OTHER)


# --- admin: speed monitoring (app/speed.py) ------------------------------
@router.get("/admin/speed", response_class=HTMLResponse)
def admin_speed(request: Request, days: int = 1, db: Session = Depends(get_db)):
    user = require_staff(request, db)
    if not user:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    from .. import speed

    days = days if days in (1, 7, 30) else 1
    thr, opts = speed.thresholds(db), speed.thr_options(db)
    state = speed.thr_state(db)
    thr_rows = [{"key": speed.thr_key(r, p, e), "route": r, "proto": p, "entry": e,
                 "stats": speed.week_stats(db, r, p, e), "thr": thr.get(speed.thr_key(r, p, e)),
                 "alarm": state.get(speed.thr_key(r, p, e))}
                for r, p, e in speed.targets(db)]
    return render(request, "admin_speed.html", user=user, days=days, cfg=speed.config(db),
                  thr_rows=thr_rows, thr_opts=opts,
                  ov=speed.overview(db, days), running=speed.running(),
                  heavy_choices=speed.HEAVY_CHOICES, cycle_min=speed.CYCLE_SEC // 60,
                  light_kb=speed.LIGHT_BYTES // 1024, heavy_mb=speed.HEAVY_CAP // 1_000_000,
                  heavy_sec=speed.HEAVY_SEC, heavy_ramp=speed.HEAVY_RAMP, protocol_labels=PROTOCOL_LABELS)


@router.post("/admin/speed/settings")
def admin_speed_settings(
    request: Request, enabled: str = Form(""), heavy_minutes: int = Form(60), alerts: str = Form(""),
    db: Session = Depends(get_db),
):
    """Switch the probes (= the test traffic through the fleet) on/off; heavy round period;
    whether incidents also go to the Telegram bot."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    from .. import speed

    on = enabled == "1"
    was = speed.enabled(db)
    speed.set_config(db, on, heavy_minutes, alerts=alerts == "1")
    if on and not was:
        flash(request, "Замеры включены. Служебная учётка заводится на выходах — первые результаты "
                       f"через {speed.CYCLE_SEC // 60}–{speed.CYCLE_SEC // 60 * 2} мин.", "success")
    elif was and not on:
        flash(request, "Замеры выключены: проверочного трафика больше нет, служебная учётка "
                       "убирается с выходов. Собранные данные остаются.", "success")
    else:
        flash(request, "Настройки замеров сохранены", "success")
    return RedirectResponse("/admin/speed", status_code=HTTP_303_SEE_OTHER)


def _thr_from_form(db: Session, form) -> tuple[dict, dict]:
    """Thresholds + options from the «Пороги» form: per target `mbps_<key>` (blank =
    no threshold), `n_<key>`, `tg_<key>`; `quiet_on`, `quiet`, `repeat_h`, `recovery`."""
    from .. import speed

    thr = {}
    for r, p, e in speed.targets(db):
        k = speed.thr_key(r, p, e)
        raw = (form.get(f"mbps_{k}") or "").strip().replace(",", ".")
        try:
            mbps = float(raw) if raw else 0.0
        except ValueError:
            mbps = 0.0
        if mbps > 0:
            n = str(form.get(f"n_{k}") or "2")
            thr[k] = {"mbps": round(mbps, 1), "n": max(1, min(int(n) if n.isdigit() else 2, 10)),
                      "tg": form.get(f"tg_{k}") == "1"}
    rep = str(form.get("repeat_h") or "3")
    opts = {"quiet": (form.get("quiet") or "").strip() if form.get("quiet_on") == "1" else "",
            "repeat_h": max(1, min(int(rep) if rep.isdigit() else 3, 48)),
            "recovery": form.get("recovery") == "1"}
    return thr, opts


@router.post("/admin/speed/thresholds")
async def admin_speed_thresholds(request: Request, db: Session = Depends(get_db)):
    from .. import speed

    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    thr, opts = _thr_from_form(db, await request.form())
    speed.set_thresholds(db, thr, opts)
    flash(request, f"Пороги сохранены: {len(thr)}" if thr else "Пороги сняты", "success")
    return RedirectResponse("/admin/speed", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/speed/whatif")
async def admin_speed_whatif(request: Request, db: Session = Depends(get_db)):
    """«Если бы пороги стояли неделю назад» for the values in the form (not saved)."""
    from fastapi.responses import JSONResponse

    from .. import speed

    if not require_staff(request, db):
        return JSONResponse({}, status_code=403)
    thr, opts = _thr_from_form(db, await request.form())
    w = speed.what_if(db, thr, opts)
    msk = timezone(timedelta(hours=3))
    return JSONResponse({"sent": w["sent"], "quiet": w["quiet"], "rows": [
        {"at": r["at"].astimezone(msk).strftime("%d.%m %H:%M"), "label": r["label"],
         "vals": " → ".join("✕" if v is None else f"{v:g}" for v in r["vals"][:6]),
         "dur": _dur(r["dur"]) + (" (идёт)" if r["open"] else ""), "quiet": r["quiet"]} for r in w["rows"]]})


def _dur(sec: float) -> str:
    m = int(sec // 60)
    return f"{m // 60} ч {m % 60} мин" if m >= 60 else f"{m} мин"


@router.post("/admin/speed/run")
def admin_speed_run(request: Request, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    from .. import speed

    if not speed.enabled(db):
        flash(request, "Сначала включите замеры", "error")
    elif speed.run_now():
        flash(request, "Полный замер запущен (с тяжёлыми замерами) — обновите страницу через пару минут", "success")
    else:
        flash(request, "Замер уже идёт — обновите страницу чуть позже", "info")
    return RedirectResponse("/admin/speed", status_code=HTTP_303_SEE_OTHER)


# --- admin: DNS providers + route client address ------------------------
@router.post("/admin/dns")
def admin_add_dns(
    request: Request, name: str = Form(...), kind: str = Form(...), zone: str = Form(...),
    token: str = Form(""), db: Session = Depends(get_db),
):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    name, zone = name.strip(), zone.strip().rstrip(".").lower()
    if not name or not zone or kind not in DNS_KINDS or not token.strip():
        flash(request, "Укажите имя, тип, зону и API-токен", "error")
    elif db.query(DnsProvider).filter_by(name=name).first():
        flash(request, "DNS-провайдер с таким именем уже есть", "error")
    else:
        p = DnsProvider(name=name, kind=kind, zone=zone)
        p.token = token.strip()  # encrypted via setter
        db.add(p)
        db.commit()
        flash(request, f"DNS-провайдер «{name}» ({zone}) добавлен", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/dns/{pid}/delete")
def admin_delete_dns(request: Request, pid: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    p = db.get(DnsProvider, pid)
    if p:
        users = sorted({rp.route.name for rp in
                        db.query(RouteProto).filter(RouteProto.dns_provider_id == p.id).all()})
        if users:
            flash(request, f"DNS-провайдер «{p.name}» используют маршруты: {', '.join(users)}", "error")
        else:
            db.delete(p)
            db.commit()
            flash(request, f"DNS-провайдер «{p.name}» удалён", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/monitor/check")
def admin_monitor_check(request: Request, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    # Fire the check in the background and return at once — the check is minutes of
    # SSH, so running it here would hang the page (and 524 behind the proxy). The page
    # shows «идёт проверка» and reloads itself when it finishes (polls /monitor/status).
    if monitor.run_checks_async():
        flash(request, "Проверка запущена — результат появится через несколько секунд", "success")
    else:
        flash(request, "Проверка уже идёт", "info")
    return RedirectResponse("/admin/monitor", status_code=HTTP_303_SEE_OTHER)


@router.get("/admin/monitor/status")
def admin_monitor_status(request: Request, db: Session = Depends(get_db)):
    """Lightweight poll: is a manual check still running? The page reloads once it
    clears, so the fresh snapshot shows without the request ever blocking."""
    if not require_staff(request, db):
        return JSONResponse({"running": False}, status_code=403)
    return JSONResponse({"running": monitor.check_running()})


@router.post("/admin/monitor/settings")
def admin_monitor_settings(
    request: Request,
    token: str = Form(""),
    chats: str = Form(""),
    backup_hour: int = Form(6),
    monitor_minutes: int = Form(60),
    api_base: str = Form("https://api.telegram.org"),
    clear_token: str = Form(""),
    db: Session = Depends(get_db),
):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    # Blank token field keeps the current token; the "очистить" checkbox clears it.
    tok: str | None
    if clear_token:
        tok = ""
    elif token.strip():
        tok = token.strip()
    else:
        tok = None
    appconfig.set_tg_config(db, token=tok, chats=chats, backup_hour=backup_hour,
                            monitor_minutes=monitor_minutes,
                            api_base=api_base.strip() or "https://api.telegram.org")
    flash(request, "Настройки бота сохранены (применятся в течение минуты)", "success")
    return RedirectResponse("/admin/monitor", status_code=HTTP_303_SEE_OTHER)


# --- admin: traffic -----------------------------------------------------
@router.get("/admin/traffic", response_class=HTMLResponse)
def admin_traffic(request: Request, period: str = "7", tab: str = "srv", db: Session = Depends(get_db)):
    admin = require_staff(request, db)
    if not admin:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    if period not in ("today", "7", "30") and not period.startswith("m:"):
        period = "7"
    ov = traffic_ops.overview(db, period)
    return render(request, "admin_traffic.html", user=admin, ov=ov, period=period,
                  tab="ppl" if tab == "ppl" else "srv", months=traffic_ops.months_back(3),
                  month_names=traffic_ops._MONTHS, updated=traffic_ops.last_updated(db),
                  protocol_labels=PROTOCOL_LABELS)


@router.post("/admin/traffic/collect")
def admin_traffic_collect(request: Request, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    try:
        info = traffic_ops.collect_traffic(db)
        flash(request, f"Трафик собран: серверов ответило {info['members_ok']}, не ответило {info['members_fail']}",
              "success" if not info["members_fail"] else "info")
    except Exception as e:
        log.exception("traffic collect failed")
        flash(request, f"Сбор трафика не удался: {e}", "error")
    return RedirectResponse("/admin/traffic", status_code=HTTP_303_SEE_OTHER)
