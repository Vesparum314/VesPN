"""The client side: dashboard, devices, their configs and subscriptions."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlalchemy.orm import Session
from starlette.status import HTTP_303_SEE_OTHER

from .. import appconfig
from ..config import settings
from ..db import get_db
from ..security import current_user
from ..web import flash, log, qr_data_uri, render
from .. import park
from .. import pool as pool_ops
from .. import subscription as sub_ops
from ..models import (
    PROTO_AWG, PROTO_NAIVE, PROTO_VLESS, PROTOCOL_LABELS, PROTOCOLS, ROUTE_ALL, ROUTE_ONE,
    RETIRE_NOSUB, ClientApp, Device, Route, User,
)

router = APIRouter()


# --- client dashboard ---------------------------------------------------
@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    user = current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)
    # Per protocol: the routes a new device can get right now (on, not blocked).
    by_proto = _new_device_routes(db, user)
    from .. import monitor

    states = monitor.client_states(db)
    acc: dict = {}
    cards = []
    for d in user.devices:
        rs = pool_ops.device_routes(db, d, acc)
        cards.append({"d": d, "routes": rs, "access": bool(rs), "live": device_live(d, rs, states)})
    # «Карта маршрутов»: every route the user may use, with the devices on each
    mine = [r for r in pool_ops.accessible_routes(db, user) if r.pool is not None]
    devs: dict[int, list[str]] = {}
    for c in cards:
        for r in c["routes"]:
            devs.setdefault(r.id, []).append(c["d"].name)
    cmap = park.client_map(mine, monitor.fresh_state(db), states, devs)
    idx = {r.id: i for i, r in enumerate(mine)}
    for c in cards:
        c["map"] = [idx[r.id] for r in c["routes"] if r.id in idx]
    return render(
        request, "dashboard.html",
        user=user, cards=cards, protocols=PROTOCOLS, protocol_labels=PROTOCOL_LABELS,
        outages=_outages(cards, states, by_proto), cmap=cmap, route_states={
            r.name: states.get(r.id, "ok").split("_")[0] for rs in by_proto.values() for r in rs},
        service_ready=bool(by_proto), by_proto={p: [r.name for r in rs] for p, rs in by_proto.items()},
        route_ids={r.name: r.id for rs in by_proto.values() for r in rs},
        desc=appconfig.proto_desc(db),
        apps=[{"protocol": a.protocol, "platform": a.platform, "platform_label": a.platform_label,
               "name": a.name, "version": a.version, "url": a.url, "note": a.note}
              for a in db.query(ClientApp).filter_by(enabled=True)
              .order_by(ClientApp.position, ClientApp.id).all()],
    )


def device_live(d, routes: list[Route], states: dict[int, str]) -> dict | None:
    """How a device works right now, by the last fresh check: {state: ok|warn|bad,
    text, ack}. A device on a subscription works while any of its routes does; a
    single-link one only through its own route. None = nothing known."""
    if not states or not routes:
        return None
    st = {r.id: states.get(r.id, "ok") for r in routes}
    if d.pinned or d.sub_fetched_at is None:
        s = st.get(d.route_id) if d.route_id in st else st[routes[0].id]
        base, ack = s.split("_")[0], s.endswith("_ack")
        text = {"ok": "работает", "warn": "работает с перебоями", "bad": "маршрут сейчас не работает"}[base]
        return {"state": base, "text": text + (" — уже чиним" if ack and base != "ok" else ""), "ack": ack}
    good = [rid for rid, s in st.items() if not s.startswith("bad")]
    if not good:
        ack = any(s.endswith("_ack") for s in st.values())
        return {"state": "bad", "text": "все маршруты сейчас не работают" + (" — уже чиним" if ack else ""), "ack": ack}
    if len(good) < len(st):
        return {"state": "ok", "text": f"работает · доступно маршрутов: {len(good)} из {len(st)}", "ack": False}
    return {"state": "ok", "text": "работает", "ack": False}


def _outages(cards: list[dict], states: dict[int, str], by_proto: dict) -> list[dict]:
    """Banners for routes that are down and carry this user's single-link devices:
    [{route, ack, devices: [names], alt: [route names that work]}]."""
    out: dict[int, dict] = {}
    for c in cards:
        d, live = c["d"], c["live"]
        if not live or live["state"] != "bad" or not (d.pinned or d.sub_fetched_at is None) or d.route is None:
            continue
        o = out.setdefault(d.route_id, {"route": d.route.name, "ack": states.get(d.route_id, "").endswith("_ack"),
                                        "devices": [], "alt": []})
        o["devices"].append(d.name)
        o["alt"] = sorted({r.name for rs in by_proto.values() for r in rs
                           if r.id != d.route_id and not states.get(r.id, "ok").startswith("bad")})
    return list(out.values())


def _new_device_routes(db: Session, user: User) -> dict[str, list[Route]]:
    """{protocol: routes a new device of it can use now}, protocols without any left out."""
    routes = pool_ops.accessible_routes(db, user)
    out: dict[str, list[Route]] = {}
    for p in PROTOCOLS:
        rs = [r for r in routes if r.pool is not None and not r.retiring
              and r.serves(p) and not r.proto_block_reason(p)]
        if rs:
            out[p] = rs
    return out


@router.post("/devices")
def create_device(
    request: Request,
    name: str = Form(...),
    protocol: str = Form(...),
    route_mode: str = Form(""),
    route_id: str = Form(""),
    db: Session = Depends(get_db),
):
    """VLESS/NaiveProxy: by default the device gets a subscription over every route of
    its protocol the owner may use (route_mode=all; route_id, if given, is the «home»
    route of its single link). route_mode=one / AmneziaWG: the chosen route only."""
    user = current_user(request, db)
    if not user:
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)
    name = name.strip()
    if not name or protocol not in PROTOCOLS:
        flash(request, "Укажите имя и протокол", "error")
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    mode = ROUTE_ONE if (protocol == PROTO_AWG or route_mode == ROUTE_ONE) else ROUTE_ALL
    usable = _new_device_routes(db, user).get(protocol, [])
    if not usable:
        flash(request, f"Для {PROTOCOL_LABELS.get(protocol, protocol)} сейчас нет доступного вам маршрута", "error")
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, int(route_id)) if route_id.strip().isdigit() else None
    if mode == ROUTE_ONE:
        if route is None or route not in usable:
            flash(request, "Выберите доступный вам маршрут этого протокола", "error")
            return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    elif route is None or route not in usable:
        route = usable[0]
    exists = db.query(Device).filter_by(user_id=user.id, name=name, protocol=protocol).first()
    if exists:
        flash(request, "Устройство с таким именем и протоколом уже есть", "error")
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    dev = Device(user_id=user.id, name=name, protocol=protocol, route_id=route.id, route_mode=mode)
    db.add(dev)
    db.commit()
    flash(request, f"Устройство «{name}» добавлено", "success")
    return RedirectResponse(f"/devices/{dev.id}", status_code=HTTP_303_SEE_OTHER)


@router.post("/devices/{device_id}/mode")
def device_set_mode(
    request: Request, device_id: int, route_mode: str = Form(""), route_id: str = Form(""),
    db: Session = Depends(get_db),
):
    """Switch a VLESS/NaiveProxy device between «every route» and «one route» — the
    same account and subscription URL; what the subscription lists and which pools
    carry the account follow (a background sync brings the servers in line)."""
    owned = _owned_device(request, db, device_id)
    if not owned:
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)
    user, device = owned
    if device.protocol == PROTO_AWG or route_mode not in (ROUTE_ALL, ROUTE_ONE):
        return RedirectResponse(f"/devices/{device_id}", status_code=HTTP_303_SEE_OTHER)
    usable = _new_device_routes(db, user).get(device.protocol, [])
    route = db.get(Route, int(route_id)) if route_id.strip().isdigit() else None
    if route_mode == ROUTE_ONE and (route is None or route not in usable):
        flash(request, "Выберите доступный вам маршрут", "error")
        return RedirectResponse(f"/devices/{device_id}", status_code=HTTP_303_SEE_OTHER)
    device.route_mode = route_mode
    if route is not None and route in usable:
        device.route_id = route.id
    db.commit()
    pool_ops.reconcile_pools_async(None)
    if route_mode == ROUTE_ONE:
        flash(request, f"Теперь только маршрут «{route.name}». Обновите подписку в приложении.", "success")
    else:
        flash(request, "Теперь подписка на все ваши маршруты. Обновите подписку в приложении.", "success")
    return RedirectResponse(f"/devices/{device_id}", status_code=HTTP_303_SEE_OTHER)


def _owned_device(request: Request, db: Session, device_id: int) -> tuple[User, Device] | None:
    user = current_user(request, db)
    if not user:
        return None
    device = db.get(Device, device_id)
    if not device or device.user_id != user.id:
        return None
    return user, device


@router.post("/devices/{device_id}/delete")
def delete_device(request: Request, device_id: int, db: Session = Depends(get_db)):
    owned = _owned_device(request, db, device_id)
    if not owned:
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)
    _, device = owned
    pool_ops.deprovision_device(db, device)  # best-effort node-side cleanup
    db.delete(device)
    db.commit()
    flash(request, "Устройство удалено", "success")
    return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)


@router.get("/devices/{device_id}", response_class=HTMLResponse)
def device_config(request: Request, device_id: int, db: Session = Depends(get_db)):
    owned = _owned_device(request, db, device_id)
    if not owned:
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)
    user, device = owned
    pool_ops.ensure_home_route(db, device)
    route = device.route
    routes_now = pool_ops.device_routes(db, device)
    cfg = None
    error = None
    try:
        if not routes_now:
            raise RuntimeError("нет доступа к маршруту устройства — удалите его и создайте новое "
                               "на доступном маршруте" if device.pinned else
                               "сейчас нет ни одного доступного вам маршрута этого протокола")
        cfg = pool_ops.issue_for_device(db, device)
    except RuntimeError as e:
        error = str(e)[0].upper() + str(e)[1:]
    except Exception as e:
        db.rollback()  # a failed flush leaves the session unusable for rendering
        error = f"Не удалось создать конфиг: {e}"
        log.exception("issue config failed")
    qr = qr_data_uri(cfg.payload) if cfg else None
    # AmneziaWG devices also get an iOS variant: a plain WireGuard-style .conf
    # (the iOS AmneziaWG app can't import the vpn:// string).
    ios_conf = ios_qr = None
    if cfg and device.protocol == PROTO_AWG:
        try:
            from ..awg import client_conf_from_vpn
            ios_conf = client_conf_from_vpn(cfg.payload)
            ios_qr = qr_data_uri(ios_conf)
        except Exception:
            log.exception("iOS .conf render failed")
    # VLESS devices also get a subscription: one URL that lists every way in and
    # follows gate changes by itself (app/subscription.py).
    sub = sub_qr = None
    sub_items: list[dict] = []
    if cfg and device.protocol in (PROTO_VLESS, PROTO_NAIVE):
        sub_ops.ensure_token(db, device)
        sub = sub_ops.sub_url(device, str(request.base_url))
        sub_qr = qr_data_uri(sub)
        sub_items = sub_ops.entries(db, device)
    from .. import monitor

    states = monitor.client_states(db)
    live = device_live(device, routes_now, states)
    alt = [r.name for r in _new_device_routes(db, user).get(device.protocol, [])
           if r.id != device.route_id and not states.get(r.id, "ok").startswith("bad")]
    return render(
        request, "device.html",
        user=user, device=device, route=route, cfg=cfg, qr=qr, error=error,
        live=live, alt_routes=alt,
        is_awg=(device.protocol == PROTO_AWG), is_naive=(device.protocol == PROTO_NAIVE),
        paused=bool(route and route.has(device.protocol) and not route.serves(device.protocol)),
        ios_conf=ios_conf, ios_qr=ios_qr,
        sub=sub, sub_qr=sub_qr, sub_items=sub_items,
        routes_now=routes_now, mode_routes=_new_device_routes(db, user).get(device.protocol, []),
        ROUTE_ALL=ROUTE_ALL, ROUTE_ONE=ROUTE_ONE,
    )


@router.post("/devices/{device_id}/sub/rotate")
def device_sub_rotate(request: Request, device_id: int, db: Session = Depends(get_db)):
    """New subscription URL; the old one stops working at once."""
    owned = _owned_device(request, db, device_id)
    if not owned:
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)
    _, device = owned
    sub_ops.rotate_token(db, device)
    flash(request, "Ссылка подписки перевыпущена — старая больше не работает. Добавьте новую в приложение.", "success")
    return RedirectResponse(f"/devices/{device_id}", status_code=HTTP_303_SEE_OTHER)


@router.get("/s/{token}")
def subscription(request: Request, token: str, format: str = "", db: Session = Depends(get_db)):
    """A device's subscription (no login: the token is the secret). Unknown token,
    wrong host or too many requests → a bare 404, so probing learns nothing."""
    from urllib.parse import urlparse

    not_found = Response(status_code=404)
    if settings.sub_base_url:
        want = (urlparse(settings.sub_base_url).hostname or "").lower()
        if (request.url.hostname or "").lower() != want:
            return not_found
    ip = request.client.host if request.client else "?"
    if not sub_ops.allow(ip):
        return not_found
    device = sub_ops.device_by_token(db, token)
    if device is None:
        return not_found
    # Remember that an app uses the subscription (shown on the device page). One write
    # per 10 minutes at most: apps refresh every few hours, retries come in bursts.
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    last = device.sub_fetched_at
    if last is not None and last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    if last is None or now - last > timedelta(minutes=10):
        device.sub_fetched_at = now
        db.commit()
    if device.retire_at is not None and device.retire_reason == RETIRE_NOSUB:
        # marked only because no app used the subscription — one does now
        device.retire_at = None
        device.retire_reason = None
        db.commit()
    items = sub_ops.entries(db, device)
    title = settings.sub_title or settings.brand_name
    hdrs = sub_ops.headers(device, db, title, settings.sub_update_hours)
    fmt = sub_ops.pick_format(request.headers.get("user-agent", ""), format)
    if fmt == sub_ops.FORMAT_SINGBOX:
        body = sub_ops.render_singbox(items)
        if body is not None:
            return Response(body, media_type="application/json", headers=hdrs)
    return Response(sub_ops.render_base64(items), media_type="text/plain; charset=utf-8", headers=hdrs)


@router.get("/devices/{device_id}/download")
def device_download(request: Request, device_id: int, fmt: str = "", db: Session = Depends(get_db)):
    owned = _owned_device(request, db, device_id)
    if not owned:
        return RedirectResponse("/login", status_code=HTTP_303_SEE_OTHER)
    _, device = owned
    pool_ops.ensure_home_route(db, device)
    try:
        cfg = pool_ops.issue_for_device(db, device)
    except Exception:
        db.rollback()
        return RedirectResponse(f"/devices/{device_id}", status_code=HTTP_303_SEE_OTHER)
    content = cfg.payload
    media = "text/plain"
    if device.protocol == PROTO_AWG:
        if fmt == "ios":
            # iOS AmneziaWG app imports a plain WireGuard-style .conf (not vpn://)
            from ..awg import client_conf_from_vpn
            try:
                content = client_conf_from_vpn(cfg.payload)
            except Exception:
                return RedirectResponse(f"/devices/{device_id}", status_code=HTTP_303_SEE_OTHER)
            fname = f"{device.node_identifier()}.conf"
        else:
            fname = f"{device.node_identifier()}.vpn"  # AmneziaVPN-app import file
    else:
        fname = f"{device.node_identifier()}.txt"
    return Response(
        content=content,
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )
