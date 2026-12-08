"""Admin: routes — entry, pools, protocols, «Применить», through a transit pool, NaiveProxy certs."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.status import HTTP_303_SEE_OTHER

from .. import jobs
from ..db import get_db
from ..web import flash, log, require_staff
from .. import chain as chain_ops
from .. import dns as dns_ops
from .. import pool as pool_ops
from ..models import (
    ALL_PROTOCOLS, DEFAULT_CLIENT_PORT, PROTO_NAIVE, PROTOCOL_LABELS, ROLE_GATE,
    Device, DnsProvider, ExitPool, GatePool, Group, NaiveCert, Node, Route, RouteProto,
    TransitPool,
)
from .common import (
    CERT_BUSY, CERT_ERR, CERT_LOCK, EntryError, gate_pool_of, resolve_entry, start_relay_jobs,
    start_transit_jobs,
)
from .admin_pools import admin_reconcile_pool

router = APIRouter()


@router.post("/admin/routes/{route_id}/cert")
def admin_route_cert(request: Request, route_id: int, db: Session = Depends(get_db)):
    """Issue (or renew) the certificate of the route's NaiveProxy hostname on the
    Hub (DNS-01) and push it to the pool's servers — in the background (1–2 min)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    rp = route.proto(PROTO_NAIVE) if route else None
    if rp is None:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    if not rp.client_host or rp.dns_provider is None:
        flash(request, "Сначала задайте NaiveProxy имя хоста и DNS-провайдер его зоны (адрес протокола)", "error")
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    import threading

    rp_id = rp.id
    with CERT_LOCK:
        if rp_id in CERT_BUSY:
            # A second issue would race the first one for the same TXT record.
            flash(request, f"Сертификат для {rp.client_host} уже выпускается — дождитесь окончания.", "error")
            return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
        CERT_BUSY.add(rp_id)
        CERT_ERR.pop(rp_id, None)

    def _work():
        from .. import naive
        from ..db import SessionLocal

        s = SessionLocal()
        try:
            r = s.get(RouteProto, rp_id)
            naive.ensure_cert(s, r, force=True)
            ok, errs = naive.push_pool(s, r.route.pool)
            log.info("naive cert %s: pushed to %d servers %s", r.client_host, ok, errs or "")
        except Exception as e:
            log.exception("naive cert issue failed")
            CERT_ERR[rp_id] = str(e)[:300]
        finally:
            s.close()
            with CERT_LOCK:
                CERT_BUSY.discard(rp_id)

    threading.Thread(target=_work, name="naive-cert", daemon=True).start()
    flash(request, f"Выпуск сертификата для {rp.client_host} запущен — 1–2 минуты, страница обновится "
                   f"сама; затем сертификат разошлётся на серверы пула.", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


# --- admin: routes ------------------------------------------------------
@router.get("/admin/routes", response_class=HTMLResponse)
def admin_routes(request: Request, db: Session = Depends(get_db)):
    # merged into «Парк»
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/routes/{route_id}/entry")
def admin_set_route_entry(
    request: Request, route_id: int, entry: str = Form(""), db: Session = Depends(get_db)
):
    """Move a route to another gate pool (or make it direct). Clients' configs
    don't change — only where their hostname/subscription points (DNS and relays
    of the new pool must be brought up)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    if route:
        try:
            gpid = resolve_entry(db, entry)
            if route.chain and gpid is None:
                raise EntryError("Маршрут через транзит входит только через гейты — «напрямую» ему нельзя")
            route.gate_pool_id = gpid
        except EntryError as e:
            db.rollback()
            flash(request, str(e), "error")
        else:
            note = ""
            if route.chain and route.chain_pinned:
                db.flush()
                if not route.gates:  # the pinned gate isn't in the new gate pool
                    route.chain_pinned = False
                    route.pin_gate_id = None
                    note = " Закреплённый гейт не в новом пуле — закрепление снято."
            db.commit()
            where = "напрямую" if route.is_direct else f"пул гейтов «{route.gate_pool.name}»"
            flash(request, f"Маршрут «{route.name}»: вход — {where}. Поднимите релей на гейтах.{note}", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/routes/{route_id}/pool")
def admin_set_route_pool(
    request: Request, route_id: int, pool_id: str = Form(""), db: Session = Depends(get_db)
):
    """Move a route to another (free) exit pool. The pool's identity is part of
    client configs: VLESS keeps its uuid but the link changes (subscriptions follow
    by themselves), AWG configs change — single links / AWG configs must be handed
    out again. Usually it's simpler to move SERVERS between pools instead."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    pool = db.get(ExitPool, int(pool_id)) if pool_id.strip().isdigit() else None
    if route and pool and pool.id != route.pool_id:
        if pool.routes:
            flash(request, f"Пул выходов «{pool.name}» уже занят маршрутом «{pool.routes[0].name}»", "error")
        else:
            route.pool_id = pool.id
            db.commit()
            flash(request, f"«{route.name}»: выходы — пул «{pool.name}». Нажмите «Применить». Одиночные "
                           f"VLESS-ссылки и AWG-конфиги устройств маршрута изменятся (подписки — сами).",
                  "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/routes/{route_id}/gates")
def admin_add_route_gate(
    request: Request, route_id: int, gate_id: str = Form(""), db: Session = Depends(get_db)
):
    """Add a gate to the route's gate pool (creating the pool for a direct route)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    gate = db.get(Node, int(gate_id)) if gate_id.strip().isdigit() else None
    if route and gate and gate.role == ROLE_GATE:
        if route.gate_pool_id is None:
            route.gate_pool_id = gate_pool_of(db, gate).id
        else:
            gate.gate_pool_id = route.gate_pool_id
        db.commit()
        flash(request, f"«{gate.name}» → пул гейтов «{route.gate_pool.name}». Поднимите на нём релей.", "success")
    elif route:
        flash(request, "Выберите gate-сервер", "error")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/routes/{route_id}/toggle")
def admin_toggle_route(request: Request, route_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    if route:
        route.enabled = not route.enabled
        db.commit()
        pool_ops.reconcile_pools_async(None)  # access changed: accounts on/off the servers
        flash(request, f"Маршрут «{route.name}» {'включён' if route.enabled else 'выключен'}", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/routes/{route_id}/groups")
def admin_set_route_groups(
    request: Request, route_id: int,
    group_ids: list[int] = Form(default=[]),
    db: Session = Depends(get_db),
):
    """Set which access groups may use this route (empty = nobody)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    if route:
        route.groups = db.query(Group).filter(Group.id.in_(group_ids)).all() if group_ids else []
        db.commit()
        pool_ops.reconcile_pools_async(None)  # access changed: accounts on/off the servers
        flash(request, f"Доступ к «{route.name}»: групп — {len(route.groups)}", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/routes/{route_id}/delete")
def admin_delete_route(request: Request, route_id: int, announce: str = Form(""),
                       db: Session = Depends(get_db)):
    staff = require_staff(request, db)
    if not staff:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    if route:
        if announce == "1" and route.groups:
            # The «before you delete» dialog: tell the route's people for 3 days.
            from datetime import datetime, timedelta, timezone

            from ..models import Announcement

            db.add(Announcement(
                text=f"Маршрут «{route.name}» закрыт. Если устройство перестало подключаться — "
                     f"добавьте новое на странице «Мои устройства» с другим маршрутом.",
                active=True, created_by=staff.id, groups=list(route.groups),
                expires_at=datetime.now(timezone.utc) + timedelta(days=3)))
        # SQLite doesn't enforce ON DELETE SET NULL — unlink devices by hand so
        # they show «маршрут не выбран» instead of pointing at a ghost.
        db.query(Device).filter(Device.route_id == route.id).update(
            {Device.route_id: None}, synchronize_session=False
        )
        transits = list(route.transits) if route.chain else []
        gates = list(route.pool_gates) if route.chain else []
        db.delete(route)
        db.commit()
        flash(request, "Маршрут удалён (пулы и серверы остались)", "success")
        if transits:
            # The route's forward on its transit servers goes (their own services stay).
            start_transit_jobs(request, db, transits)
        gp = db.get(GatePool, gates[0].gate_pool_id) if gates and gates[0].gate_pool_id else None
        if gp is not None and gp.routes and not pool_ops.gate_pool_problem(db, gp.id):
            start_relay_jobs(request, db, gp.gates, gp.name)  # the route leaves their relay
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/routes/{route_id}/provision_relay")
def admin_provision_relay(request: Request, route_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    if route and route.gates and route.pool:
        start_relay_jobs(request, db, route.gates, route.gate_pool.name)
    elif route:
        flash(request, "У маршрута должны быть гейты и пул выходов (прямому маршруту релей не нужен)", "error")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


def _after_proto_change(request: Request, db: Session, route: Route) -> str:
    """After a protocol was paused/resumed/removed: sync the pool's servers (drop or
    restore accounts) and rebuild the relay of the gate pool — in the background."""
    import threading

    pool_id = route.pool_id
    if pool_id and route.pool and route.pool.members:
        def _sync():
            from ..db import SessionLocal

            s = SessionLocal()
            try:
                p = s.get(ExitPool, pool_id)
                if p is not None:
                    pool_ops.reconcile_pool(s, p)
            except Exception:
                log.exception("reconcile after protocol change failed")
            finally:
                s.close()

        threading.Thread(target=_sync, name="proto-sync", daemon=True).start()
    if route.chain and route.transits and not route.chain_problem:
        start_transit_jobs(request, db, route.transits)
    gates = route.pool_gates if route.chain else route.gates
    if route.gate_pool and gates:
        problem = pool_ops.gate_pool_problem(db, route.gate_pool_id)
        if problem:
            return f"релей не пересобран: {problem}"
        start_relay_jobs(request, db, gates, route.gate_pool.name)
        return "серверы синхронизируются, релей пересобирается"
    return "серверы синхронизируются"


def _add_proto(db: Session, route: Route, protocol: str) -> None:
    """Add `protocol` to the route (flushed). A chain gets the protocol's chain port
    and a client port the gates can take."""
    if route.chain:
        route.protos.append(RouteProto(protocol=protocol, enabled=True))
        db.flush()
        chain_ops.assign_chain_ports(db, route)
        chain_ops.set_client_ports(db, route, DEFAULT_CLIENT_PORT)
        return
    db.add(RouteProto(route_id=route.id, protocol=protocol, enabled=True,
                      client_port=None if route.is_direct else DEFAULT_CLIENT_PORT))
    db.flush()


@router.post("/admin/routes/{route_id}/protos/add")
def admin_route_proto_add(
    request: Request, route_id: int, protocol: str = Form(""), db: Session = Depends(get_db)
):
    """Add a protocol to the route. It goes onto the servers with «Применить»."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    if route and protocol in ALL_PROTOCOLS and not route.has(protocol):
        _add_proto(db, route, protocol)
        db.commit()
        flash(request, f"«{route.name}»: добавлен {PROTOCOL_LABELS[protocol]}. Задайте адрес и нажмите "
                       f"«Применить» — протокол встанет на серверы, гейты пересоберут релей.", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/routes/{route_id}/protos/{protocol}/toggle")
def admin_route_proto_toggle(
    request: Request, route_id: int, protocol: str, db: Session = Depends(get_db)
):
    """The protocol switch of a route (every route shows all three):
    - off → on: a protocol the route doesn't have is added; a paused one resumes;
    - on → off: with devices on it — paused (configs stay; the gate stops
      forwarding it, servers drop its accounts, subscriptions leave it out);
      without devices — removed from the route (nothing to keep)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    if not route or protocol not in ALL_PROTOCOLS:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    label = PROTOCOL_LABELS[protocol]
    rp = route.proto(protocol)
    if rp is None:
        _add_proto(db, route, protocol)
        db.commit()
        db.refresh(route)
        flash(request, f"«{route.name}»: {label} включён. Задайте адрес и нажмите «Применить» — "
                       f"протокол встанет на серверы, гейты пересоберут релей.", "success")
    elif not rp.enabled:
        rp.enabled = True
        db.commit()
        flash(request, f"«{route.name}»: {label} снова включён; {_after_proto_change(request, db, route)}.",
              "success")
    else:
        used = db.query(Device).filter(Device.route_id == route.id, Device.protocol == protocol).count()
        if used:
            rp.enabled = False
            what = f"на паузе — конфиги {used} устр. сохранены"
        else:
            db.delete(rp)
            what = "выключен"
        db.commit()
        db.refresh(route)
        flash(request, f"«{route.name}»: {label} {what}; {_after_proto_change(request, db, route)}.", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/routes/{route_id}/protos/{protocol}/delete")
def admin_route_proto_delete(
    request: Request, route_id: int, protocol: str, db: Session = Depends(get_db)
):
    """Remove a paused protocol that no device of the route uses. It stays installed
    on the servers (harmless) until they are reinstalled."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    rp = route.proto(protocol) if route else None
    if rp is None:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    used = db.query(Device).filter(Device.route_id == route.id, Device.protocol == protocol).count()
    if rp.enabled:
        flash(request, f"Сначала приостановите {rp.label} на «{route.name}»", "error")
    elif used:
        flash(request, f"{rp.label} на «{route.name}» используют устройства ({used}) — удалить нельзя; "
                       f"он может оставаться приостановленным", "error")
    else:
        db.delete(rp)
        db.commit()
        flash(request, f"«{route.name}»: {PROTOCOL_LABELS.get(protocol, protocol)} убран из маршрута", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/routes/{route_id}/protos/{protocol}/address")
def admin_route_proto_address(
    request: Request, route_id: int, protocol: str, client_host: str = Form(""),
    client_port: str = Form(""), dns_provider_id: str = Form(""), db: Session = Depends(get_db),
):
    """What client configs name for this protocol of the route: hostname
    (optionally kept in sync with a DNS provider) and port. Already issued configs
    keep what they had until re-issued; subscriptions update by themselves."""
    from .. import journal

    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    rp = route.proto(protocol) if route else None
    if rp is None:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    host = client_host.strip().rstrip(".").lower()
    port = int(client_port) if client_port.strip().isdigit() else None
    p = db.get(DnsProvider, int(dns_provider_id)) if dns_provider_id.strip().isdigit() else None
    if port is not None and not 1 <= port <= 65535:
        flash(request, "Порт — от 1 до 65535", "error")
    elif p and not host:
        flash(request, "Для DNS-синхронизации укажите имя хоста", "error")
    elif p and host != p.zone and not host.endswith("." + p.zone):
        flash(request, f"Имя {host} не в зоне {p.zone} провайдера «{p.name}»", "error")
    else:
        rp.client_host = host
        rp.client_port = port
        rp.dns_provider_id = p.id if p else None
        db.commit()
        msg = f"«{route.name}» · {rp.label}: {rp.host or '—'}:{rp.port}"
        st = {}
        if p:
            st = dns_ops.sync_proto(db, rp, journal.live_gate_ids(db), force=True)
            msg += (f"; DNS → {', '.join(st.get('ips', []))}" if not st.get("error")
                    else f"; DNS не обновлён: {st['error']}")
        if not route.is_direct:
            msg += ". На гейтах это вступит в силу после «Применить»"
        flash(request, msg, "error" if st.get("error") else "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/routes/{route_id}/apply")
def admin_route_apply(request: Request, route_id: int, db: Session = Depends(get_db)):
    """«Применить»: bring the route's servers to its protocols (new servers are
    installed, deployed ones only get what's missing — nothing working is
    reinstalled) and rebuild the relay on its gates. Background jobs per node."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    if not route:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    pool = route.pool
    nrp = route.proto(PROTO_NAIVE)
    if route.chain and route.chain_problem:
        flash(request, f"Путь «{route.name}» через транзит не собран: {route.chain_problem}", "error")
    elif pool is None or not pool.members:
        flash(request, f"В пуле выходов маршрута «{route.name}» нет серверов", "error")
    elif not route.protos:
        flash(request, f"У маршрута «{route.name}» нет протоколов", "error")
    elif nrp is not None and (not nrp.client_host or db.get(NaiveCert, nrp.client_host.lower()) is None):
        flash(request, "Сначала задайте NaiveProxy имя хоста и выпустите сертификат — "
                       "без него NaiveProxy на серверах не запустить", "error")
    else:
        def _do(db: Session, node: Node) -> str:
            deployed = node.has_xui or node.key_installed
            info = pool_ops.provision_pool_exit(db, node, only_missing=deployed)
            rec = info.get("reconcile", {})
            verb = "Приведён к маршруту" if deployed else "Развёрнут"
            return (f"{verb}: {', '.join(info['installed']) or '—'}; "
                    f"синхронизация {'ok' if rec.get('ok') else rec.get('error', '—')}"
                    + (f"; {info['relay']}" if info.get("relay") else "")
                    + (f"; {info['transit']}" if info.get("transit") else ""))

        started, busy = [], []
        for n in pool.members:
            (started if jobs.start_node_job(db, n, "provision", _do) else busy).append(n.name)
        if started:
            flash(request, f"«{route.name}»: раскатка на {', '.join(started)} запущена в фоне.", "success")
        if busy:
            flash(request, f"Уже идёт операция: {', '.join(busy)} — дождитесь завершения.", "error")
        if route.chain:
            # transit servers: the forward to the pool on the route's transit ports
            # (independent of the exits' rollout — it only needs their addresses).
            start_transit_jobs(request, db, route.transits)
        if not route.is_direct:
            problem = pool_ops.gate_pool_problem(db, route.gate_pool_id)
            gates = route.pool_gates if route.chain else route.gates
            if problem:
                flash(request, f"Релей пула гейтов «{route.gate_pool.name}» не собрать: {problem}", "error")
            else:
                start_relay_jobs(request, db, gates, route.gate_pool.name)
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


# --- admin: routes through a transit pool (gate → transit → server pool) -------
@router.post("/admin/routes/{route_id}/transit")
def admin_route_transit(
    request: Request, route_id: int, transit_pool_id: str = Form(""), db: Session = Depends(get_db)
):
    """Send the route through a transit pool, another one, or straight from the gates
    to its server pool. Clients' configs don't change (they dial the gates); the
    gates rebuild their relay, the transit servers involved get (or lose) the
    forward. Through a transit the route gets transit ports (one per protocol)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    if route is None:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    tp = db.get(TransitPool, int(transit_pool_id)) if transit_pool_id.strip().isdigit() else None
    if tp is not None and route.is_direct:
        flash(request, "Через транзит маршрут идёт только от гейтов — сначала задайте ему пул гейтов", "error")
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    if (tp.id if tp else None) == route.transit_pool_id:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    before = list(route.transits)
    route.transit_pool_id = tp.id if tp else None
    if tp is None or (route.chain_pinned and route.pin_transit_id not in {n.id for n in tp.members}):
        route.chain_pinned, route.pin_transit_id = False, None
    db.flush()
    db.refresh(route)
    if tp is not None:
        chain_ops.assign_chain_ports(db, route)
    db.commit()
    db.refresh(route)
    flash(request, (f"«{route.name}» идёт через пул транзита «{tp.name}» (порты {chain_ops.ports_note(route)})"
                    if tp else f"«{route.name}» идёт от гейтов прямо на пул выходов"), "success")
    affected = {n.id: n for n in before + list(route.transits)}
    if affected:
        start_transit_jobs(request, db, list(affected.values()))
    if route.gate_pool and route.pool_gates and not pool_ops.gate_pool_problem(db, route.gate_pool_id):
        start_relay_jobs(request, db, route.pool_gates, route.gate_pool.name)
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/routes/{route_id}/chain")
def admin_route_chain(
    request: Request, route_id: int, pinned: bool = Form(False),
    pin_gate_id: str = Form(""), pin_transit_id: str = Form(""), db: Session = Depends(get_db),
):
    """Pin a route through a transit to one gate and one transit server (or unpin).
    Pinning changes only where the gates send clients — the relay of the gate pool
    is rebuilt right away."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    route = db.get(Route, route_id)
    if route is None or not route.chain:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    gid = int(pin_gate_id) if pin_gate_id.strip().isdigit() else None
    tid = int(pin_transit_id) if pin_transit_id.strip().isdigit() else None
    if not (bool(pinned) != bool(route.chain_pinned)
            or (pinned and (gid != route.pin_gate_id or tid != route.pin_transit_id))):
        flash(request, "Ничего не изменилось", "success")
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    if pinned:
        problem = chain_ops.check_pin(route, gid, tid)
        if problem:
            flash(request, problem, "error")
            return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
        route.chain_pinned, route.pin_gate_id, route.pin_transit_id = True, gid, tid
    else:
        route.chain_pinned = False
    db.commit()
    db.refresh(route)
    flash(request, f"«{route.name}»: " + (f"закреплён: {route.hops}" if route.chain_pinned else "закрепление снято"),
          "success")
    if route.gate_pool and route.pool_gates and not route.chain_problem:
        problem = pool_ops.gate_pool_problem(db, route.gate_pool_id)
        if problem:
            flash(request, f"Релей не пересобран: {problem}", "error")
        else:
            start_relay_jobs(request, db, route.pool_gates, route.gate_pool.name)
        _sync_route_dns(db, route)
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


def _sync_route_dns(db: Session, route: Route) -> None:
    """Point the route's managed hostnames at its (possibly changed) entry gates now."""
    from .. import journal

    try:
        live = journal.live_gate_ids(db)
        for rp in route.protos:
            if rp.dns_provider_id:
                dns_ops.sync_proto(db, rp, live, force=True)
    except Exception:
        log.exception("DNS sync after a transit change failed")


@router.post("/admin/routes/{route_id}/reconcile")
def admin_route_reconcile(request: Request, route_id: int, db: Session = Depends(get_db)):
    route = db.get(Route, route_id)
    if not require_staff(request, db) or not route or not route.pool:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    return admin_reconcile_pool(request, route.pool_id, db)
