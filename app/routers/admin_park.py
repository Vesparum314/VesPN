"""Admin: «Парк» — the fleet page and route creation (ordinary and chains)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.status import HTTP_303_SEE_OTHER

from .. import fleetkey
from ..db import get_db
from ..web import flash, render, require_staff
from .. import chain as chain_ops
from .. import dns as dns_ops
from .. import pool as pool_ops
from ..models import (
    ALL_PROTOCOLS, DEFAULT_CLIENT_PORT, DNS_KINDS, PROTOCOL_LABELS, ROLE_EXIT, ROLE_GATE,
    Device, DnsProvider, ExitPool, GatePool, Group, Node, Route, RouteProto, TransitPool,
)
from .common import CERT_BUSY, CERT_ERR, EntryError, resolve_entry

router = APIRouter()


# --- admin: park (gates + exits + routes, merged into one page) ---------
@router.get("/admin/park", response_class=HTMLResponse)
def admin_park(request: Request, db: Session = Depends(get_db)):
    admin = require_staff(request, db)
    if not admin:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    routes = db.query(Route).order_by(Route.name).all()
    all_nodes = db.query(Node).order_by(Node.id).all()
    gate_pools = db.query(GatePool).order_by(GatePool.name).all()
    # Unassigned servers: exits outside any server pool (but not in a transit pool —
    # that's a place too), gates outside any gate pool.
    transit_ids = chain_ops.transit_node_ids(db)
    transit_pools = db.query(TransitPool).order_by(TransitPool.name).all()
    orphans = [
        n for n in all_nodes
        if (n.role == ROLE_EXIT and n.pool_id is None and n.id not in transit_ids)
        or (n.role == ROLE_GATE and n.gate_pool_id is None)
    ]
    free_gates = [n for n in all_nodes if n.role == ROLE_GATE and n.gate_pool_id is None]
    groups = db.query(Group).order_by(Group.name).all()
    exit_pools = db.query(ExitPool).order_by(ExitPool.name).all()
    rps = [rp for r in routes for rp in r.protos]
    dev_counts: dict[tuple[int, str], int] = {}
    for rid, proto in db.query(Device.route_id, Device.protocol).filter(Device.route_id.isnot(None)).all():
        dev_counts[(rid, proto)] = dev_counts.get((rid, proto), 0) + 1
    from .. import park

    gst = park.gate_states(db)
    crt = park.certs(db, routes)
    gp_problems = {gp.id: pool_ops.gate_pool_problem(db, gp.id) for gp in gate_pools if gp.routes}
    health = {r.id: park.route_health(r, gst, crt) for r in routes}
    gates_all = [n for n in all_nodes if n.role == ROLE_GATE and n.gate_pool_id is not None]
    exits_all = [n for n in all_nodes if n.role == ROLE_EXIT]
    pool_names = {ep.id: ep.name for ep in exit_pools}
    tp_names = {tp.id: tp.name for tp in transit_pools}
    from .. import monitor

    mon = park.monitor_view(monitor.get_state(db), routes, health)
    on = [r for r in routes if r.enabled]
    summary = {
        "routes_on": len(on),
        "routes_ok": sum(1 for r in on if mon["states"][r.id] == "ok"),
        "routes_bad": [r.name for r in on if mon["states"][r.id] == "bad"],
        "exits": len(exits_all),
        "synced": sum(1 for n in exits_all if n.sync_state == "synced"),
        "pending": sum(1 for n in exits_all if n.sync_state == "pending" and (n.pool_id or n.id in transit_ids)),
        "drifted": sum(1 for n in exits_all if n.sync_state in ("drifted", "unreachable")),
        "jobs": sum(1 for n in all_nodes if n.job_running),
        "problems": sum(1 for r in routes if mon["states"][r.id] in ("warn", "bad")),
    }
    return render(request, "admin_park.html", user=admin, routes=routes, orphans=orphans,
                  mon=mon, summary=summary,
                  exits_all=exits_all, pool_names=pool_names, tp_names=tp_names,
                  transit_ids=transit_ids, transit_pools=transit_pools,
                  scheme=park.scheme(routes, gate_pools, transit_pools, exit_pools, mon, gst),
                  free_gates=free_gates, gate_pools=gate_pools, groups=groups,
                  exit_pools=exit_pools,
                  free_exit_pools=[p for p in exit_pools if not p.routes],
                  gate_pool_problems=gp_problems,
                  dns_providers=db.query(DnsProvider).order_by(DnsProvider.name).all(),
                  dns_kinds=DNS_KINDS,
                  dns_states={rp.id: dns_ops.get_state(db, rp.id) for rp in rps if rp.dns_provider_id},
                  naive_certs=crt, cert_busy=set(CERT_BUSY), cert_err=dict(CERT_ERR),
                  dev_counts=dev_counts,
                  gst=gst, gate_tip=park.gate_tip, health=health,
                  ready={r.id: park.readiness(r, crt, gp_problems.get(r.gate_pool_id, "")) for r in routes},
                  attention=park.attention(routes, gate_pools, orphans, gst, crt, set(CERT_BUSY)),
                  broken=[r for r in routes if health[r.id]["state"] == "bad"],
                  # scheme: pools in the order of the routes using them (fewer crossing wires)
                  scheme_gp=_in_route_order(gate_pools, [r.gate_pool for r in routes]),
                  scheme_ep=_in_route_order(exit_pools, [r.pool for r in routes]),
                  dev_total={r.id: sum(n for (rid, _), n in dev_counts.items() if rid == r.id) for r in routes},
                  live_ids={gid for gid, st in gst.items() if st["live"]},
                  gates_live=sum(1 for g in gates_all if gst.get(g.id, {}).get("live", True)),
                  gates_total=len(gates_all),
                  protocols=ALL_PROTOCOLS, protocol_labels=PROTOCOL_LABELS,
                  fleet_pub=fleetkey.public_line(db), fleet_fp=fleetkey.fingerprint(db),
                  test_result=request.session.pop("_test", None))


def _in_route_order(pools: list, used: list) -> list:
    """`pools` reordered: first as the routes use them, then the unused ones."""
    out = []
    for p in used + pools:
        if p is not None and p not in out:
            out.append(p)
    return out


@router.post("/admin/park/route")
def admin_park_create_route(
    request: Request, name: str = Form(...), entry: str = Form(""),
    protocols: list[str] = Form(default=[]), pool_id: str = Form(""),
    transit_pool_id: str = Form(""), client_port: str = Form(str(DEFAULT_CLIENT_PORT)),
    vless_port: int = Form(17771), awg_port: int = Form(17772),
    db: Session = Depends(get_db),
):
    """Create a route = exit pool (a free one, or a fresh empty pool named after
    the route) + entry (gate pool / gate / direct) + optionally a transit pool in
    between + the protocols it runs. An exit pool belongs to one route; gate and
    transit pools may carry several."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    name = name.strip()
    protos = [p for p in ALL_PROTOCOLS if p in set(protocols)]
    pool = db.get(ExitPool, int(pool_id)) if pool_id.strip().isdigit() else None
    tp = db.get(TransitPool, int(transit_pool_id)) if transit_pool_id.strip().isdigit() else None
    if not name:
        flash(request, "Укажите имя маршрута", "error")
    elif db.query(Route).filter_by(name=name).first() or (
        pool is None and db.query(ExitPool).filter_by(name=name).first()
    ):
        flash(request, "Имя уже занято", "error")
    elif not protos:
        flash(request, "Выберите хотя бы один протокол", "error")
    elif pool_id.strip() and pool is None:
        flash(request, "Пул выходов не найден", "error")
    elif transit_pool_id.strip() and tp is None:
        flash(request, "Пул транзита не найден", "error")
    elif pool is not None and pool.routes:
        flash(request, f"Пул выходов «{pool.name}» уже занят маршрутом «{pool.routes[0].name}»", "error")
    else:
        try:
            gpid = resolve_entry(db, entry)
            if tp is not None and gpid is None:
                raise EntryError("Через транзит маршрут идёт только от гейтов — выберите пул гейтов или гейт")
        except EntryError as e:
            db.rollback()
            flash(request, str(e), "error")
        else:
            if pool is None:
                pool = pool_ops.create_pool(db, name, vless_port=vless_port, awg_port=awg_port)
            route = Route(name=name, gate_pool_id=gpid, pool_id=pool.id, transit_pool_id=tp.id if tp else None)
            db.add(route)
            db.flush()
            ok_port = client_port.strip().isdigit() and 0 < int(client_port) < 65536
            cport = int(client_port) if ok_port else DEFAULT_CLIENT_PORT
            if tp is None:
                for p in protos:
                    db.add(RouteProto(route_id=route.id, protocol=p, enabled=True,
                                      client_port=None if gpid is None else cport))
            else:
                for p in protos:
                    route.protos.append(RouteProto(protocol=p, enabled=True))
                db.flush()
                db.refresh(route)
                chain_ops.assign_chain_ports(db, route)
                chain_ops.set_client_ports(db, route, cport)
            db.commit()
            labels = " + ".join(PROTOCOL_LABELS[p] for p in protos)
            via = f" через пул транзита «{tp.name}» (порты {chain_ops.ports_note(route)})" if tp else ""
            flash(request, f"Маршрут «{name}» ({labels}) создан{via}. Дальше: выходы в пул «{pool.name}», "
                           f"адреса протоколов, доступ — и «Применить».", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


# --- rename ---------------------------------------------------------------------
_RENAME = {"node": (Node, "сервер"), "route": (Route, "маршрут"), "exitpool": (ExitPool, "пул выходов"),
           "gatepool": (GatePool, "пул гейтов"), "transitpool": (TransitPool, "пул транзита"),
           "group": (Group, "группа"), "dns": (DnsProvider, "DNS-провайдер")}


@router.post("/admin/rename")
def admin_rename(request: Request, kind: str = Form(...), id: int = Form(...), name: str = Form(...),
                 back: str = Form("/admin/park"), db: Session = Depends(get_db)):
    """Rename a server, route, pool, group or DNS provider. Names are labels: configs,
    accounts and relays go by ids and addresses. Only what shows a name moves along:
    the relay daemon on the gates names its server pools (exit pool, chain route) in
    its log, which the monitor reads — those gates get the relay rebuilt. A route's
    own pool (created under the route's name) is renamed with it."""
    from .common import start_relay_jobs, start_transit_jobs

    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    back = back if back.startswith("/admin/") else "/admin/park"
    go = RedirectResponse(back, status_code=HTTP_303_SEE_OTHER)
    if kind == "egress":  # the country an exit goes out in, by hand (empty = detect again)
        node = db.get(Node, id)
        code = name.strip().upper()
        if node is None:
            return go
        if code in ("", "АВТО", "AUTO"):
            node.egress_manual, node.egress_checked_at = False, None
            flash(request, f"«{node.name}»: страна выхода определится при следующей проверке", "success")
        elif len(code) == 2 and code.isascii() and code.isalpha():
            node.egress_country, node.egress_manual = code, True
            flash(request, f"«{node.name}»: страна выхода — {code} (задана вручную)", "success")
        else:
            flash(request, "Страна — двухбуквенный код (NL, DE…) или пусто, чтобы определить заново", "error")
        db.commit()
        return go
    model, what = _RENAME.get(kind, (None, ""))
    obj = db.get(model, id) if model else None
    name = " ".join(name.split())
    if obj is None:
        flash(request, "Не найдено", "error")
        return go
    old = obj.name
    if not name or len(name) > 64:
        flash(request, "Имя — от 1 до 64 символов", "error")
        return go
    if name == old:
        return go
    if db.query(model).filter(model.name == name, model.id != obj.id).first():
        flash(request, f"Имя «{name}» уже занято", "error")
        return go
    obj.name = name
    relay_gates: dict[int, Node] = {}
    transits: dict[int, Node] = {}
    extra = ""
    if kind == "route":
        pool = obj.pool
        if pool is not None and pool.name == old and not db.query(ExitPool).filter(
                ExitPool.name == name, ExitPool.id != pool.id).first():
            pool.name = name
            extra = " (и его пул выходов)"
        if obj.chain:
            relay_gates.update({g.id: g for g in obj.pool_gates})
            transits.update({t.id: t for t in obj.transits})
        elif pool is not None and extra:
            relay_gates.update({g.id: g for g in obj.pool_gates})
    elif kind == "exitpool":
        for r in obj.routes:
            if r.chain:  # its transit servers name the pool in their log
                transits.update({t.id: t for t in r.transits})
            else:
                relay_gates.update({g.id: g for g in r.pool_gates})
    elif kind == "transitpool":  # the gates name the transit pool in their log
        for r in obj.routes:
            relay_gates.update({g.id: g for g in r.pool_gates})
    db.commit()
    flash(request, f"{what[0].upper() + what[1:]} «{old}» → «{name}»{extra}", "success")
    gps: dict[int, list[Node]] = {}
    for g in relay_gates.values():
        if g.gate_pool_id and not pool_ops.gate_pool_problem(db, g.gate_pool_id):
            gps.setdefault(g.gate_pool_id, []).append(g)
    for gpid, gates in gps.items():
        gp = db.get(GatePool, gpid)
        start_relay_jobs(request, db, gates, gp.name if gp else "")
    if transits:
        start_transit_jobs(request, db, list(transits.values()))
    return go
