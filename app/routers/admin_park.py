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
    Device, DnsProvider, ExitPool, GatePool, Group, Node, Route, RouteProto,
)
from .common import CERT_BUSY, CERT_ERR, EntryError, int_ids, resolve_entry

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
    # Unassigned servers: exits outside any server pool (but not an exit1 of a
    # chain — that's its place), gates outside any gate pool.
    transit_ids = chain_ops.transit_node_ids(db)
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
    # exit2 of a new chain: a server outside any pool, or alone in a pool no route uses.
    pool_free = {ep.id: (not ep.routes and len(ep.members) <= 1) for ep in exit_pools}
    exit2_free = [n for n in exits_all if n.pool_id is None or pool_free.get(n.pool_id)]
    chains_of: dict[int, list[str]] = {}  # exit1 server id -> names of its chains
    for r in routes:
        for t in (r.transits if r.chain else []):
            chains_of.setdefault(t.id, []).append(r.name)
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
                  exits_all=exits_all, exit2_free=exit2_free, pool_names=pool_names,
                  transit_ids=transit_ids, chains_of=chains_of,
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
    client_port: str = Form(str(DEFAULT_CLIENT_PORT)),
    vless_port: int = Form(17771), awg_port: int = Form(17772),
    kind: str = Form(""), exit2_id: str = Form(""), transit_ids: list[str] = Form(default=[]),
    pinned: bool = Form(False), pin_gate_id: str = Form(""), pin_transit_id: str = Form(""),
    db: Session = Depends(get_db),
):
    """Create a route = exit pool (a free one, or a fresh empty pool named after
    the route) + entry (gate pool / gate / direct) + the protocols it runs. An exit
    pool belongs to one route; a gate pool may front several.

    `kind=chain`: a chain route gate → exit1 → exit2 (app/chain.py) — exit2 is one
    free server (its pool is made for the route), exit1 any exits (regular exits of
    other routes and/or servers only for chains), optionally all three pinned."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    if kind == "chain":
        return _create_chain_route(
            request, db, name.strip(), entry, [p for p in ALL_PROTOCOLS if p in set(protocols)],
            client_port, vless_port, awg_port, exit2_id, transit_ids, pinned, pin_gate_id, pin_transit_id)
    name = name.strip()
    protos = [p for p in ALL_PROTOCOLS if p in set(protocols)]
    pool = db.get(ExitPool, int(pool_id)) if pool_id.strip().isdigit() else None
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
    elif pool is not None and pool.routes:
        flash(request, f"Пул выходов «{pool.name}» уже занят маршрутом «{pool.routes[0].name}»", "error")
    else:
        try:
            gpid = resolve_entry(db, entry)
        except EntryError as e:
            db.rollback()
            flash(request, str(e), "error")
        else:
            if pool is None:
                pool = pool_ops.create_pool(db, name, vless_port=vless_port, awg_port=awg_port)
            route = Route(name=name, gate_pool_id=gpid, pool_id=pool.id)
            db.add(route)
            db.flush()
            ok_port = client_port.strip().isdigit() and 0 < int(client_port) < 65536
            cport = int(client_port) if ok_port else DEFAULT_CLIENT_PORT
            for p in protos:
                db.add(RouteProto(route_id=route.id, protocol=p, enabled=True,
                                  client_port=None if gpid is None else cport))
            db.commit()
            labels = " + ".join(PROTOCOL_LABELS[p] for p in protos)
            flash(request, f"Маршрут «{name}» ({labels}) создан. Дальше: выходы в пул «{pool.name}», "
                           f"адреса протоколов, доступ — и «Применить».", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


def _create_chain_route(
    request: Request, db: Session, name: str, entry: str, protos: list[str], client_port: str,
    vless_port: int, awg_port: int, exit2_id: str, transit_ids: list[str], pinned: bool,
    pin_gate_id: str, pin_transit_id: str,
):
    go = RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    exit2 = db.get(Node, int(exit2_id)) if exit2_id.strip().isdigit() else None
    tids = int_ids(transit_ids)
    transits = [n for n in (db.get(Node, i) for i in tids) if n is not None]
    err = ""
    if not name:
        err = "Укажите имя маршрута"
    elif db.query(Route).filter_by(name=name).first() or db.query(ExitPool).filter_by(name=name).first():
        err = "Имя уже занято"
    elif not protos:
        err = "Выберите хотя бы один протокол"
    elif chain_ops.check_exit2(db, exit2):
        err = chain_ops.check_exit2(db, exit2)
    elif not transits:
        err = "Выберите хотя бы один exit1"
    elif any(t.role != ROLE_EXIT for t in transits):
        err = "exit1 — только серверы-выходы"
    elif exit2.id in {t.id for t in transits}:
        err = f"«{exit2.name}» не может быть одновременно exit1 и exit2"
    if err:
        flash(request, err, "error")
        return go
    try:
        gpid = resolve_entry(db, entry)
        if gpid is None:
            raise EntryError("Цепочка входит только через гейты — выберите пул гейтов или гейт")
    except EntryError as e:
        db.rollback()
        flash(request, str(e), "error")
        return go
    pool = chain_ops.exit2_pool(db, name, exit2, vless_port, awg_port)
    route = Route(name=name, gate_pool_id=gpid, pool_id=pool.id, chain=True)
    db.add(route)
    db.flush()
    chain_ops.set_transits(db, route, [t.id for t in transits])
    for pr in protos:
        route.protos.append(RouteProto(protocol=pr, enabled=True))
    db.flush()
    db.refresh(route)
    chain_ops.assign_chain_ports(db, route)
    if pinned:
        gid = int(pin_gate_id) if pin_gate_id.strip().isdigit() else None
        tid = int(pin_transit_id) if pin_transit_id.strip().isdigit() else None
        problem = chain_ops.check_pin(route, gid, tid)
        if problem:
            db.rollback()
            flash(request, problem, "error")
            return go
        route.chain_pinned, route.pin_gate_id, route.pin_transit_id = True, gid, tid
        db.flush()
    ok_port = client_port.strip().isdigit() and 0 < int(client_port) < 65536
    chain_ops.set_client_ports(db, route, int(client_port) if ok_port else DEFAULT_CLIENT_PORT)
    db.commit()
    db.refresh(route)
    labels = " + ".join(PROTOCOL_LABELS[p] for p in protos)
    flash(request, f"Цепочка «{name}» ({labels}) создана: {route.hops}. Порты на exit1: "
                   f"{chain_ops.ports_note(route)}. Дальше: адреса протоколов, доступ — и «Применить» "
                   f"(развернёт exit2, поднимет транзит на exit1 и релей на гейтах).", "success")
    return go
