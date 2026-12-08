"""Admin: gate pools, transit pools and exit pools."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.status import HTTP_303_SEE_OTHER

from ..db import get_db
from ..web import flash, log, require_staff
from .. import pool as pool_ops
from ..models import VLESS_TCP, VLESS_XHTTP, ROLE_EXIT, ROLE_GATE, ExitPool, GatePool, Node, Route, TransitPool
from .common import start_relay_jobs, start_transit_jobs

router = APIRouter()


@router.post("/admin/nodes/{node_id}/gate_pool")
def admin_set_gate_pool(
    request: Request, node_id: int, gate_pool_id: str = Form(""), db: Session = Depends(get_db)
):
    """Put a gate into a gate pool, or (empty) take it out — it stays in the fleet."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    node = db.get(Node, node_id)
    if node and node.role == ROLE_GATE:
        gp = db.get(GatePool, int(gate_pool_id)) if gate_pool_id.strip().isdigit() else None
        node.gate_pool_id = gp.id if gp else None
        db.commit()
        if gp:
            flash(request, f"«{node.name}» → пул гейтов «{gp.name}». Поднимите релей пула.", "success")
        else:
            flash(request, f"«{node.name}» убран из пула гейтов", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


# --- admin: gate pools --------------------------------------------------
@router.post("/admin/gatepools")
def admin_add_gate_pool(request: Request, name: str = Form(...), db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    name = name.strip()
    if not name:
        flash(request, "Укажите имя пула гейтов", "error")
    elif db.query(GatePool).filter_by(name=name).first():
        flash(request, "Пул гейтов с таким именем уже есть", "error")
    else:
        db.add(GatePool(name=name))
        db.commit()
        flash(request, f"Пул гейтов «{name}» создан — добавьте в него гейты", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/gatepools/{gp_id}/gates")
def admin_gate_pool_add_gate(
    request: Request, gp_id: int, gate_id: str = Form(""), db: Session = Depends(get_db)
):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    gp = db.get(GatePool, gp_id)
    gate = db.get(Node, int(gate_id)) if gate_id.strip().isdigit() else None
    if gp and gate and gate.role == ROLE_GATE:
        gate.gate_pool_id = gp.id
        db.commit()
        flash(request, f"«{gate.name}» → пул гейтов «{gp.name}». Поднимите релей пула.", "success")
    elif gp:
        flash(request, "Выберите gate-сервер", "error")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/gatepools/{gp_id}/relay")
def admin_gate_pool_relay(request: Request, gp_id: int, db: Session = Depends(get_db)):
    """Raise/refresh the relay on every gate of the pool. The relay belongs to the
    gate pool (it's built from all routes the pool fronts), so it's started here."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    gp = db.get(GatePool, gp_id)
    if gp:
        start_relay_jobs(request, db, gp.gates, gp.name)
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/gatepools/{gp_id}/delete")
def admin_delete_gate_pool(request: Request, gp_id: int, db: Session = Depends(get_db)):
    """Refused while any route uses the pool — deleting it would cut those
    routes' clients off in one click. Its gates become unassigned."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    gp = db.get(GatePool, gp_id)
    if gp:
        users = [r.name for r in gp.routes]
        if users:
            flash(request, f"Пул гейтов «{gp.name}» используют маршруты: {', '.join(users)} — "
                           f"сначала смените им вход или удалите их", "error")
        else:
            db.query(Node).filter(Node.gate_pool_id == gp.id).update({Node.gate_pool_id: None})
            db.delete(gp)
            db.commit()
            flash(request, f"Пул гейтов «{gp.name}» удалён", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.get("/admin/pools", response_class=HTMLResponse)
def admin_pools(request: Request, db: Session = Depends(get_db)):
    # merged into «Парк»
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/pools")
def admin_add_pool(
    request: Request,
    name: str = Form(...),
    vless_port: int = Form(17771),
    awg_port: int = Form(17772),
    db: Session = Depends(get_db),
):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    name = name.strip()
    if not name:
        flash(request, "Укажите имя пула", "error")
    elif db.query(ExitPool).filter_by(name=name).first():
        flash(request, "Пул с таким именем уже есть", "error")
    else:
        pool = pool_ops.create_pool(db, name, vless_port=vless_port, awg_port=awg_port)
        flash(request, f"Пул выходов «{pool.name}» создан — добавьте в него серверы", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/pools/{pool_id}/vless")
def admin_pool_vless(
    request: Request, pool_id: int, transport: str = Form(VLESS_XHTTP), xhttp_path: str = Form(""),
    reality_target: str = Form(""), reality_names: str = Form(""), db: Session = Depends(get_db),
):
    """VLESS settings of a server pool: transport and Reality masquerade. They are
    part of every client config — after a change the servers must be redeployed and
    the pool's VLESS configs re-issued (subscriptions pick it up by themselves)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    pool = db.get(ExitPool, pool_id)
    if not pool:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    target = reality_target.strip()
    names = [n for n in reality_names.replace(",", " ").split() if n]
    path = xhttp_path.strip()
    if transport not in (VLESS_TCP, VLESS_XHTTP):
        flash(request, "Неизвестный транспорт", "error")
    elif target and (":" not in target or not target.rsplit(":", 1)[1].isdigit()):
        flash(request, "Сайт-маска — в виде host:port, например www.example.com:443", "error")
    elif path and not path.startswith("/"):
        flash(request, "Путь XHTTP начинается с «/»", "error")
    else:
        pool.vless_transport = transport
        if transport == VLESS_XHTTP:
            pool.xhttp_path = path or pool.xhttp_path or ("/" + __import__("secrets").token_hex(6))
        pool.reality_target = target
        pool.reality_names = names
        db.commit()
        flash(request, f"VLESS пула «{pool.name}»: {transport.upper()}, маска {pool.reality_dest}. "
                       f"Переразверните серверы пула и поднимите релей пулов гейтов; выданные "
                       f"VLESS-конфиги пула нужно перевыпустить.", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/pools/{pool_id}/reconcile")
def admin_reconcile_pool(request: Request, pool_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    pool = db.get(ExitPool, pool_id)
    if pool:
        try:
            results = pool_ops.reconcile_pool(db, pool)
            ok = sum(1 for r in results if r.get("ok"))
            flash(request, f"Синхронизация пула «{pool.name}»: {ok}/{len(results)} выходов ok", "success")
        except Exception as e:
            log.exception("reconcile failed")
            flash(request, f"Синхронизация не удалась: {e}", "error")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/pools/{pool_id}/delete")
def admin_delete_pool(request: Request, pool_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    pool = db.get(ExitPool, pool_id)
    if pool:
        users = [r.name for r in pool.routes]
        if users:
            # Refused while routes use it: deleting would cut their clients off in
            # one click (and drop the pool identity their configs are built on).
            flash(request, f"Пул «{pool.name}» используют маршруты: {', '.join(users)} — "
                           f"сначала удалите их", "error")
            return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
        # SQLite doesn't enforce ON DELETE, so detach member nodes by hand.
        db.query(Node).filter(Node.pool_id == pool.id).update(
            {Node.pool_id: None, Node.sync_state: "pending"}
        )
        db.delete(pool)
        db.commit()
        flash(request, "Пул удалён", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


# --- transit pools (gate pool → transit pool → server pool) ---------------------
def _after_transit_change(request: Request, db: Session, tp: TransitPool | None, nodes: list[Node]) -> None:
    """Membership or order of a transit pool changed: the servers involved get their
    transit (or lose it), the gates of its routes rebuild their relay."""
    if nodes:
        start_transit_jobs(request, db, nodes)
    gps: dict[int, Route] = {}
    for r in (tp.routes if tp is not None else []):
        if r.gate_pool_id and r.pool_gates and not pool_ops.gate_pool_problem(db, r.gate_pool_id):
            gps.setdefault(r.gate_pool_id, r)
    for r in gps.values():
        start_relay_jobs(request, db, r.pool_gates, r.gate_pool.name)


@router.post("/admin/transitpools")
def admin_add_transit_pool(request: Request, name: str = Form(...), db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    name = " ".join(name.split())
    if not name:
        flash(request, "Укажите имя пула транзита", "error")
    elif db.query(TransitPool).filter_by(name=name).first():
        flash(request, "Пул транзита с таким именем уже есть", "error")
    else:
        db.add(TransitPool(name=name))
        db.commit()
        flash(request, f"Пул транзита «{name}» создан — добавьте в него серверы и выберите его в маршруте", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/nodes/{node_id}/transit_pool")
def admin_set_transit_pool(
    request: Request, node_id: int, transit_pool_id: str = Form(""), db: Session = Depends(get_db)
):
    """Put an exit server into a transit pool (or take it out). Its own server pool,
    if any, is untouched — the transit is a second role on its own ports."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    node = db.get(Node, node_id)
    if node is None or node.role != ROLE_EXIT:
        flash(request, "В пул транзита — только серверы-выходы", "error")
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    tp = db.get(TransitPool, int(transit_pool_id)) if transit_pool_id.strip().isdigit() else None
    old = db.get(TransitPool, node.transit_pool_id) if node.transit_pool_id else None
    if (tp.id if tp else None) == node.transit_pool_id:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    if tp is not None:
        node.transit_priority = max([n.transit_priority for n in tp.members] or [0]) + 10
    node.transit_pool_id = tp.id if tp else None
    # a route pinned to this server through its old pool loses the pin
    for r in db.query(Route).filter(Route.pin_transit_id == node.id):
        r.chain_pinned, r.pin_transit_id = False, None
    db.commit()
    flash(request, f"«{node.name}» → пул транзита «{tp.name}»" if tp else f"«{node.name}» убран из пула транзита",
          "success")
    for pool in (old, tp):
        if pool is not None:
            db.refresh(pool)
    _after_transit_change(request, db, old, [])
    _after_transit_change(request, db, tp, [node])
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/transitpools/{tp_id}/relay")
def admin_transit_pool_relay(request: Request, tp_id: int, db: Session = Depends(get_db)):
    """«Поднять транзит» on every member of the pool."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    tp = db.get(TransitPool, tp_id)
    if tp is not None and tp.members:
        start_transit_jobs(request, db, tp.nodes)
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/transitpools/{tp_id}/delete")
def admin_delete_transit_pool(request: Request, tp_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    tp = db.get(TransitPool, tp_id)
    if tp is None:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    if tp.routes:
        flash(request, f"Пул транзита «{tp.name}» используют маршруты: {', '.join(r.name for r in tp.routes)}", "error")
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    members = list(tp.members)
    for n in members:
        n.transit_pool_id = None
    db.delete(tp)
    db.commit()
    flash(request, f"Пул транзита «{tp.name}» удалён", "success")
    if members:
        start_transit_jobs(request, db, members)  # their transit goes
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
