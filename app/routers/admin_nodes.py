"""Admin: servers (add, test, provision, converge, delete, priority)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.status import HTTP_303_SEE_OTHER

from .. import jobs
from ..db import get_db
from ..node_ssh import forget_host_key
from ..web import flash, require_staff
from .. import chain as chain_ops
from .. import nodes as node_ops
from .. import pool as pool_ops
from ..models import JOB_RUNNING, ROLE_EXIT, ROLES, ExitPool, GatePool, Node
from .common import CERT_BUSY, start_relay_jobs, start_transit_jobs, transit_message

router = APIRouter()


@router.get("/admin/nodes", response_class=HTMLResponse)
def admin_nodes(request: Request, db: Session = Depends(get_db)):
    # merged into «Парк»
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/nodes")
def admin_add_node(
    request: Request,
    name: str = Form(...),
    public_host: str = Form(...),
    role: str = Form(ROLE_EXIT),
    pool_id: str = Form(""),
    ssh_host: str = Form(""),
    ssh_port: int = Form(22),
    ssh_username: str = Form("root"),
    ssh_password: str = Form(""),
    xui_path: str = Form(""),
    xui_port: int = Form(29568),
    xui_token: str = Form(""),
    awg_endpoint_host: str = Form(""),
    awg_port: str = Form(""),  # blank -> provisioning picks a fresh port
    db: Session = Depends(get_db),
):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    role = role if role in ROLES else ROLE_EXIT
    pid = int(pool_id) if (role == ROLE_EXIT and pool_id.strip().isdigit()) else None
    if pid is not None and db.get(ExitPool, pid) is None:
        pid = None
    node = Node(
        name=name.strip(),
        public_host=public_host.strip(),
        role=role,
        pool_id=pid,
        ssh_host=(ssh_host.strip() or public_host.strip()),
        ssh_port=ssh_port,
        ssh_username=ssh_username.strip() or "root",
        xui_path=xui_path.strip() or None,
        xui_port=xui_port,
        awg_endpoint_host=awg_endpoint_host.strip() or None,
        awg_port=int(awg_port) if awg_port.strip().isdigit() else 44625,
    )
    node.ssh_password = ssh_password or None
    node.xui_token = xui_token or None
    db.add(node)
    db.commit()
    flash(request, f"Нода «{node.name}» добавлена", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/nodes/{node_id}/pool")
def admin_set_node_pool(
    request: Request, node_id: int, pool_id: str = Form(""), db: Session = Depends(get_db)
):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    node = db.get(Node, node_id)
    if node:
        pid = int(pool_id) if pool_id.strip().isdigit() else None
        if pid is not None and db.get(ExitPool, pid) is None:
            pid = None
        node.pool_id = pid
        from ..models import SYNC_PENDING

        node.sync_state = SYNC_PENDING
        db.commit()
        pool = db.get(ExitPool, pid) if pid else None
        flash(request, f"«{node.name}» → пул {pool.name if pool else '— снят'}", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/nodes/{node_id}/activate")
def admin_activate_node(request: Request, node_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    node = db.get(Node, node_id)
    if node:
        db.query(Node).update({Node.is_active: False})
        node.is_active = True
        db.commit()
        flash(request, f"Активна нода «{node.name}»", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/nodes/{node_id}/test")
def admin_test_node(
    request: Request, node_id: int, direct: bool = Form(False), db: Session = Depends(get_db)
):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    node = db.get(Node, node_id)
    if node:
        # `direct` is the explicit «connect directly» override: bypass the gate for
        # a one-off reachability probe (Hub→exit directly). Normal checks go via gate.
        request.session["_test"] = {"node": node.name, **node_ops.test_node(node, allow_direct=direct)}
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/nodes/{node_id}/provision")
def admin_provision_node(request: Request, node_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    node = db.get(Node, node_id)
    if node:
        # Provisioning is minutes of SSH — run it in the background (app/jobs.py) so
        # the response returns now (no reverse-proxy 524) and a second click is blocked.
        def _do(db: Session, node: Node) -> str:
            if node.pool_id:
                info = pool_ops.provision_pool_exit(db, node)
                rec = info.get("reconcile", {})
                return (f"Развёрнут как клон пула: {', '.join(info['installed']) or '—'}; "
                        f"синхронизация {'ok' if rec.get('ok') else rec.get('error', '—')}"
                        + (f"; {info['relay']}" if info.get("relay") else "")
                        + (f"; {info['transit']}" if info.get("transit") else ""))
            if chain_ops.routes_via(db, node):
                # only a transit server (no server pool): all it needs is the transit.
                return transit_message(pool_ops.provision_transit(db, node))
            info = node_ops.provision_node(db, node)
            return (f"Развёрнута: 3x-ui (порт {info['xui_port']}) + "
                    f"AmneziaWG (UDP {info['awg_port']})")

        if jobs.start_node_job(db, node, "provision", _do):
            flash(request, f"«{node.name}»: раскатка запущена в фоне — статус обновится на «Парке».", "success")
        else:
            flash(request, f"«{node.name}»: раскатка уже идёт — дождитесь завершения.", "error")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/nodes/{node_id}/converge")
def admin_converge_node(request: Request, node_id: int, db: Session = Depends(get_db)):
    """«Привести к пулу»: the safe re-provision for a server already serving
    clients — install only what's missing, refresh NaiveProxy, check the VLESS
    inbound, reconcile. Background job like «Развернуть»."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    node = db.get(Node, node_id)
    if node and node.pool_id:
        def _do(db: Session, node: Node) -> str:
            info = pool_ops.provision_pool_exit(db, node, only_missing=True)
            rec = info.get("reconcile", {})
            return (f"Приведён к пулу: {', '.join(info['installed']) or '—'}; "
                    f"синхронизация {'ok' if rec.get('ok') else rec.get('error', '—')}"
                    + (f"; {info['relay']}" if info.get("relay") else "")
                    + (f"; {info['transit']}" if info.get("transit") else ""))

        if jobs.start_node_job(db, node, "provision", _do):
            flash(request, f"«{node.name}»: приведение к пулу запущено в фоне.", "success")
        else:
            flash(request, f"«{node.name}»: операция уже идёт — дождитесь завершения.", "error")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.get("/admin/park/status")
def admin_park_status(request: Request, db: Session = Depends(get_db)):
    """Lightweight poll for «Парк»: ids of nodes whose job is still running. The page
    auto-reloads once a running job leaves this list, so the final result badge shows
    without a manual refresh."""
    if not require_staff(request, db):
        return JSONResponse({"running": [], "certs": []}, status_code=403)
    running = [nid for (nid,) in db.query(Node.id).filter(Node.job_state == JOB_RUNNING).all()]
    return JSONResponse({"running": running, "certs": sorted(CERT_BUSY)})


@router.post("/admin/nodes/{node_id}/hostkey/forget")
def admin_forget_host_key(request: Request, node_id: int, db: Session = Depends(get_db)):
    """Forget the server's recorded SSH host key (after an OS reinstall): the next
    connection records the new one (app/node_ssh.py, trust on first use)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    node = db.get(Node, node_id)
    if node:
        if forget_host_key(node.ssh_host, node.ssh_port):
            flash(request, f"Ключ SSH «{node.name}» сброшен — при следующем подключении запомнится новый", "success")
        else:
            flash(request, f"У «{node.name}» ключ SSH ещё не запомнен", "info")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/nodes/{node_id}/delete")
def admin_delete_node(request: Request, node_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    node = db.get(Node, node_id)
    if node:
        host, port = node.ssh_host, node.ssh_port
        # Routes it carries as a transit server or is pinned in: their gates rebuild the
        # relay once it's gone; routes whose server pool behind a transit it is in: their
        # transit servers stop sending there. (Pins go in models._node_gone.)
        chains = chain_ops.chains_touching(db, node)
        gate_pool_ids = {r.gate_pool_id for r in chains["via"] if r.gate_pool_id}
        transit_ids = {t.id for r in chains["exits"] for t in r.transits if t.id != node.id}
        names = ", ".join(f"«{r.name}»" for r in chains["via"])
        db.delete(node)
        db.commit()
        # a server added again at this address later is a new machine — new key
        if not db.query(Node.id).filter_by(ssh_host=host, ssh_port=port).first():
            forget_host_key(host, port)
        flash(request, "Нода удалена" + (f"; маршруты {names} больше не идут через неё" if names else ""), "success")
        for gp in db.query(GatePool).filter(GatePool.id.in_(gate_pool_ids)).order_by(GatePool.id):
            start_relay_jobs(request, db, list(gp.gates), gp.name)
        if transit_ids:
            start_transit_jobs(request, db, db.query(Node).filter(Node.id.in_(transit_ids)).order_by(Node.id).all())
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


def reorder(items: list, item, direction: str, attr: str = "priority") -> bool:
    """Move `item` one place up/down in `items` (objects with `attr`, the priority),
    renumbering 10, 20, 30… so the order is explicit. False if it can't move."""
    items = sorted(items, key=lambda x: (getattr(x, attr), getattr(x, "id", None) or getattr(x, "node_id", 0)))
    i = items.index(item)
    j = i - 1 if direction == "up" else i + 1
    if not 0 <= j < len(items):
        return False
    items[i], items[j] = items[j], items[i]
    for k, x in enumerate(items):
        setattr(x, attr, (k + 1) * 10)
    return True


@router.post("/admin/nodes/{node_id}/move")
def admin_move_node(request: Request, node_id: int, dir: str = Form("up"), role: str = Form(""),
                    db: Session = Depends(get_db)):
    """«▲/▼»: the order of an exit in its pool (main, reserve 1, …), of a gate in its
    gate pool (which one the panel manages exits through first) or — role=transit —
    of a server in its transit pool. The new order reaches the servers in front
    (gates, or the transit servers for a pool behind a transit) right away."""
    from ..models import Route

    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    node = db.get(Node, node_id)
    if node is None:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    attr = "priority"
    if role == "transit" and node.transit_pool_id:
        sib, attr = db.query(Node).filter(Node.transit_pool_id == node.transit_pool_id).all(), "transit_priority"
    elif node.role == ROLE_EXIT and node.pool_id:
        sib = db.query(Node).filter(Node.pool_id == node.pool_id).all()
    elif node.role != ROLE_EXIT and node.gate_pool_id:
        sib = db.query(Node).filter(Node.gate_pool_id == node.gate_pool_id).all()
    else:
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    if not reorder(sib, node, dir, attr):
        return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
    db.commit()
    order = ", ".join(n.name for n in sorted(sib, key=lambda n: getattr(n, attr)))
    flash(request, f"Порядок: {order}", "success")
    if attr == "transit_priority":
        gps: dict[int, Route] = {}
        for r in db.query(Route).filter(Route.transit_pool_id == node.transit_pool_id):
            if r.gate_pool_id and not pool_ops.gate_pool_problem(db, r.gate_pool_id):
                gps.setdefault(r.gate_pool_id, r)
        for r in gps.values():
            start_relay_jobs(request, db, r.pool_gates, r.gate_pool.name)
    elif node.role == ROLE_EXIT:
        transits: dict[int, Node] = {}
        for r in db.query(Route).filter(Route.pool_id == node.pool_id, Route.gate_pool_id.isnot(None)):
            if r.chain:
                transits.update({t.id: t for t in r.transits})
            elif not pool_ops.gate_pool_problem(db, r.gate_pool_id):
                start_relay_jobs(request, db, r.pool_gates, r.gate_pool.name)
        if transits:
            start_transit_jobs(request, db, list(transits.values()))
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/nodes/{node_id}/priority")
def admin_set_node_priority(
    request: Request, node_id: int, priority: int = Form(100), db: Session = Depends(get_db)
):
    """Failover priority of an exit within its pool (lower = preferred)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    node = db.get(Node, node_id)
    if node:
        node.priority = max(0, int(priority))
        db.commit()
        flash(request, f"Приоритет «{node.name}»: {node.priority}", "success")
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)
