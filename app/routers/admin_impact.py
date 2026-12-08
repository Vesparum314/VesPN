"""Admin: «before you delete» — what deleting a route or a server, or taking a server
out of its pool, does to people (app/impact.py). The «Парк» page loads these
fragments into a dialog instead of a bare confirm(); the dialog holds the real form."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.status import HTTP_303_SEE_OTHER

from .. import chain as chain_ops
from .. import impact as impact_ops
from .. import monitor
from .. import pool as pool_ops
from ..db import get_db
from ..models import ROLE_GATE, Group, Node, Route, User
from ..web import flash, require_staff, templates

router = APIRouter()


def _frag(request: Request, **ctx) -> HTMLResponse:
    """The fragment alone — no flash messages popped (they belong to the next page)."""
    return templates.TemplateResponse(request, "_impact.html", ctx)


def _working(db: Session) -> set[int] | None:
    st = monitor.route_states(monitor.get_state(db))
    return {rid for rid, s in st.items() if s != "bad"} if st else None


def _groups_for(db: Session, route_ids: set[int]) -> list[dict]:
    """Groups that open some OTHER enabled route — to give stranded people access
    before the route goes: [{id, name, routes: [names]}]."""
    out = []
    for g in db.query(Group).order_by(Group.name):
        rs = [r.name for r in g.routes if r.enabled and r.id not in route_ids]
        if rs:
            out.append({"id": g.id, "name": g.name, "routes": rs})
    return out


@router.get("/admin/impact/route/{route_id}", response_class=HTMLResponse)
def impact_route(request: Request, route_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return HTMLResponse("", status_code=403)
    r = db.get(Route, route_id)
    if r is None:
        return HTMLResponse("<p>Маршрут не найден</p>", status_code=404)
    working = _working(db)
    imp = impact_ops.routes_impact(db, {r.id}, working)
    st = monitor.route_states(monitor.get_state(db)).get(r.id)
    stranded = db.query(User).filter(User.username.in_(imp["no_alt"])).all() if imp["no_alt"] else []
    return _frag(request, mode="route", route=r, imp=imp, state=st,
                  stranded=stranded, groups=_groups_for(db, {r.id}),
                  transits=list(r.transits) if r.chain else [], hb=impact_ops.human_bytes)


@router.get("/admin/impact/node/{node_id}", response_class=HTMLResponse)
def impact_node(request: Request, node_id: int, action: str = "delete", db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return HTMLResponse("", status_code=403)
    n = db.get(Node, node_id)
    if n is None:
        return HTMLResponse("<p>Сервер не найден</p>", status_code=404)
    action = action if action in ("unpool", "untransit") else "delete"
    ni = impact_ops.node_impact(db, n, action, monitor.alive_ids(monitor.get_state(db)))
    ids = {r.id for r in ni["down"]}
    stranded = db.query(User).filter(User.username.in_(ni["impact"]["no_alt"])).all() \
        if ni["impact"]["no_alt"] else []
    chains = chain_ops.chains_touching(db, n) if action == "delete" else {"via": [], "exits": []}
    pool_name = None
    if action == "untransit" and n.transit_pool_id:
        from ..models import TransitPool

        tpool = db.get(TransitPool, n.transit_pool_id)
        pool_name = tpool.name if tpool else None
    if action == "unpool":
        if n.role == ROLE_GATE and n.gate_pool_id:
            from ..models import GatePool

            gp = db.get(GatePool, n.gate_pool_id)
            pool_name = gp.name if gp else None
        elif n.pool_id:
            from ..models import ExitPool

            p = db.get(ExitPool, n.pool_id)
            pool_name = p.name if p else None
    return _frag(request, mode="node", node=n, action=action, ni=ni, imp=ni["impact"],
                  stranded=stranded, groups=_groups_for(db, ids), chains=chains, pool_name=pool_name,
                  hb=impact_ops.human_bytes)


@router.post("/admin/impact/grant")
def impact_grant(request: Request, group_id: int = Form(...), user_ids: list[int] = Form(default=[]),
                 db: Session = Depends(get_db)):
    """Put the people who'd be left without a route into a group that opens another."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    g = db.get(Group, group_id)
    if g is None:
        return HTMLResponse("группа не найдена", status_code=404)
    added = []
    for u in db.query(User).filter(User.id.in_(user_ids)).all():
        if g not in u.groups:
            u.groups.append(g)
            added.append(u.username)
    db.commit()
    if added:
        pool_ops.reconcile_pools_async()  # their accounts appear on the group's routes
    flash(request, f"Группа «{g.name}»: + {', '.join(added)}" if added else "Все уже в группе", "success")
    return HTMLResponse("ok")
