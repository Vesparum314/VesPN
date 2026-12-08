"""Admin: background operations — their progress, history, stop and retry
(app/jobs.py) — and the multi-step scenarios built on them (app/scenarios.py)."""

from __future__ import annotations

from datetime import timedelta, timezone

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session
from starlette.status import HTTP_303_SEE_OTHER

from .. import jobs
from ..db import get_db
from ..models import JOB_DONE, JobRun, Node
from ..web import flash, require_staff
from .common import start_relay_jobs, start_transit_jobs

router = APIRouter()
_MSK = timezone(timedelta(hours=3))


def _when(t) -> str:
    if t is None:
        return ""
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    t = t.astimezone(_MSK)
    from datetime import datetime

    return t.strftime("%H:%M") if t.date() == datetime.now(_MSK).date() else t.strftime("%d.%m %H:%M")


def _retry_url(db: Session, r: JobRun) -> str | None:
    n = db.get(Node, r.node_id) if r.node_id else None
    if n is None or r.state == JOB_DONE:
        return None
    if r.kind == "relay":
        return f"/admin/nodes/{n.id}/relay"
    if r.kind == "transit":
        return f"/admin/nodes/{n.id}/transit"
    if r.kind == "provision":
        return f"/admin/nodes/{n.id}/converge" if n.pool_id and (n.has_xui or n.key_installed) \
            else f"/admin/nodes/{n.id}/provision"
    return None


def run_view(db: Session, r: JobRun) -> dict:
    return {"id": r.id, "node_id": r.node_id, "node": r.node_name, "kind": r.kind,
            "label": jobs.KIND_LABEL.get(r.kind, r.kind), "state": r.state,
            "message": r.message[:300], "when": _when(r.finished_at), "dur": jobs._fmt(r.seconds),
            "steps": r.steps, "retry": _retry_url(db, r)}


@router.get("/admin/ops")
def admin_ops(request: Request, node: int | None = None, db: Session = Depends(get_db)):
    """What «Операции» on «Парк» shows: the jobs running now (steps, time, log
    tail) and the latest finished ones."""
    if not require_staff(request, db):
        return JSONResponse({}, status_code=403)
    return JSONResponse({"running": jobs.running(),
                         "history": [run_view(db, r) for r in jobs.history(db, 15, node)]})


@router.get("/admin/ops/run/{run_id}")
def admin_ops_run(request: Request, run_id: int, db: Session = Depends(get_db)):
    if not require_staff(request, db):
        return JSONResponse({}, status_code=403)
    r = db.get(JobRun, run_id)
    if r is None:
        return JSONResponse({}, status_code=404)
    return JSONResponse({**run_view(db, r), "tail": r.tail, "message": r.message})


@router.post("/admin/ops/{node_id}/stop")
def admin_ops_stop(request: Request, node_id: int, db: Session = Depends(get_db)):
    """Ask a running job to stop before its next step."""
    if not require_staff(request, db):
        return JSONResponse({}, status_code=403)
    ok = jobs.request_stop(node_id)
    return JSONResponse({"ok": ok})


@router.post("/admin/nodes/{node_id}/relay")
def admin_node_relay(request: Request, node_id: int, db: Session = Depends(get_db)):
    """Raise the relay on this one gate (a retry after a failed rollout)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    n = db.get(Node, node_id)
    if n is not None and n.is_gate:
        start_relay_jobs(request, db, [n], n.name)
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)


@router.post("/admin/nodes/{node_id}/transit")
def admin_node_transit(request: Request, node_id: int, db: Session = Depends(get_db)):
    """(Re)install the chain transit on this exit1 (a retry)."""
    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    n = db.get(Node, node_id)
    if n is not None and not n.is_gate:
        start_transit_jobs(request, db, [n])
    return RedirectResponse("/admin/park", status_code=HTTP_303_SEE_OTHER)



# --- scenarios (app/scenarios.py) --------------------------------------------
@router.get("/admin/scenarios")
def admin_scenarios(request: Request, kind: str = "", node: str = "", pool: str = "", replace: str = "",
                    check: str = "", run: str = "", db: Session = Depends(get_db)):
    """«Перенести сервер» / «Заменить выход»: choose → check → plan → run (as a job).
    ?node=&pool= come from a monitor card, ?replace= from «убрать из пула»."""
    from .. import scenarios
    from ..models import ROLE_EXIT, ExitPool, Route
    from ..web import render

    admin = require_staff(request, db)
    if not admin:
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    nid = int(node) if node.isdigit() else None
    pid = int(pool) if pool.isdigit() else None
    rid = int(replace) if replace.isdigit() else None
    old = db.get(Node, rid) if rid else None
    if old is not None:
        kind = "replace"
        pid = old.pool_id
    kind = "replace" if kind == "replace" else "move"
    n = db.get(Node, nid) if nid else None
    p = db.get(ExitPool, pid) if pid else None
    exits = db.query(Node).filter(Node.role == ROLE_EXIT).order_by(Node.name).all()
    pools = [ep for ep in db.query(ExitPool).order_by(ExitPool.name)
             if not any(r.chain for r in ep.routes)]
    pre = scenarios.preflight(db, n, p, replace=old) if (n and p and check) else None
    running = None
    if run.isdigit():
        running = db.get(Node, int(run))
    routes = db.query(Route).filter(Route.enabled.is_(True)).order_by(Route.name).all()
    return render(request, "admin_scenarios.html", user=admin, kind=kind, node=n, pool=p, old=old,
                  exits=exits, pools=pools, pre=pre, running=running, routes=routes,
                  pool_names={ep.id: ep.name for ep in db.query(ExitPool)},
                  step=4 if running else (2 if pre else 1))


@router.post("/admin/scenarios/run")
def admin_scenarios_run(request: Request, node_id: int = Form(...), pool_id: int = Form(...),
                        replace_id: str = Form(""), db: Session = Depends(get_db)):
    from .. import scenarios
    from ..models import ExitPool

    if not require_staff(request, db):
        return RedirectResponse("/", status_code=HTTP_303_SEE_OTHER)
    n, p = db.get(Node, node_id), db.get(ExitPool, pool_id)
    old = db.get(Node, int(replace_id)) if replace_id.isdigit() else None
    back = f"/admin/scenarios?node={node_id}&pool={pool_id}&check=1" + (f"&replace={old.id}" if old else "")
    if n is None or p is None:
        flash(request, "Сервер или пул не найден", "error")
        return RedirectResponse("/admin/scenarios", status_code=HTTP_303_SEE_OTHER)
    pre = scenarios.preflight(db, n, p, replace=old)
    if pre["blocking"]:
        flash(request, "Проверка не пройдена: " + "; ".join(c["t"] for c in pre["checks"] if c["state"] == "no"), "error")
        return RedirectResponse(back, status_code=HTTP_303_SEE_OTHER)
    rid = old.id if old else None

    def _do(db: Session, node: Node) -> str:
        return scenarios.run_move(db, node, pool_id, rid)

    if not jobs.start_node_job(db, n, "move", _do):
        flash(request, f"«{n.name}»: уже идёт операция — дождитесь окончания", "error")
        return RedirectResponse(back, status_code=HTTP_303_SEE_OTHER)
    return RedirectResponse(f"/admin/scenarios?run={n.id}", status_code=HTTP_303_SEE_OTHER)
