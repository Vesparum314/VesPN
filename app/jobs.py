"""Background jobs: run a long node operation off the HTTP request thread.

Provisioning an exit or raising a gate relay is minutes of blocking SSH. Doing it
inside the request means a reverse proxy (Cloudflare, free tier) times the response
out at 100 s (524) — the work actually finishes, but the admin never sees the result
and tends to click again, firing a second rollout. So the handler only marks the
node `running` and hands the work to a daemon thread here; the thread owns its own DB
session and writes the outcome back onto the node (job_state/job_message), which the
«Парк» page polls and shows.

Progress. The operation code marks its steps (`step("AmneziaWG")`) and notable lines
(`note("учётки: +2 −1")`). They live in memory while the job runs (one panel process)
— `running()` serves them to the page — and the finished run goes to `job_runs`
with its steps, which is the history and the source of «обычно ~N» (the median
duration of past successful runs of the same kind). `request_stop` asks a job to stop
before its next step: steps are where the operation is consistent.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import deque
from datetime import datetime, timezone
from statistics import median
from typing import Callable

from sqlalchemy.orm import Session

from .db import SessionLocal
from .models import JOB_DONE, JOB_ERROR, JOB_RUNNING, JOB_RUNS_KEEP, JOB_STOPPED, JobRun, Node

log = logging.getLogger("vpnpanel.jobs")

# A job does its work given a fresh (db, node) and returns the success message to
# show. It may commit through `db` itself (provisioning does); it should raise on
# failure — the error text is captured and shown, never propagated as a crash.
JobFn = Callable[[Session, Node], str]

KIND_LABEL = {"provision": "Раскатка", "relay": "Релей", "transit": "Транзит", "move": "Перенос"}


class JobStopped(Exception):
    """Raised at the next step after the admin asked the job to stop."""


class _Run:
    def __init__(self, node_id: int, node_name: str, kind: str):
        self.node_id, self.node_name, self.kind = node_id, node_name, kind
        self.started = time.time()
        self.steps: list[dict] = []
        self.tail: deque = deque(maxlen=30)
        self.stop = False
        self.expected: list[str] = []
        self.usual: dict[str, float] = {}
        self.usual_total: float | None = None


_LOCK = threading.Lock()
_RUNS: dict[int, _Run] = {}  # node id -> the run in progress
_LOCAL = threading.local()   # .run of the job thread


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _current(node: Node | None) -> _Run | None:
    run = getattr(_LOCAL, "run", None)
    if run is None or (node is not None and node.id != run.node_id):
        return None  # not in a job, or a nested operation on another server
    return run


def step(title: str, node: Node | None = None) -> None:
    """Start a new step of the current job (closing the previous one). `node`: only
    if the job runs on this server — so a relay refreshed from inside an exit's
    rollout doesn't add the gate's steps to the exit's list. Stops here if asked."""
    run = _current(node)
    if run is None:
        return
    if run.stop:
        raise JobStopped("остановлено по просьбе — перед шагом «" + title + "»")
    t = time.time()
    with _LOCK:
        if run.steps and run.steps[-1]["state"] == "run":
            run.steps[-1].update(end=t, state="ok")
        run.steps.append({"t": title, "start": t, "end": None, "state": "run", "note": ""})


def note(line: str, node: Node | None = None) -> None:
    """A line for the job's log tail (and the current step's note)."""
    run = _current(node)
    if run is None:
        return
    line = str(line)[:300]
    with _LOCK:
        run.tail.append((time.strftime("%H:%M:%S"), line))
        if run.steps and run.steps[-1]["state"] == "run":
            run.steps[-1]["note"] = line


def request_stop(node_id: int) -> bool:
    with _LOCK:
        run = _RUNS.get(node_id)
        if run is None:
            return False
        run.stop = True
        return True


def _usual(db: Session, kind: str, node_id: int) -> tuple[list[str], dict[str, float], float | None]:
    """From past successful runs of this kind: the step list of the latest one (this
    server's if any), the median seconds per step title and in total."""
    rows = (db.query(JobRun).filter(JobRun.kind == kind, JobRun.state == JOB_DONE)
            .order_by(JobRun.finished_at.desc()).limit(20).all())
    if not rows:
        return [], {}, None
    mine = next((r for r in rows if r.node_id == node_id), rows[0])
    per: dict[str, list[float]] = {}
    for r in rows:
        for s in r.steps:
            per.setdefault(s.get("t", ""), []).append(float(s.get("sec") or 0))
    return ([s.get("t", "") for s in mine.steps], {k: median(v) for k, v in per.items()},
            median([r.seconds for r in rows]))


def start_node_job(db: Session, node: Node, kind: str, fn: JobFn) -> bool:
    """Mark `node` busy and run `fn(db, node)` in a background daemon thread.

    Returns False (and does nothing) when a job is already running for this node, so
    the caller can tell the admin instead of launching a duplicate rollout.
    """
    if node.job_running:
        return False
    node.job_state = JOB_RUNNING
    node.job_kind = kind
    node.job_message = ""
    node.job_started_at = _now()
    node.job_finished_at = None
    run = _Run(node.id, node.name, kind)
    try:
        run.expected, run.usual, run.usual_total = _usual(db, kind, node.id)
    except Exception:
        log.exception("job history read failed")
    db.commit()
    with _LOCK:
        _RUNS[node.id] = run
    threading.Thread(
        target=_run, args=(node.id, kind, fn, run), name=f"node-job-{node.id}", daemon=True
    ).start()
    return True


def _run(node_id: int, kind: str, fn: JobFn, run: _Run) -> None:
    _LOCAL.run = run
    db = SessionLocal()
    try:
        node = db.get(Node, node_id)
        if node is None:
            return
        try:
            message = fn(db, node) or "Готово"
            state = JOB_DONE
        except JobStopped as exc:
            db.rollback()
            message, state = str(exc), JOB_STOPPED
        except Exception as exc:  # any failure becomes a shown error, never a crash
            log.exception("node job %r failed for node %s", kind, node_id)
            db.rollback()
            message, state = f"{type(exc).__name__}: {exc}", JOB_ERROR
        end = time.time()
        with _LOCK:
            if run.steps and run.steps[-1]["state"] == "run":
                run.steps[-1].update(end=end, state="ok" if state == JOB_DONE else "bad")
                if state == JOB_ERROR and not run.steps[-1]["note"]:
                    run.steps[-1]["note"] = message[:300]
            if state == JOB_ERROR:
                run.tail.append((time.strftime("%H:%M:%S"), message[:300]))
        node = db.get(Node, node_id)  # fn may have committed/expired the instance
        if node is not None:
            # a stopped job reads as an error on the node: its work is unfinished
            node.job_state = JOB_DONE if state == JOB_DONE else JOB_ERROR
            node.job_message = message[:1000]
            node.job_finished_at = _now()
        db.commit()
        _save(db, run, state, message, end)
    finally:
        with _LOCK:
            if _RUNS.get(node_id) is run:
                del _RUNS[node_id]
        _LOCAL.run = None
        db.close()


def _save(db: Session, run: _Run, state: str, message: str, end: float) -> None:
    try:
        db.add(JobRun(
            node_id=run.node_id, node_name=run.node_name, kind=run.kind, state=state,
            message=message[:2000],
            started_at=datetime.fromtimestamp(run.started, timezone.utc),
            finished_at=datetime.fromtimestamp(end, timezone.utc),
            steps_json=json.dumps([{"t": s["t"], "sec": round((s["end"] or end) - s["start"], 1),
                                    "state": s["state"], "note": s["note"]} for s in run.steps],
                                  ensure_ascii=False),
            tail_json=json.dumps(list(run.tail), ensure_ascii=False),
        ))
        db.flush()
        old = [i for (i,) in db.query(JobRun.id).order_by(JobRun.id.desc()).offset(JOB_RUNS_KEEP).all()]
        if old:
            db.query(JobRun).filter(JobRun.id.in_(old)).delete(synchronize_session=False)
        db.commit()
    except Exception:
        db.rollback()
        log.exception("job history write failed")


def _fmt(sec: float | None) -> str:
    if sec is None:
        return ""
    sec = int(round(sec))
    return f"{sec // 60}:{sec % 60:02d}"


def running() -> list[dict]:
    """The jobs in progress, for the page: [{node_id, node, kind, label, elapsed,
    usual, slow, stop, steps: [{t, state, sec, usual, slow, note}], n, total, tail}]
    — `steps` also lists the ones still ahead (from the last successful run)."""
    now = time.time()
    out = []
    with _LOCK:
        runs = list(_RUNS.values())
        for run in runs:
            steps = []
            for s in run.steps:
                sec = (s["end"] or now) - s["start"]
                u = run.usual.get(s["t"])
                steps.append({"t": s["t"], "state": s["state"], "sec": _fmt(sec), "usual": _fmt(u),
                              "slow": bool(u and s["state"] == "run" and sec > max(2 * u, u + 20)),
                              "note": s["note"]})
            seen = {s["t"] for s in run.steps}
            ahead = [t for t in run.expected if t not in seen]
            steps += [{"t": t, "state": "todo", "sec": "", "usual": _fmt(run.usual.get(t)),
                       "slow": False, "note": ""} for t in ahead]
            elapsed = now - run.started
            out.append({
                "node_id": run.node_id, "node": run.node_name, "kind": run.kind,
                "label": KIND_LABEL.get(run.kind, run.kind), "elapsed": _fmt(elapsed),
                "usual": _fmt(run.usual_total),
                "slow": bool(run.usual_total and elapsed > 2 * run.usual_total),
                "stop": run.stop, "steps": steps,
                "n": len([s for s in run.steps if s["state"] != "run"]) + (1 if run.steps else 0),
                "total": len(steps),
                "tail": [f"{t} {line}" for t, line in run.tail][-12:],
            })
    out.sort(key=lambda r: r["node"])
    return out


def history(db: Session, limit: int = 15, node_id: int | None = None) -> list[JobRun]:
    q = db.query(JobRun)
    if node_id is not None:
        q = q.filter(JobRun.node_id == node_id)
    return q.order_by(JobRun.finished_at.desc(), JobRun.id.desc()).limit(limit).all()
