"""Helpers several admin sections share: background relay/transit jobs, the route
«entry» field, NaiveProxy certificate state, form id lists."""

from __future__ import annotations

from fastapi import Request
from sqlalchemy.orm import Session

from .. import jobs
from ..web import flash
from .. import pool as pool_ops
from ..models import ROLE_GATE, GatePool, Node


# NaiveProxy certificates being issued right now (route protocol ids) and the last
# failure per protocol — in-process state (one uvicorn worker), shown on «Парк».
CERT_BUSY: set[int] = set()
CERT_ERR: dict[int, str] = {}
CERT_LOCK = __import__("threading").Lock()


def gate_pool_of(db: Session, gate: Node) -> GatePool:
    """The gate's pool, creating a one-gate pool named after it if it has none."""
    if gate.gate_pool_id:
        gp = db.get(GatePool, gate.gate_pool_id)
        if gp:
            return gp
    name, n = gate.name, 1
    while db.query(GatePool).filter_by(name=name).first():
        n += 1
        name = f"{gate.name}-{n}"
    gp = GatePool(name=name)
    db.add(gp)
    db.flush()
    gate.gate_pool_id = gp.id
    return gp


class EntryError(ValueError):
    pass


def resolve_entry(db: Session, entry: str) -> int | None:
    """Parse the route «entry» field into a gate_pool_id (None = direct).
    'gatepool:<id>' — an existing gate pool; 'gate:<id>' — a gate, pooled on the
    fly if needed; 'direct' — no gate. Raises EntryError with a user message."""
    entry = (entry or "").strip()
    if entry == "direct":
        return None
    kind, _, raw = entry.partition(":")
    if not raw.isdigit():
        raise EntryError("Выберите вход маршрута: пул гейтов, гейт или «напрямую»")
    if kind == "gatepool":
        gp = db.get(GatePool, int(raw))
        if gp is None:
            raise EntryError("Пул гейтов не найден")
        return gp.id
    if kind == "gate":
        gate = db.get(Node, int(raw))
        if gate is None or gate.role != ROLE_GATE:
            raise EntryError("Выберите gate-сервер")
        return gate_pool_of(db, gate).id
    raise EntryError("Непонятный вход маршрута")


def start_relay_jobs(request: Request, db: Session, gates: list[Node], pool_name: str) -> None:
    """Raising a relay is a long op — background it on EACH gate, so every gate
    reports its own progress and can't be double-fired."""
    if not gates:
        flash(request, f"В пуле гейтов «{pool_name}» нет гейтов", "error")
        return

    def _do(db: Session, gate: Node) -> str:
        info = pool_ops.provision_gate_relay(db, gate)
        sni = f", SNI-роутер {info['sni']}" if info.get("sni") else ""
        return f"Релей поднят: {info['summary']} (демон {info.get('daemon', '?')}{sni})"

    started, busy = [], []
    for gate in gates:
        (started if jobs.start_node_job(db, gate, "relay", _do) else busy).append(gate.name)
    if started:
        flash(request, f"Подъём релея запущен в фоне: {', '.join(started)} — статус на «Парке».", "success")
    if busy:
        flash(request, f"Уже идёт операция: {', '.join(busy)} — дождитесь завершения.", "error")


def transit_message(info: dict) -> str:
    return f"Транзит цепочек: {info.get('summary', '—')}" + (
        f" (демон {info['daemon']})" if info.get("daemon") else "")


def start_transit_jobs(request: Request, db: Session, nodes: list[Node]) -> None:
    """(Re)install or remove the chain transit on exit1 servers — in the background,
    one job per server, like the relay on gates."""
    def _do(db: Session, node: Node) -> str:
        return transit_message(pool_ops.provision_transit(db, node))

    started, busy = [], []
    for n in nodes:
        (started if jobs.start_node_job(db, n, "transit", _do) else busy).append(n.name)
    if started:
        flash(request, f"Транзит цепочки обновляется в фоне: {', '.join(started)}.", "success")
    if busy:
        flash(request, f"Уже идёт операция: {', '.join(busy)} — после неё нажмите «Применить» ещё раз.", "error")


def int_ids(raw: list[str]) -> list[int]:
    return [int(x) for x in raw if str(x).strip().isdigit()]
