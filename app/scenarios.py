"""Scenarios — operations of several steps where the order matters, run as one
background job with a check before each step (app/jobs.py shows the progress).

«Перенести сервер» moves an exit from its server pool to another; «Заменить выход»
is the same move plus taking the old server out of the target pool once the new one
works. A server is in ONE pool at a time, so the safe order is:

  1. it leaves its old pool and the old pool's gates rebuild their relay — clients
     of the old route stop being sent to it BEFORE its accounts change;
  2. it is rolled out as a clone of the new pool (accounts, keys) — it enters the
     new gates' relay only once that worked (relay.ready_members);
  3. the new pool's gates must reach it on the traffic port — else the job stops
     with the server deployed but named as unreachable;
  4. («Заменить выход») the old server leaves the pool, the gates rebuild the relay.

The preflight says beforehand what each step will do to people and refuses the
move that would leave a route without a live exit.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from . import chain, monitor
from . import pool as pool_ops
from .models import ExitPool, Node, Route, SYNC_PENDING


def _routes_of(db: Session, pool_id: int | None) -> list[Route]:
    if pool_id is None:
        return []
    return db.query(Route).filter(Route.pool_id == pool_id).order_by(Route.name).all()


def _gates(routes: list[Route]) -> list[Node]:
    """The servers right in front of the pool — the ones that must reach its exits:
    the gates, or for a route through a transit pool its transit servers."""
    out: dict[int, Node] = {}
    for r in routes:
        for g in (r.transits if r.chain else r.pool_gates):
            out.setdefault(g.id, g)
    return list(out.values())


def traffic_port(pool: ExitPool) -> tuple[int, str]:
    if "vless" in pool.protocols:
        return pool.vless_port, "VLESS"
    if "naive" in pool.protocols:
        return 443, "NaiveProxy"
    return 0, ""


def preflight(db: Session, node: Node, pool: ExitPool, replace: Node | None = None,
              probe: bool = True) -> dict:
    """Checks before moving `node` into `pool` (and, «Заменить выход», taking
    `replace` out of it): [{state: ok|warn|no, t, d}], blocking (a «no» among them),
    from/to summaries and the plan the job will follow."""
    checks: list[dict] = []

    def add(state, t, d=""):
        checks.append({"state": state, "t": t, "d": d})

    alive = monitor.alive_ids(monitor.get_state(db))
    old_routes = _routes_of(db, node.pool_id) if node.pool_id != pool.id else []
    new_routes = _routes_of(db, pool.id)
    gates = _gates(new_routes)
    tr = any(r.chain for r in new_routes)  # the servers in front are a transit pool's
    Who, who_of, who_one = (("Серверы транзита", "серверов транзита", "сервер транзита") if tr
                            else ("Гейты", "гейтов", "гейт"))

    if node.is_gate:
        add("no", "Это гейт", "переносить между пулами выходов можно только выходы")
    if node.job_running:
        add("no", "На сервере идёт операция", "дождитесь её окончания")
    if node.pool_id == pool.id and replace is None:
        add("no", f"Сервер уже в пуле «{pool.name}»")
    if node.transit_pool_id and any(r.transit_pool_id == node.transit_pool_id for r in new_routes):
        add("warn", "Сервер — в пуле транзита этого же маршрута",
            "транзит маршрута не может слать на самого себя: как сервер транзита он перестанет его нести")
    if not new_routes:
        add("warn", f"У пула «{pool.name}» нет маршрутов",
            "сервер просто войдёт в пул; раскатывать нечего, пока нет маршрута")
    elif not gates and not all(r.is_direct for r in new_routes):
        add("no", "У маршрутов пула нет гейтов", "управлять выходом панель может только через гейт")

    # who reaches it: the new pool's gates, live over SSH (the management path) and,
    # from the last monitor check, on its traffic port
    if probe and gates:
        from contextlib import ExitStack

        from .nodes import connect

        seen, missed = [], []
        with ExitStack() as stack:
            for g in gates:
                try:
                    sess = stack.enter_context(connect(g))
                    ok = monitor._probe_tcp(sess, node.ssh_host, node.ssh_port or 22)
                except Exception:
                    ok = False
                (seen if ok else missed).append(g.name)
        if not missed:
            add("ok", f"{Who} пула «{pool.name}» видят сервер", f"{', '.join(seen)} — по SSH, прямо сейчас")
        elif seen:
            add("warn", f"Сервер виден не со всех {who_of} пула «{pool.name}»",
                f"видят: {', '.join(seen)}; не видят: {', '.join(missed)} — через них маршрут его не получит")
        else:
            add("no", f"Ни один {who_one} пула «{pool.name}» не видит сервер", f"{', '.join(missed)} — по SSH, прямо сейчас")

    # the old route keeps a live exit?
    for r in old_routes:
        rest = [m for m in r.pool.members if m.id != node.id]
        live = [m for m in rest if m.sync_state == "synced" and (alive is None or m.id in alive)]
        devices = len(monitor.r_devices(db, r))
        if not rest:
            add("no", f"«{r.name}» останется без выходов", f"в пуле «{r.pool.name}» других серверов нет; "
                f"устройств на маршруте: {devices}. Сначала добавьте в него другой выход")
        elif not live:
            add("no", f"У «{r.name}» не останется рабочего выхода",
                f"остальные не работают: {', '.join(m.name for m in rest)}")
        else:
            add("warn" if len(live) == 1 else "ok", f"«{r.name}» продолжит работать",
                f"останутся: {', '.join(m.name for m in live)}" + (" — без резерва" if len(live) == 1 else "")
                + ". Клиенты, которые сейчас идут через этот сервер, переключатся сами")
    if replace is not None:
        rest = [m for m in pool.members if m.id != replace.id]
        add("ok", f"После проверки «{replace.name}» уйдёт из пула",
            f"в «{pool.name}» останутся: {', '.join([m.name for m in rest] + [node.name])}. "
            f"Если новый сервер не пройдёт проверку — старый останется на месте")
    via = chain.routes_via(db, node)
    if via:
        add("ok", "Останется сервером транзита", f"{', '.join(r.name for r in via)} — транзит переустановится")

    port, label = traffic_port(pool) if new_routes else (0, "")
    plan = []
    if node.pool_id and old_routes:
        plan.append(f"Убрать из пула «{_pool_name(db, node.pool_id)}» и пересобрать релей его гейтов — "
                    f"клиентов перестанут слать на этот сервер")
    elif node.pool_id and node.pool_id != pool.id:
        plan.append(f"Убрать из пула «{_pool_name(db, node.pool_id)}»")
    plan.append(f"Раскатать как клон пула «{pool.name}»: протоколы, ключи, учётки клиентов"
                + (" — в релей сервер попадёт только после успеха" if gates else ""))
    if gates and port:
        plan.append(f"Проверить с {who_of} ({', '.join(g.name for g in gates)}) порт {label} :{port}")
    if replace is not None:
        plan.append(f"Убрать «{replace.name}» из пула и пересобрать релей")
    return {
        "checks": checks, "blocking": any(c["state"] == "no" for c in checks), "plan": plan,
        "from": {"pool": _pool_name(db, node.pool_id) if node.pool_id else None,
                 "routes": [r.name for r in old_routes]},
        "to": {"pool": pool.name, "routes": [r.name for r in new_routes],
               "gates": [g.name for g in gates], "members": [m.name for m in pool.members]},
    }


def _pool_name(db: Session, pid: int | None) -> str:
    p = db.get(ExitPool, pid) if pid else None
    return p.name if p else "—"


def run_move(db: Session, node: Node, pool_id: int, replace_id: int | None = None) -> str:
    """The job body (see the module doc). Raises with a clear message on a failed step;
    what's done stays done, and the message says where things are."""
    from . import jobs
    from .nodes import connect

    pool = db.get(ExitPool, pool_id)
    if pool is None:
        raise RuntimeError("пул не найден")
    notes: list[str] = []
    old_pid = node.pool_id
    if old_pid != pool.id:
        old_routes = _routes_of(db, old_pid)
        jobs.step(f"Уход из пула «{_pool_name(db, old_pid)}»" if old_pid else "Вход в пул", node)
        node.pool_id = pool.id
        node.sync_state = SYNC_PENDING
        db.commit()
        old_pool = db.get(ExitPool, old_pid) if old_pid else None
        if old_routes and old_pool is not None and _gates(old_routes):
            jobs.step("Релей старого пула без этого сервера", node)
            msg = pool_ops.refresh_pool_relays(db, old_pool)
            jobs.note(msg, node)
            notes.append("старый пул: " + msg)
    jobs.step("Раскатка в новом пуле", node)
    if not _routes_of(db, pool.id):
        notes.append(f"сервер в пуле «{pool.name}»; у пула нет маршрутов — раскатка не нужна")
        return "; ".join(notes)
    deployed = node.has_xui or node.key_installed
    info = pool_ops.provision_pool_exit(db, node, only_missing=deployed)
    rec = info.get("reconcile", {})
    if not rec.get("ok"):
        raise RuntimeError(f"учётки не сверены: {rec.get('error', '?')} — сервер в пуле «{pool.name}», "
                           f"но в релей не попал; повторите «Привести к пулу»")
    notes.append(f"развёрнут в «{pool.name}»: {', '.join(info['installed']) or '—'}")
    if info.get("relay"):
        notes.append(info["relay"])
    port, label = traffic_port(pool)
    gates = _gates(_routes_of(db, pool.id))
    if gates and port:
        jobs.step("Проверка с серверов перед пулом", node)
        missed = []
        for g in gates:
            try:
                with connect(g) as sess:
                    ok = monitor._probe_tcp(sess, node.public_host, port)
            except Exception:
                ok = False
            jobs.note(f"{g.name} → {node.name} {label} :{port} {'✓' if ok else '✕'}", node)
            if not ok:
                missed.append(g.name)
        if len(missed) == len(gates):
            raise RuntimeError(f"ни один сервер перед пулом не видит его на {label} :{port} ({', '.join(missed)}) — "
                               f"он развёрнут в «{pool.name}», но клиентов не получит"
                               + (" ; старый сервер оставлен в пуле" if replace_id else ""))
        if missed:
            notes.append(f"не видят сервер: {', '.join(missed)}")
    if replace_id:
        old = db.get(Node, replace_id)
        if old is not None and old.pool_id == pool.id:
            jobs.step(f"Уход «{old.name}» из пула", node)
            old.pool_id = None
            old.sync_state = SYNC_PENDING
            db.commit()
            if gates:
                msg = pool_ops.refresh_pool_relays(db, pool)
                jobs.note(msg, node)
            notes.append(f"«{old.name}» убран из пула — его сервисы на сервере остались")
    return "; ".join(notes)
