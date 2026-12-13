"""Monitoring — the two views the admin cares about, with NO direct Hub→exit link:

  (а) Management reachability — can the panel manage each node over its real path?
      Gates: Hub → gate directly (SSH). Exits: Hub → gate → exit (the exit's SSH
      port, probed FROM the gate). The panel never connects to an exit directly.
  (б) Client path — gate → its pool's exits on the TRAFFIC ports (VLESS/AWG),
      probed from the gate, plus the relay daemon's live state (which exits it sees
      healthy, which is active, and how much the active one flapped in the last hour).
      A route through a transit pool: gate → its transit servers on the transit ports
      — they forward to the route's server pool, so a successful probe covers the whole
      path — plus what each transit server's daemon sees of the server pool. Servers
      behind a transit are managed (and probed) through a transit server.

Client connectivity goes client → gate → exit, so (а) is for ops only and never
reflects what clients experience. Results are a JSON snapshot in
Setting('monitor_state'); the admin page and the Telegram bot both render it.
`problems` holds only client-impacting, alert-worthy issues. A gate whose relay
state couldn't be READ (a timeout on the gate, not a failure) is shown as unknown
(❔) and never raises «daemon down» / «route down» on its own.

Checks run hourly (bot scheduler), on demand (page button / Telegram /check).
"""

from __future__ import annotations

import json
import logging
import re
import threading
from contextlib import ExitStack
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from .db import SessionLocal

from .models import (
    ExitPool,
    HIST_CLIENT,
    HIST_MGMT,
    Node,
    NodeStatusHistory,
    ROLE_EXIT,
    ROLE_GATE,
    Route,
    Setting,
)
from .nodes import _mgmt_paths, connect

MONITOR_KEY = "monitor_state"
FLAP_ALERT = 4  # active-exit changes/hour at or above which we call it flapping


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _probe_tcp(g, host: str, port: int, timeout: int = 4) -> bool:
    """TCP-connect probe to (host, port) FROM the gate (bash /dev/tcp). The gate is
    the only vantage point that reaches the exits — the panel never probes an exit
    directly from the Hub. A bare connect (no auth) trips nothing."""
    cmd = f"timeout {timeout} bash -c '</dev/tcp/{host}/{int(port)}' 2>/dev/null && echo OPEN || echo DOWN"
    try:
        _rc, out, _ = g.run(cmd, timeout=timeout + 8)
        return out.strip().endswith("OPEN")
    except Exception:
        return False


def _probe_udp(g, host: str, port: int, timeout: int = 3) -> str:
    """Best-effort UDP reachability FROM the gate. UDP has no handshake, so this is
    advisory: `nc -u -z` if present, else 'NA'. The daemon's real health signal is
    the TCP VLESS probe, so AWG health is inferred from that + a live tunnel."""
    cmd = (
        f"if command -v nc >/dev/null 2>&1; then "
        f"nc -u -z -w{timeout} {host} {int(port)} >/dev/null 2>&1 && echo OPEN || echo DOWN; "
        f"else echo NA; fi"
    )
    try:
        _rc, out, _ = g.run(cmd, timeout=timeout + 8)
        return out.strip() or "NA"
    except Exception:
        return "NA"


_ACTIVE_RE = re.compile(r"active=\[([^\]]*)\]\s*\(healthy=\[([^\]]*)\]")


def _ips(s: str) -> list[str]:
    return [x.strip().strip("'\"") for x in s.split(",") if x.strip()]


def _for_pool(line: str, pool_name: str | None) -> bool:
    """A relay-daemon log line about `pool_name`. The v2 daemon logs one line per
    server pool («pool=<name> active=…»); a v1 daemon (one pool) has no pool= tag."""
    if "pool=" not in line:
        return True
    return pool_name is not None and f"pool={pool_name} active=" in line


def _daemon_view(g, pool_name: str | None = None) -> dict:
    """Read the relay daemon's live state for one server pool from an already-open
    gate session (the running client-path truth: which exits it sees healthy, which
    is active, and the number of active-exit changes in the last hour)."""
    view: dict = {"daemon": None, "active": [], "healthy": [], "flaps_1h": None}
    if g is None:
        return view
    # The service state first: a slow journal must never read as «daemon down».
    try:
        _rc, st, _ = g.run("systemctl is-active vespn-relay 2>&1", timeout=15)
        view["daemon"] = (st or "").strip()
    except Exception as e:
        view["unknown"] = f"состояние релея не прочитано: {_why(e)}"
        return view
    if view["daemon"] != "active":
        return view
    try:
        # Only the tail of the unit's log since boot: journalctl walks it from the
        # end, so a big journal (or a cold disk cache) doesn't matter. The daemon
        # logs its pools on start and on every change, so the last line is current.
        _rc, act, _ = g.run(
            "journalctl -u vespn-relay -b -n 2000 --no-pager 2>/dev/null | grep active= | tail -300",
            timeout=30,
        )
        mine = [l for l in (act or "").splitlines() if _for_pool(l, pool_name)]
        m = _ACTIVE_RE.search(mine[-1]) if mine else None
        if m:
            view["active"] = _ips(m.group(1))
            view["healthy"] = _ips(m.group(2))
        else:
            view["unknown"] = "в журнале релея нет записи о выходах"
            return view
        _rc, flaps, _ = g.run(
            "journalctl -u vespn-relay --no-pager --since '-1 hour' 2>/dev/null | grep active=",
            timeout=30,
        )
        # The v2 daemon re-logs EVERY pool on any change, so count only the lines
        # where this pool's active member actually changed.
        changes, prev = 0, None
        for l in (flaps or "").splitlines():
            if not _for_pool(l, pool_name):
                continue
            mm = _ACTIVE_RE.search(l)
            cur = mm.group(1) if mm else None
            if prev is not None and cur != prev:
                changes += 1
            prev = cur
        view["flaps_1h"] = changes
    except Exception as e:
        view["unknown"] = f"журнал релея не прочитан: {_why(e)}"
    return view


def _why(e: Exception) -> str:
    """A readable reason for a failed check (a timeout has an empty message)."""
    import socket

    if isinstance(e, (TimeoutError, socket.timeout)) or "timed out" in str(e).lower():
        return "таймаут"
    return (str(e) or type(e).__name__)[:100]


# A full check is minutes of SSH (one direct session per gate, each exit probed from
# its gate). Running it inside the request blocks the page until it finishes — and
# behind a 100 s reverse-proxy it would 524. So the page button fires it in the
# background and returns at once; the page polls `check_running()` and reloads when
# it clears.
_check_lock = threading.Lock()
_check_running = False


def check_running() -> bool:
    return _check_running


def run_checks_async() -> bool:
    """Start run_checks() in a background daemon thread (its own DB session). Returns
    False if a check is already in progress, so the handler can say «уже идёт»
    instead of launching a duplicate."""
    global _check_running
    with _check_lock:
        if _check_running:
            return False
        _check_running = True

    def _bg() -> None:
        global _check_running
        db = SessionLocal()
        try:
            run_checks(db)
        except Exception:
            logging.getLogger("vpnpanel.monitor").exception("monitor check (background) failed")
        finally:
            db.close()
            with _check_lock:
                _check_running = False

    threading.Thread(target=_bg, name="monitor-check", daemon=True).start()
    return True


def run_checks(db: Session) -> dict:
    """Probe everything, store + return the snapshot. Opens ONE direct SSH session
    per gate (Hub→gate — the only direct connection the panel makes) and reaches
    every exit from its gate, so no direct Hub→exit link is ever created."""
    prev = get_state(db) or {}
    snap: dict = {"at": _now_iso(), "nodes": [], "routes": [], "problems": []}
    routes = db.query(Route).order_by(Route.name).all()
    all_nodes = db.query(Node).order_by(Node.id).all()
    pools = {p.id: p for p in db.query(ExitPool).all()}  # Node has pool_id, no .pool rel

    def _pool_name(node: Node) -> str | None:
        p = pools.get(node.pool_id)
        return p.name if p else None

    # The hops in front of an exit, in the order management tries them (the panel
    # falls back to the next gate when one can't reach the exit): one gate, or for
    # a server behind a transit pool a gate and a transit server.
    paths_for_exit: dict[int, list[list[Node]]] = {
        n.id: _mgmt_paths(n) for n in all_nodes if n.role == ROLE_EXIT
    }

    mgmt_state: dict[int, bool] = {}    # node_id -> Hub→node management reachable
    client_state: dict[int, bool] = {}  # exit node_id -> gate→exit (VLESS) reachable

    with ExitStack() as stack:
        gsess: dict[int, object | None] = {}  # gate.id -> open session (reused) or None

        def gate_g(gate: Node):
            if gate.id not in gsess:
                try:
                    gsess[gate.id] = stack.enter_context(connect(gate))
                except Exception:
                    gsess[gate.id] = None
            return gsess[gate.id]

        xsess: dict[int, object | None] = {}  # transit server id -> session (through a gate) or None

        def exit_g(node: Node):
            if node.id not in xsess:
                try:
                    xsess[node.id] = stack.enter_context(connect(node))
                except Exception:
                    xsess[node.id] = None
            return xsess[node.id]

        # --- view (а): management reachability -----------------------------
        for n in all_nodes:
            if n.role == ROLE_GATE:
                g_ok = gate_g(n) is not None
                mgmt_state[n.id] = g_ok
                snap["nodes"].append({
                    "name": n.name, "role": "gate",
                    "mgmt_ok": g_ok, "via": "Хаб→гейт напрямую",
                })
            else:
                paths = paths_for_exit.get(n.id) or []
                gates = [p[0] for p in paths if len(p) == 1]
                if paths and len(paths[0]) > 1:
                    # Behind a transit pool: from a transit server (reached through a gate).
                    transits: list[Node] = []
                    for p in paths:
                        if p[1] not in transits:
                            transits.append(p[1])
                    mgmt, via = False, ""
                    for t in transits:
                        x = exit_g(t)
                        if x is not None and _probe_tcp(x, n.ssh_host, n.ssh_port or 22):
                            mgmt = True
                            via = f"через {getattr(x, 'via', '') or 'гейт'} → {t.name}"
                            break
                    if not mgmt:
                        via = f"ни через один транзит ({', '.join(t.name for t in transits)})"
                    mgmt_state[n.id] = mgmt
                    snap["nodes"].append({
                        "name": n.name, "role": "exit",
                        "pool": _pool_name(n), "sync": n.sync_state,
                        "gate": paths[0][0].name, "mgmt_ok": mgmt, "via": via,
                    })
                elif not gates:
                    snap["nodes"].append({
                        "name": n.name, "role": "exit",
                        "pool": _pool_name(n), "sync": n.sync_state,
                        "gate": None, "mgmt_ok": None, "via": "нет гейта",
                    })
                    if n.pool_id:
                        snap["problems"].append(
                            f"выход «{n.name}»: нет гейта — управление невозможно (только через гейт)"
                        )
                else:
                    gate, mgmt = gates[0], False
                    for cand in gates:
                        g = gate_g(cand)
                        if g is not None and _probe_tcp(g, n.ssh_host, n.ssh_port or 22):
                            gate, mgmt = cand, True
                            break
                    mgmt_state[n.id] = mgmt
                    via = f"через {gate.name}" if mgmt or len(gates) == 1 else \
                        f"ни через один гейт ({', '.join(x.name for x in gates)})"
                    snap["nodes"].append({
                        "name": n.name, "role": "exit",
                        "pool": _pool_name(n), "sync": n.sync_state,
                        "gate": gate.name, "mgmt_ok": mgmt, "via": via,
                    })

        # --- view (б): client path (gate → pool exits on traffic ports) ----
        # Every gate of the route's gate pool is a separate entry point, so each one
        # is checked on its own: one dead gate is an alert (it's a ban signal) even
        # while the others keep the route alive.
        for r in routes:
            pool = r.pool
            if not pool or not r.gates or not r.enabled:
                continue  # a route switched off on purpose is no alarm
            if r.chain:
                _check_chain(r, gate_g, exit_g, snap, client_state)
                continue
            working = unknown = 0
            for gate in r.gates:
                g = gate_g(gate)
                view = _daemon_view(g, pool.name)
                names = {m.public_host: m.name for m in pool.members}
                exits = []
                # TCP traffic ports of the pool: VLESS and/or NaiveProxy (443) — each
                # checked; AWG-only pools: SSH (whether the host is up at all).
                tports = ([("VLESS", pool.vless_port)] if "vless" in pool.protocols else []) + \
                         ([("Naive", 443)] if "naive" in pool.protocols else [])
                for m in pool.members:
                    ports = tports or [("SSH", m.ssh_port or 22)]
                    if g is not None:
                        tcp = {f"{lbl} :{port}": _probe_tcp(g, m.public_host, port) for lbl, port in ports}
                        vless_ok: bool | None = all(tcp.values())
                        awg = _probe_udp(g, m.public_host, pool.awg_port) if "awg" in pool.protocols else "NA"
                        client_state[m.id] = client_state.get(m.id, False) or bool(vless_ok)
                    else:
                        tcp, vless_ok, awg = {}, None, None
                    exits.append({
                        "name": m.name, "tcp": tcp,
                        "vless_port": ports[0][1], "vless_ok": vless_ok,
                        "awg_port": pool.awg_port, "awg": awg,
                    })
                active = [names.get(ip, ip) for ip in view.get("active", [])]
                # (б): "down" = the gate can't reach the exit's traffic port right
                # now (fresh probe), independent of the daemon's hysteretic list.
                down = [e["name"] + "".join(f" ({k} ✗)" for k, ok in e["tcp"].items() if not ok)
                        for e in exits if e["vless_ok"] is False]
                gate_up = (g is not None) and view.get("daemon") == "active"
                if gate_up and view.get("active"):
                    working += 1
                elif g is not None and view.get("unknown"):
                    unknown += 1
                snap["routes"].append({
                    "route": r.name, "gate": gate.name,
                    "route_id": r.id, "gate_id": gate.id, "reach": g is not None,
                    "gate_up": gate_up, "daemon": view.get("daemon"),
                    "active": active,
                    "healthy": [names.get(ip, ip) for ip in view.get("healthy", [])],
                    "down": down, "exits": exits,
                    "flaps_1h": view.get("flaps_1h"), "unknown": view.get("unknown"),
                })
                # alert-worthy (client-impacting) only:
                where = f"маршрут «{r.name}», гейт {gate.name}"
                if g is None:
                    snap["problems"].append(f"{where}: гейт недоступен с Hub")
                elif view.get("unknown"):
                    pass  # not read this time — shown as ❔, no alert on a slow check
                elif view.get("daemon") != "active":
                    snap["problems"].append(f"{where}: релей-демон не работает ({view.get('daemon')})")
                elif not view.get("active"):
                    snap["problems"].append(f"{where}: НЕТ активного выхода — все упали!")
                elif (view.get("flaps_1h") or 0) >= FLAP_ALERT:
                    snap["problems"].append(
                        f"{where}: флаппинг выхода ({view['flaps_1h']} переключений/час)"
                    )
            if working == 0 and unknown == 0:
                snap["problems"].append(f"маршрут «{r.name}»: НИ ОДНОГО рабочего гейта — маршрут лежит")

        # --- where exits go out to the internet (the flag on «Парк»): once a day,
        # a few per check, asked from the exit itself over its management path ---
        from .nodes import egress_due, note_egress

        for n in [n for n in all_nodes if n.role == ROLE_EXIT and mgmt_state.get(n.id) and egress_due(n)][:3]:
            x = exit_g(n)
            if x is not None:
                note_egress(db, n, x)

        # --- who sees whom: every gate × every exit (the «Связность» matrix) ---
        try:
            snap["matrix"] = _matrix(db, routes, all_nodes, pools, gate_g, snap)
        except Exception as e:  # the matrix is a hint for the admin, never a reason to fail
            snap["matrix"] = {"error": _why(e)}

    try:
        snap["diagnoses"] = diagnose(db, snap, prev)
    except Exception as e:
        import logging

        logging.getLogger("vpnpanel.monitor").exception("diagnose failed")
        snap["diagnoses"] = []
        snap["diagnose_error"] = _why(e)
    _clear_acks(db, snap)

    _record_transitions(db, mgmt_state, HIST_MGMT)
    _record_transitions(db, client_state, HIST_CLIENT)

    s = db.get(Setting, MONITOR_KEY)
    if s is None:
        db.add(Setting(key=MONITOR_KEY, value=json.dumps(snap)))
    else:
        s.value = json.dumps(snap)
    db.commit()
    return snap


def _transit_daemon_view(x, pool_name: str) -> dict:
    """The transit daemon's live state on a transit server for one server pool:
    {daemon, active, healthy, unknown} — the same reading as on a gate, from the
    vespn-transit unit. An empty answer is «not read», never «down»."""
    view: dict = {"daemon": None, "active": [], "healthy": []}
    if x is None:
        return view
    try:
        _rc, st, _ = x.run("systemctl is-active vespn-transit 2>&1", timeout=15)
        view["daemon"] = (st or "").strip()
        if view["daemon"] != "active":
            return view
        _rc, act, _ = x.run(
            "journalctl -u vespn-transit -b -n 2000 --no-pager 2>/dev/null | grep active= | tail -300",
            timeout=30)
        mine = [l for l in (act or "").splitlines() if _for_pool(l, pool_name)]
        m = _ACTIVE_RE.search(mine[-1]) if mine else None
        if m:
            view["active"], view["healthy"] = _ips(m.group(1)), _ips(m.group(2))
        else:
            view["unknown"] = "в журнале транзита нет записи о выходах"
    except Exception as e:
        view["unknown"] = f"состояние транзита не прочитано: {_why(e)}"
    return view


def _check_chain(r: Route, gate_g, exit_g, snap: dict, client_state: dict[int, bool]) -> None:
    """Client path of a route through a transit pool (see the module doc), one
    entry per gate: gate → transit servers on the transit ports (a probe that
    connects went through the transit to a server of the pool), plus what each
    transit server's daemon sees of the route's server pool."""
    from . import relay

    if r.chain_problem:
        snap["problems"].append(f"маршрут «{r.name}»: {r.chain_problem}")
        return
    transits = r.active_transits
    group = relay.chain_group_name(r)
    tcp_ports = [(rp.label, int(rp.chain_port)) for rp in r.protos_sorted
                 if rp.enabled and rp.chain_port and rp.protocol != "awg"]
    awg = r.proto("awg")
    awg_port = int(awg.chain_port) if awg is not None and awg.enabled and awg.chain_port else None
    srv = {m.public_host: m for m in r.exits}
    tview: dict[int, dict] = {}
    for t in transits:
        v = _transit_daemon_view(exit_g(t), r.pool.name)
        tview[t.id] = v
        snap.setdefault("transit_views", []).append({
            "route": r.name, "route_id": r.id, "transit": t.name, "transit_id": t.id,
            "daemon": v.get("daemon"), "unknown": v.get("unknown"),
            "active": [srv[ip].name if ip in srv else ip for ip in v.get("active", [])],
            "healthy": [srv[ip].name if ip in srv else ip for ip in v.get("healthy", [])]})
        for ip in v.get("healthy", []):
            if ip in srv:
                client_state[srv[ip].id] = True
        if v.get("daemon") not in (None, "", "active"):
            snap["problems"].append(f"маршрут «{r.name}», транзит {t.name}: транзит не работает ({v['daemon']})")
        elif v.get("daemon") == "active" and not v.get("unknown") and not v.get("active"):
            snap["problems"].append(f"маршрут «{r.name}», транзит {t.name}: не видит ни одного выхода "
                                    f"пула «{r.pool.name}»")
    working = unknown = 0
    for gate in r.gates:
        g = gate_g(gate)
        view = _daemon_view(g, group)
        names = {t.public_host: t.name for t in transits}
        exits = []
        for t in transits:
            ports = tcp_ports or [("SSH", t.ssh_port or 22)]
            if g is not None:
                tcp = {f"{lbl} :{port}": _probe_tcp(g, t.public_host, port) for lbl, port in ports}
                ok: bool | None = all(tcp.values())
                udp = _probe_udp(g, t.public_host, awg_port) if awg_port else "NA"
                if ok and tcp_ports:  # went through the transit to a server of the pool
                    client_state[t.id] = True
                else:
                    client_state.setdefault(t.id, False)
            else:
                tcp, ok, udp = {}, None, None
            tv = tview.get(t.id) or {}
            exits.append({
                "name": t.name, "tcp": tcp, "vless_port": ports[0][1], "vless_ok": ok,
                "awg_port": awg_port, "awg": udp, "transit": tv.get("daemon"),
                "beyond": [srv[ip].name if ip in srv else ip for ip in tv.get("active", [])],
            })
        down = [e["name"] + "".join(f" ({k} ✗)" for k, ok in e["tcp"].items() if not ok)
                for e in exits if e["vless_ok"] is False]
        gate_up = (g is not None) and view.get("daemon") == "active"
        if gate_up and view.get("active"):
            working += 1
        elif g is not None and view.get("unknown"):
            unknown += 1
        snap["routes"].append({
            "route": r.name, "gate": gate.name, "chain": True,
            "route_id": r.id, "gate_id": gate.id, "reach": g is not None,
            "transit_pool": r.transit_pool.name, "pool": r.pool.name,
            "gate_up": gate_up, "daemon": view.get("daemon"),
            "active": [names.get(ip, ip) for ip in view.get("active", [])],
            "healthy": [names.get(ip, ip) for ip in view.get("healthy", [])],
            "down": down, "exits": exits,
            "flaps_1h": view.get("flaps_1h"), "unknown": view.get("unknown"),
        })
        where = f"маршрут «{r.name}», гейт {gate.name}"
        if g is None:
            snap["problems"].append(f"{where}: гейт недоступен с Hub")
        elif view.get("unknown"):
            pass
        elif view.get("daemon") != "active":
            snap["problems"].append(f"{where}: релей-демон не работает ({view.get('daemon')})")
        elif not view.get("active"):
            snap["problems"].append(f"{where}: НЕТ живого сервера транзита — маршрут лежит!")
        elif (view.get("flaps_1h") or 0) >= FLAP_ALERT:
            snap["problems"].append(f"{where}: флаппинг транзита ({view['flaps_1h']} переключений/час)")
    if working == 0 and unknown == 0:
        snap["problems"].append(f"маршрут «{r.name}»: НИ ОДНОГО рабочего гейта — маршрут лежит")


_SAFE_HOST = re.compile(r"^[A-Za-z0-9.:\-]+$")


def _probe_many(g, targets: list[tuple[str, int]], timeout: int = 4) -> dict[tuple[str, int], bool]:
    """TCP-connect probes of many (host, port) FROM the gate in ONE command, all in
    parallel — a gate × every exit costs one round trip and ~`timeout` seconds. A
    target missing from the answer (odd shell, old fake in tests) falls back to
    `_probe_tcp` one by one."""
    targets = [(h, int(p)) for h, p in dict.fromkeys(targets) if _SAFE_HOST.match(h or "")]
    out: dict[tuple[str, int], bool] = {}
    if not targets:
        return out
    script = " ".join(
        f"(timeout {timeout} bash -c '</dev/tcp/{h}/{p}' 2>/dev/null && echo 'T {h} {p} OPEN' || echo 'T {h} {p} DOWN') &"
        for h, p in targets) + " wait"
    try:
        _rc, text, _ = g.run(script, timeout=timeout + 15)
        for line in (text or "").splitlines():
            parts = line.split()
            if len(parts) == 4 and parts[0] == "T" and parts[2].isdigit():
                out[(parts[1], int(parts[2]))] = parts[3] == "OPEN"
    except Exception:
        pass
    for t in targets:
        if t not in out:
            out[t] = _probe_tcp(g, t[0], t[1], timeout)
    return out


def _matrix(db: Session, routes: list[Route], all_nodes: list[Node], pools: dict, gate_g, snap: dict) -> dict:
    """Every gate × every exit on the exit's traffic port, probed from the gate.

    Cells a route actually uses («served») explain why it is down; the others show
    the way out — which exit a gate CAN reach. Exits are probed on their pool's
    traffic port (VLESS, else NaiveProxy 443), a transit server that is no route's
    exit on a transit port, a server no route uses on its SSH port (is the host
    reachable at all). Servers behind a transit pool are never reached from a gate,
    so they aren't columns; the transit → server link comes from the transit
    daemons (`tails`)."""
    from .models import GatePool

    gp_names = {gp.id: gp.name for gp in db.query(GatePool).all()}
    chain_pools = {r.pool_id for r in routes if r.chain and r.pool_id}
    plain_routes: dict[int, list[Route]] = {}
    for r in routes:
        if not r.chain and r.pool_id:
            plain_routes.setdefault(r.pool_id, []).append(r)
    chain_port: dict[int, tuple[int, str]] = {}
    for r in routes:
        if not r.chain:
            continue
        tcp = [rp for rp in r.protos_sorted if rp.enabled and rp.chain_port and rp.protocol != "awg"]
        for t in r.transits:
            if tcp:
                chain_port.setdefault(t.id, (int(tcp[0].chain_port), "транзит"))
    served: set[tuple[int, int]] = set()
    gate_routes: dict[int, list[str]] = {}
    for r in routes:
        if not r.enabled or not r.pool:
            continue
        hops = r.active_transits if r.chain else r.pool.members
        for g in r.gates:
            gate_routes.setdefault(g.id, []).append(r.name)
            for x in hops:
                served.add((g.id, x.id))

    gates = sorted((n for n in all_nodes if n.role == ROLE_GATE and n.gate_pool_id),
                   key=lambda n: (gp_names.get(n.gate_pool_id, ""), n.priority, n.id))
    cols = []
    for n in all_nodes:
        if n.role != ROLE_EXIT or n.pool_id in chain_pools:
            continue
        if plain_routes.get(n.pool_id):
            p = pools.get(n.pool_id)
            if p is not None and "vless" in p.protocols:
                port, label = p.vless_port, "VLESS"
            elif p is not None and "naive" in p.protocols:
                port, label = 443, "Naive"
            else:
                port, label = n.ssh_port or 22, "SSH"
            kind = "exit"
        elif n.id in chain_port:
            (port, label), kind = chain_port[n.id], "transit"
        else:
            port, label, kind = n.ssh_port or 22, "SSH", "free"
        p = pools.get(n.pool_id)
        cols.append({"id": n.id, "name": n.name, "kind": kind, "host": n.public_host,
                     "pool": p.name if p else None, "port": int(port), "label": label,
                     "transit": n.transit_pool_id is not None})
    order = {"exit": 0, "transit": 1, "free": 2}
    cols.sort(key=lambda c: (order[c["kind"]], c["pool"] or "", c["name"]))

    cells: dict[str, dict[str, list]] = {}
    rows = []
    for gate in gates:
        g = gate_g(gate)
        res = _probe_many(g, [(c["host"], c["port"]) for c in cols]) if g is not None and cols else {}
        cells[str(gate.id)] = {
            str(c["id"]): [res.get((c["host"], c["port"])) if g is not None else None,
                           (gate.id, c["id"]) in served]
            for c in cols
        }
        rows.append({"id": gate.id, "name": gate.name, "pool": gp_names.get(gate.gate_pool_id),
                     "routes": gate_routes.get(gate.id, []), "reach": g is not None})
    mgmt = {n["name"]: n.get("mgmt_ok") for n in snap.get("nodes", [])}
    for c in cols:
        seen = sum(1 for row in cells.values() if row[str(c["id"])][0])
        c["seen"] = seen
        c["alive"] = bool(seen) or mgmt.get(c["name"]) is True
        c.pop("host", None)
    tails = [{"route": v["route"], "transit": v["transit"], "exits": v["active"],
              "ok": (bool(v["active"]) if v["daemon"] == "active" and not v.get("unknown") else None)}
             for v in snap.get("transit_views", [])]
    return {"gates": rows, "exits": cols, "cells": cells, "tails": tails}


# --- what's broken and why (the cards on top of «Мониторинг») ------------------
KIND_LABEL = {
    "link": "гейт не видит выход",
    "exit": "выходы не отвечают",
    "relay": "релей на гейте не работает",
    "gate": "гейт недоступен с хаба",
    "unknown": "не проверено",
    "flap": "выход переключается",
    "transit": "транзит",
    "chain": "путь через транзит не собран",
    "server": "сервер не отвечает",
    "nogate": "нет гейта",
}
_CAUSE_ORDER = ("link", "exit", "relay", "gate")


def _gates_word(n: int) -> str:
    return "гейте" if n % 10 == 1 and n % 100 != 11 else "гейтах"


def _join(names) -> str:
    names = list(dict.fromkeys(names))
    return ", ".join(names)


def diagnose(db: Session, snap: dict, prev: dict | None = None) -> list[dict]:
    """Turn the raw checks into cards: one per broken route (why, who is hit, what to
    do) and one per server that answers nobody. Each card:
    {key, sev: bad|warn|info, kind, kind_label, title, chain, text, since, route_id,
     node_id, impact, actions: [{label, href} | {label, post, fields}], hint}.
    `since` survives from the previous snapshot while the card's key stays."""
    from . import impact as impact_ops

    m = snap.get("matrix") or {}
    cells = m.get("cells") or {}
    cols = {c["name"]: c for c in m.get("exits", [])}
    gate_name = {g["id"]: g["name"] for g in m.get("gates", [])}
    mgmt = {n["name"]: n for n in snap.get("nodes", [])}

    def cell(gid, eid):
        return ((cells.get(str(gid)) or {}).get(str(eid)) or [None, False])[0]

    def seen_by(name: str, but: set[int]) -> list[str]:
        c = cols.get(name)
        if not c:
            return []
        return [gate_name.get(int(gid), "?") for gid, row in cells.items()
                if int(gid) not in but and (row.get(str(c["id"])) or [None])[0]]

    def alive_elsewhere(name: str, gid: int) -> bool:
        return bool(seen_by(name, {gid})) or (mgmt.get(name) or {}).get("mgmt_ok") is True

    entries: dict[int, list[dict]] = {}
    for e in snap.get("routes", []):
        if e.get("route_id") is not None:
            entries.setdefault(e["route_id"], []).append(e)

    routes = db.query(Route).order_by(Route.name).all()
    status: dict[int, dict] = {}
    for r in routes:
        es = entries.get(r.id) or []
        ok, unk, bad = [], [], []
        for e in es:
            if e.get("gate_up") and e.get("active"):
                ok.append(e)
            elif e.get("unknown") and e.get("reach", True):
                unk.append(e)
            elif not e.get("reach", True):
                bad.append((e, "gate"))
            elif e.get("daemon") != "active":
                bad.append((e, "relay"))
            else:
                names = [x["name"] for x in e.get("exits", [])]
                bad.append((e, "link" if any(alive_elsewhere(n, e["gate_id"]) for n in names) else "exit"))
        status[r.id] = {"ok": ok, "unk": unk, "bad": bad, "all": es}
    working = {rid for rid, s in status.items() if s["ok"]}

    out: list[dict] = []
    for r in routes:
        if not r.enabled or r.pool is None:
            continue
        key = f"route:{r.id}"
        if r.chain and r.chain_problem:
            out.append({"key": key, "sev": "bad", "kind": "chain", "title": r.name, "chain": True,
                        "route_id": r.id, "text": f"Путь через транзит не собран: {r.chain_problem}. Гейты маршрут не пересылают.",
                        "actions": [{"label": "Открыть маршрут", "href": f"/admin/park?open={r.id}"}]})
            continue
        st = status.get(r.id)
        if not st or not st["all"]:
            continue
        ok, unk, bad, es = st["ok"], st["unk"], st["bad"], st["all"]
        notes = []
        for v in snap.get("transit_views", []):
            if v.get("route_id") != r.id:
                continue
            if v.get("daemon") not in (None, "", "active"):  # "" = not read
                notes.append(f"на {v['transit']} транзит не работает ({v['daemon']})")
            elif v.get("daemon") == "active" and not v.get("unknown") and not v.get("active"):
                notes.append(f"{v['transit']} не видит ни одного выхода пула «{r.pool.name}»")
        notes = list(dict.fromkeys(notes))
        if not bad:
            flaps = [e for e in ok if (e.get("flaps_1h") or 0) >= FLAP_ALERT]
            if unk and not ok:
                out.append({"key": key, "sev": "info", "kind": "unknown", "title": r.name, "chain": r.chain,
                            "route_id": r.id, "text": "Состояние релея не прочитано: " + _join(
                                f"{e['gate']} ({e['unknown']})" for e in unk) + ". Тревоги нет — проверка повторится.",
                            "actions": []})
            elif flaps:
                out.append({"key": key, "sev": "warn", "kind": "flap", "title": r.name, "chain": r.chain,
                            "route_id": r.id, "text": _join(f"{e['gate']}: {e['flaps_1h']} переключений за час"
                                                            for e in flaps)
                            + ". Выход то виден, то нет — клиентов может перебрасывать.", "actions": [
                                {"label": "Открыть маршрут", "href": f"/admin/park?open={r.id}"}]})
            elif notes:
                out.append({"key": key, "sev": "warn", "kind": "transit", "title": r.name, "chain": True,
                            "route_id": r.id, "text": _join(notes) + ".", "actions": [
                                {"label": "Применить", "post": f"/admin/routes/{r.id}/apply"}]})
            continue

        sev = "bad" if not ok and not unk else "warn"
        causes = [c for c in _CAUSE_ORDER if any(cc == c for _, cc in bad)]
        kind = causes[0]
        parts: list[str] = []
        if ok:
            parts.append(f"Через {_join(e['gate'] for e in ok)} всё в порядке.")
        bad_gate_ids = {e["gate_id"] for e, _ in bad}
        link = [(e, c) for e, c in bad if c == "link"]
        if link:
            unseen = _join(x["name"] for e, _ in link for x in e.get("exits", []) if x.get("vless_ok") is False)
            lg = [e["gate"] for e, _ in link]
            alive_where = []
            for nm in dict.fromkeys(x["name"] for e, _ in link for x in e.get("exits", [])):
                where = seen_by(nm, bad_gate_ids)
                if where:
                    alive_where.append(f"{nm} виден с {_join(where)}")
                elif (mgmt.get(nm) or {}).get("mgmt_ok"):
                    alive_where.append(f"{nm} — хаб им управляет")
            what = "сервер транзита" if r.chain else "выход" + ("ы" if len(unseen.split(", ")) > 1 else "")
            parts.append(f"{_join(lg)} не {'видит' if len(lg) == 1 else 'видят'} {what} {unseen or '—'} "
                         f"по портам трафика, хотя {'они живы' if len(unseen.split(', ')) > 1 else 'он жив'}"
                         + (f": {'; '.join(alive_where)}" if alive_where else "")
                         + ". Похоже на блокировку между сетями — сами серверы ни при чём.")
        dead = [x["name"] for e, c in bad if c == "exit" for x in e.get("exits", [])]
        if dead:
            parts.append(f"{'Серверы транзита' if r.chain else 'Выходы'} {_join(dead)} не отвечают ни с одного гейта.")
        for e, c in bad:
            if c == "relay":
                parts.append(f"{e['gate']}: релей-демон не работает ({e.get('daemon') or '?'}).")
            elif c == "gate":
                parts.append(f"{e['gate']} недоступен с хаба.")
        if ok:
            parts.append("Подписки переключатся на рабочий вход сами, одиночные конфиги с неработающим входом — нет.")
        parts += [n[0].upper() + n[1:] + "." for n in notes]

        actions: list[dict] = []
        hint = ""
        if link:
            lgids = [e["gate_id"] for e, _ in link]
            mine = {x.id for x in (r.transits if r.chain else r.pool.members)} | {x.id for x in r.exits}
            cands = [c for c in m.get("exits", [])
                     if c["id"] not in mine and c.get("alive")
                     and all(cell(gid, c["id"]) for gid in lgids)]
            cands.sort(key=lambda c: ({"free": 0, "transit": 1, "exit": 2}[c["kind"]], c["name"]))
            for c in cands[:2]:
                if r.chain:
                    actions.append({"label": f"Добавить {c['name']} в пул транзита «{r.transit_pool.name}»",
                                    "post": f"/admin/nodes/{c['id']}/transit_pool",
                                    "fields": {"transit_pool_id": r.transit_pool_id}})
                else:
                    actions.append({"label": f"Перенести {c['name']} в пул «{r.pool.name}»"
                                             + (f" (сейчас в «{c['pool']}»)" if c.get("pool") else ""),
                                    "href": f"/admin/scenarios?node={c['id']}&pool={r.pool_id}"})
            if not cands:
                hint = "Ни один известный выход не виден с этих гейтов — нужен другой сервер или другой гейт."
        if r.chain and ok:
            e = ok[0]
            tid = next((t.id for t in r.active_transits if t.name in (e.get("active") or [])), None)
            if tid is not None and not r.chain_pinned:
                actions.insert(0, {"label": f"Закрепить маршрут за {e['gate']}", "post": f"/admin/routes/{r.id}/chain",
                                   "fields": {"pinned": "1", "pin_gate_id": e["gate_id"], "pin_transit_id": tid}})
        for nm in dict.fromkeys(dead):
            node = db.query(Node).filter_by(name=nm).first()
            if node is not None:
                actions.append({"label": f"Проверить SSH {nm}", "post": f"/admin/nodes/{node.id}/test"})
        if "relay" in causes:
            actions.append({"label": "Пересобрать релей", "post": f"/admin/routes/{r.id}/provision_relay"})
        actions.append({"label": "Открыть маршрут", "href": f"/admin/park?open={r.id}"})

        if sev == "bad":
            imp = impact_ops.routes_impact(db, {r.id}, working)
            impact = {"devices": imp["devices"], "users": imp["users"], "lost": imp["lost"],
                      "subs": imp["subs"], "stranded": len(imp["stranded"])}
        else:
            links = sum(1 for d in r_devices(db, r) if impact_ops._kind(d) == "link")
            impact = {"links": links}
        out.append({
            "key": key, "sev": sev, "kind": kind,
            "kind_label": (f"работает на {len(ok)} {_gates_word(len(ok))} из {len(es)}" if ok else KIND_LABEL[kind]),
            "cause_label": KIND_LABEL[kind], "title": r.name, "chain": r.chain, "route_id": r.id,
            "text": " ".join(parts), "impact": impact, "actions": actions, "hint": hint,
        })

    # servers nobody reaches (exits of routes and transit servers; spare servers don't alarm)
    for c in m.get("exits", []):
        if c["kind"] == "free" or c.get("alive"):
            continue
        n = mgmt.get(c["name"]) or {}
        users = [r.name for r in routes if r.enabled and r.pool and (
            any(x.id == c["id"] for x in (r.active_transits if r.chain else r.pool.members)))]
        fine = [u for u in users if any(rr.name == u and rr.id in working for rr in routes)]
        out.append({
            "key": f"node:{c['id']}", "sev": "warn", "kind": "server", "title": c["name"], "chain": False,
            "node_id": c["id"],
            "text": "Не виден ни с одного гейта" + (f", управление: {n.get('via')}" if n.get("via") else "")
                    + ". Скорее всего, сервер перегружен или лёг у провайдера."
                    + (f" Клиенты не страдают: {_join(fine)} работа{'ет' if len(fine) == 1 else 'ют'} через другие выходы."
                       if fine and len(fine) == len(users) else ""),
            "actions": [{"label": "Проверить SSH", "post": f"/admin/nodes/{c['id']}/test"},
                        {"label": "Открыть в парке", "href": "/admin/park?tab=servers"}],
        })
    for n in snap.get("nodes", []):
        if n.get("role") == "exit" and n.get("mgmt_ok") is None and n.get("pool"):
            node = db.query(Node).filter_by(name=n["name"]).first()
            out.append({"key": f"node:{node.id if node else n['name']}", "sev": "warn", "kind": "nogate",
                        "title": n["name"], "chain": False, "node_id": node.id if node else None,
                        "text": f"В пуле «{n['pool']}», но перед пулом нет гейта — панель управляет выходами "
                                f"только через гейт. Подключите пул к маршруту с пулом гейтов.",
                        "actions": [{"label": "Открыть в парке", "href": "/admin/park?tab=servers"}]})

    before = {d["key"]: d.get("since") for d in (prev or {}).get("diagnoses", []) or []}
    now = snap.get("at") or _now_iso()
    for d in out:
        d.setdefault("kind_label", KIND_LABEL.get(d["kind"], d["kind"]))
        d.setdefault("cause_label", KIND_LABEL.get(d["kind"], d["kind"]))
        d.setdefault("hint", "")
        d.setdefault("impact", None)
        d.setdefault("route_id", None)
        d.setdefault("node_id", None)
        d["since"] = before.get(d["key"]) or now
    out.sort(key=lambda d: ({"bad": 0, "warn": 1, "info": 2}[d["sev"]], d["title"]))
    return out


def r_devices(db: Session, r: Route) -> list:
    from .models import Device

    return db.query(Device).filter(Device.route_id == r.id).all()


def route_states(snap: dict | None) -> dict[int, str]:
    """{route id: ok | warn | bad} from the last check — what clients are told.
    A route without a fresh verdict (not checked, state not read) is left out."""
    if not snap:
        return {}
    out: dict[int, str] = {}
    by: dict[int, list[dict]] = {}
    for e in snap.get("routes", []):
        if e.get("route_id") is not None:
            by.setdefault(e["route_id"], []).append(e)
    for rid, es in by.items():
        ok = sum(1 for e in es if e.get("gate_up") and e.get("active"))
        unk = sum(1 for e in es if e.get("unknown") and e.get("reach", True))
        if ok == len(es):
            out[rid] = "ok"
        elif ok:
            out[rid] = "warn"
        elif not unk:
            out[rid] = "bad"
    return out


def fresh_state(db: Session, max_age_h: int = 3) -> dict | None:
    """The last snapshot if it is FRESH, else None — clients are better told nothing
    than something hours old."""
    snap = get_state(db)
    try:
        at = datetime.fromisoformat((snap or {}).get("at", ""))
    except ValueError:
        return None
    if (datetime.now(timezone.utc) - at).total_seconds() > max_age_h * 3600:
        return None
    return snap


def client_states(db: Session, max_age_h: int = 3) -> dict[int, str]:
    """route_states of a FRESH check only (`fresh_state`). `acked` routes («чиним»)
    get the state 'bad_ack'/'warn_ack'."""
    snap = fresh_state(db, max_age_h)
    if snap is None:
        return {}
    st = route_states(snap)
    for rid in acks(db):
        if st.get(rid) in ("bad", "warn"):
            st[rid] += "_ack"
    return st


def alive_ids(snap: dict | None) -> set[int] | None:
    """Servers the last check saw working (seen from a gate or managed) — None when
    there is no matrix yet (callers then trust the sync state)."""
    m = (snap or {}).get("matrix") or {}
    if not m.get("exits"):
        return None
    return {c["id"] for c in m["exits"] if c.get("alive")}


# --- admin marks: «we're on it» (told to clients) and «don't remind» (alerts) ---
ACK_KEY = "monitor_ack"     # {route id: iso} — the outage is known, clients see «чиним»
MUTE_KEY = "monitor_mute"   # {card key: iso until} — no Telegram alerts about it till then


def _get_json(db: Session, key: str) -> dict:
    s = db.get(Setting, key)
    try:
        v = json.loads(s.value) if s and s.value else {}
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def _put_json(db: Session, key: str, value: dict) -> None:
    s = db.get(Setting, key)
    if s is None:
        db.add(Setting(key=key, value=json.dumps(value)))
    else:
        s.value = json.dumps(value)
    db.commit()


def acks(db: Session) -> set[int]:
    return {int(k) for k in _get_json(db, ACK_KEY) if str(k).isdigit()}


def set_ack(db: Session, route_id: int, on: bool) -> None:
    v = _get_json(db, ACK_KEY)
    if on:
        v[str(route_id)] = _now_iso()
    else:
        v.pop(str(route_id), None)
    _put_json(db, ACK_KEY, v)


def _clear_acks(db: Session, snap: dict) -> None:
    """An outage mark goes away by itself once the route works again (or is gone)."""
    v = _get_json(db, ACK_KEY)
    if not v:
        return
    st = route_states(snap)
    keep = {k: t for k, t in v.items() if str(k).isdigit() and st.get(int(k)) in ("warn", "bad")}
    if keep != v:
        s = db.get(Setting, ACK_KEY)
        s.value = json.dumps(keep)  # committed with the snapshot


def mutes(db: Session) -> dict[str, str]:
    now = _now_iso()
    return {k: t for k, t in _get_json(db, MUTE_KEY).items() if t > now}


def set_mute(db: Session, key: str, days: int) -> None:
    from datetime import timedelta

    v = mutes(db)
    if days > 0:
        v[key] = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds")
    else:
        v.pop(key, None)
    _put_json(db, MUTE_KEY, v)


def alert_signature(snap: dict, muted: dict[str, str]) -> list[str]:
    """What the Telegram alert compares between checks: the cards not muted (their
    key and severity) — a new card, a worse one, or one gone sends a message.
    Snapshots without cards (diagnosis failed) fall back to the raw problems."""
    diags = snap.get("diagnoses")
    if not diags and snap.get("problems") and "diagnose_error" in snap:
        return sorted(snap["problems"])
    return sorted(f"{d['key']}:{d['sev']}" for d in diags or []
                  if d["sev"] != "info" and d["key"] not in muted)


def _record_transitions(db: Session, states: dict[int, bool], kind: str) -> None:
    """Append a history row only when a node's reachability FLIPPED since the last
    recorded value for this kind (keeps the log compact — transitions, not samples)."""
    for nid, up in states.items():
        last = (
            db.query(NodeStatusHistory)
            .filter_by(node_id=nid, kind=kind)
            .order_by(NodeStatusHistory.at.desc(), NodeStatusHistory.id.desc())
            .first()
        )
        if last is None or bool(last.up) != bool(up):
            db.add(NodeStatusHistory(node_id=nid, kind=kind, up=bool(up)))


def node_history(db: Session, node_id: int, limit: int = 20) -> list[NodeStatusHistory]:
    """Recent reachability transitions for a node (newest first), for the UI."""
    return (
        db.query(NodeStatusHistory)
        .filter_by(node_id=node_id)
        .order_by(NodeStatusHistory.at.desc(), NodeStatusHistory.id.desc())
        .limit(limit)
        .all()
    )


def get_state(db: Session) -> dict | None:
    s = db.get(Setting, MONITOR_KEY)
    if not s or not s.value:
        return None
    try:
        return json.loads(s.value)
    except ValueError:
        return None


def _mgmt_mark(n: dict) -> str:
    if n.get("mgmt_ok") is True:
        return "✅"
    if n.get("mgmt_ok") is None:
        return "❔"
    return "⛔"


def summarize(snap: dict | None, muted: dict[str, str] | None = None) -> str:
    """Compact text block for Telegram / logs — two clearly separated sections:
    (б) client path (gate→exits) and (а) management reachability (Hub→nodes), then
    what's broken and why (the cards; muted ones marked 🔕)."""
    if not snap:
        return "Мониторинг ещё не запускался."
    from .config import settings

    lines = [f"🩺 {settings.brand_name} · {snap.get('at','?')} UTC"]

    # --- (б) client path: gate → exits ---
    lines.append("\n📡 Клиентский путь (гейт → выходы):")
    routes = snap.get("routes", [])
    if routes:
        for r in routes:
            mark = "✅" if (r.get("gate_up") and r.get("active")) else ("❔" if r.get("unknown") else "⛔")
            act = ", ".join(r.get("active") or []) or "—"
            if r.get("unknown"):
                lines.append(f"{mark} {r['route']} · {r.get('gate', '?')}: {r['unknown']}")
                continue
            flaps = r.get("flaps_1h")
            extra = f" · флаппинг {flaps}/ч" if (flaps or 0) >= FLAP_ALERT else ""
            down = r.get("down") or []
            downs = f" · не видны гейту: {', '.join(down)}" if down else ""
            lines.append(f"{mark} {r['route']} · {r.get('gate', '?')}: активен {act}{extra}{downs}")
    else:
        lines.append("— маршрутов нет")

    # --- (а) management reachability: Hub → nodes ---
    lines.append("\n🛠 Управляемость (Хаб → ноды):")
    nodes = snap.get("nodes", [])
    gates = [n for n in nodes if n.get("role") == "gate"]
    exits = [n for n in nodes if n.get("role") == "exit"]
    for n in gates:
        lines.append(f"{_mgmt_mark(n)} {n['name']} — гейт, напрямую")
    for n in exits:
        lines.append(f"{_mgmt_mark(n)} {n['name']} — {n.get('via') or 'выход'}")
    if not nodes:
        lines.append("— нод нет")

    probs = snap.get("problems") or []
    diags = [d for d in snap.get("diagnoses") or [] if d["sev"] != "info"]
    if diags:
        lines.append("\n⚠️ Что сломано и почему:")
        for d in diags:
            mark = "🔕" if d["key"] in (muted or {}) else ("⛔" if d["sev"] == "bad" else "⚠️")
            lines.append(f"{mark} {d['title']} — {d.get('kind_label', '')}: {d['text']}")
    elif probs:
        lines.append("\n⚠️ Проблемы:\n" + "\n".join("• " + p for p in probs))
    else:
        lines.append("\nПроблем нет.")
    return "\n".join(lines)
