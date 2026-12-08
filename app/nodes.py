"""Service layer: operations on a node, and DB-aware config issuance.

All node access goes over SSH using the node's stored (decrypted) credentials.
"""

from __future__ import annotations

import logging
import re
import secrets
from contextlib import contextmanager

from sqlalchemy.orm import Session, object_session

log = logging.getLogger("vpnpanel.nodes")

# 3x-ui builds the share link's host from the API request Host header, which is
# the SSH tunnel (127.0.0.1) — so force the node's real public host into it.
_VLESS_HOST_RE = re.compile(r"^(vless://[^@]+@)([^:/?#]+)(:\d+)?(.*)$", re.S)


def _rewrite_vless_host(link: str, host: str) -> str:
    m = _VLESS_HOST_RE.match(link)
    if not m:
        return link
    pre, _old, port, rest = m.groups()
    return f"{pre}{host}{port or ''}{rest}"


def _set_vless_label(link: str, label: str) -> str:
    """Set the share link's #fragment — the name the VPN app shows for the config.
    `label` is an ASCII slug (route + user + device), so it needs no escaping and
    renders identically in every client."""
    base = link.split("#", 1)[0]
    return f"{base}#{label}" if label else base

from . import chain, fleetkey, provisioning
from .models import ROLE_EXIT, ROLE_GATE, Node, Route
from .node_ssh import NodeCredentials, SSHNode
from .xui import XUIClient


class NodeOpError(RuntimeError):
    pass


def _fleet_pkey(node: Node):
    """The fleet key for authenticating to this node, or None (then password-only).
    Read-only — never mints the key, so monitor/management stay side-effect free."""
    try:
        sess = object_session(node)
        return fleetkey.pkey(sess) if sess is not None else None
    except Exception:
        return None


def _creds(node: Node) -> NodeCredentials:
    return NodeCredentials(
        host=node.ssh_host,
        port=node.ssh_port,
        username=node.ssh_username,
        password=node.ssh_password,
        pkey=_fleet_pkey(node),
    )


def _chain_routes_via(sess: Session, node: Node) -> list[Route]:
    """Routes behind a gate pool that `node` forwards as a transit server."""
    return [r for r in chain.routes_via(sess, node) if r.gate_pool_id is not None]


def _chain_routes_to(sess: Session, node: Node) -> list[Route]:
    """Routes behind a gate pool and a transit pool whose server pool `node` is in."""
    return [r for r in chain.chain_routes_to(sess, node.pool_id) if r.gate_pool_id is not None]


def _pinned_first(nodes: list[Node], pin_id: int | None) -> list[Node]:
    return sorted(nodes, key=lambda n: 0 if n.id == pin_id else 1)


def _gate_candidates_for(node: Node) -> list[Node]:
    """Gates the panel may jump through to reach an exit, in the order to try them:
    the gates of every gate pool fronting the exit's pool (routes by id, gates by
    priority), then those of the routes it forwards as a transit server. RU DPI drops the
    direct Hub→exit handshake for flagged ranges, but a gate reaches the exit, so
    management SSH is tunnelled through a gate (it only forwards ciphertext, never
    authenticates to the exit). Any gate of those pools will do — so losing one
    gate never cuts the panel off.

    Empty for gates, exits no gated route uses, and pools served only by direct
    routes. (A server behind a transit pool: through a gate AND a transit server, _mgmt_paths.)"""
    try:
        if node.role != ROLE_EXIT:
            return []
        sess = object_session(node)
        if sess is None:
            return []
        seen: set[int] = set()
        gates: list[Node] = []

        def add(gs: list[Node]) -> None:
            for g in gs:
                if g.id not in seen and g.id != node.id:
                    seen.add(g.id)
                    gates.append(g)

        if node.pool_id is not None:
            for r in (
                sess.query(Route)
                .filter(Route.pool_id == node.pool_id, Route.gate_pool_id.isnot(None))
                .order_by(Route.id)
                .all()
            ):
                add(r.pool_gates)
        for r in _chain_routes_via(sess, node):
            add(r.pool_gates)
        if not gates and node.pool_id is not None and not _pool_has_routes(sess, node.pool_id):
            # Exit provisioned before its route exists (first-time self-service): if
            # exactly one gate node is registered, front through it. With several we
            # can't guess — a route must then say which gate pool fronts this pool.
            lone = sess.query(Node).filter(Node.role == ROLE_GATE).all()
            if len(lone) == 1 and lone[0].id != node.id:
                gates = lone
        return gates
    except Exception:
        return []


def _mgmt_paths(node: Node) -> list[list[Node]]:
    """The hops to reach `node` through, in the order to try them. A server behind a
    transit pool: gate → transit server (every gate of the route's gate pool × every
    transit server, the pinned ones
    first) — the gate reaches the transit servers, they reach the server, and no link from
    the Hub or a gate to that server is ever opened. Any other exit: one gate."""
    try:
        sess = object_session(node)
        if sess is None or node.role != ROLE_EXIT:
            return []
        chains = _chain_routes_to(sess, node)
        if chains:
            paths: list[list[Node]] = []
            seen: set[tuple[int, int]] = set()
            for r in chains:
                pin = bool(r.chain_pinned)
                gates = _pinned_first(r.pool_gates, r.pin_gate_id if pin else None)
                transits = _pinned_first(r.transits, r.pin_transit_id if pin else None)
                for g in gates:
                    for t in transits:
                        if node.id in (g.id, t.id) or (g.id, t.id) in seen:
                            continue
                        seen.add((g.id, t.id))
                        paths.append([g, t])
            return paths
        return [[g] for g in _gate_candidates_for(node)]
    except Exception:
        return []


def _pool_has_routes(sess: Session, pool_id: int) -> bool:
    return sess.query(Route.id).filter(Route.pool_id == pool_id).first() is not None


def _jump_creds(gate: Node) -> NodeCredentials:
    return NodeCredentials(
        host=gate.ssh_host, port=gate.ssh_port,
        username=gate.ssh_username, password=gate.ssh_password,
        pkey=_fleet_pkey(gate),
    )


def _gate_creds_for(node: Node) -> NodeCredentials | None:
    """Credentials of the first hop to jump through (see _mgmt_paths)."""
    paths = _mgmt_paths(node)
    return _jump_creds(paths[0][0]) if paths else None


def _exit_needs_gate(node: Node) -> bool:
    """A pooled exit is managed STRICTLY through a gate: the panel never opens a
    direct Hub→exit connection on its own, so no such link exists for RU DPI to
    flag. The exception is a pool that only DIRECT routes use — its clients already
    reach the servers directly, so there's nothing to hide and no gate to use.
    A transit server of a gated route counts as fronted by that route's gates, pooled or
    not. (Gates and exits no route uses have no gate fronting them.)"""
    if node.role != ROLE_EXIT:
        return False
    sess = object_session(node)
    if sess is None:
        return node.pool_id is not None
    if _chain_routes_via(sess, node):
        return True
    if node.pool_id is None:
        return False
    if not _pool_has_routes(sess, node.pool_id):
        return True  # no route yet: stay strict (it will most likely get a gate)
    return (
        sess.query(Route.id)
        .filter(Route.pool_id == node.pool_id, Route.gate_pool_id.isnot(None))
        .first()
        is not None
    )


def _connect_via_paths(node: Node) -> SSHNode:
    """Open SSH to an exit through the first path that works (_mgmt_paths). A hop
    that fails is not retried in the later paths that start the same way."""
    paths = _mgmt_paths(node)
    if not paths:
        raise NodeOpError(
            f"выход «{node.name}»: панель управляет выходом только через гейт, но "
            f"гейт не определён — сначала раскатайте гейт и свяжите его с пулом"
        )
    is_exit2 = len(paths[0]) > 1
    errors: list[str] = []
    dead: set[tuple[int, ...]] = set()
    for path in paths:
        ids = tuple(h.id for h in path)
        if any(ids[:k] in dead for k in range(1, len(ids) + 1)):
            continue
        via = " → ".join(h.name for h in path)
        try:
            n = SSHNode(_creds(node), jump=[_jump_creds(h) for h in path]).connect()
            n.via = via
            return n
        except Exception as e:
            host = getattr(e, "vespn_hop", None)
            for k, h in enumerate(path):
                if host and h.ssh_host == host:
                    dead.add(ids[:k + 1])
                    break
            log.warning("via %s to %s failed: %s", via, node.name, e)
            errors.append(f"{via}: {e}")
    what = "ни по одному пути гейт → транзит" if is_exit2 else "ни через один гейт"
    raise NodeOpError(f"выход «{node.name}» недоступен {what} ({'; '.join(errors)})")


_connect_via_gates = _connect_via_paths  # the old name


@contextmanager
def connect(node: Node, allow_direct: bool = False):
    """SSH to a node. A pooled exit is reached ONLY through a gate (ProxyJump),
    trying the gates of its gate pools in turn; a server behind a transit pool through a gate and
    then a transit server. There is no automatic direct fallback, so the panel never opens
    a Hub→exit connection by itself — if no path can be established we raise
    (instead of hanging on DPI). The sole exception is `allow_direct=True`, an
    explicit admin override (the «connect directly» button) that bypasses the gate
    to diagnose an exit unreachable through it, at the cost of a visible Hub→exit
    connection. Gates, gateless nodes and servers of direct-only pools are
    connected to directly."""
    if _exit_needs_gate(node) and not allow_direct:
        n = _connect_via_paths(node)
    else:
        n = SSHNode(_creds(node)).connect()
    try:
        yield n
    finally:
        n.close()


def open_proxy_tunnel(node: Node, remote_port: int, remote_host: str = "127.0.0.1"):
    """Open a PERSISTENT SSH connection to a pooled exit THROUGH its gate plus a local
    forward to (remote_host, remote_port) on the exit. Returns (SSHNode, local_port,
    forward). Same gate-only rule as connect() — no direct Hub→exit. The caller owns
    all three: call forward.stop() then node.close() when done. Used by the Telegram
    bot to reach an exit's localhost TG proxy via the gate."""
    from .node_ssh import _LocalForward

    if _exit_needs_gate(node):
        n = _connect_via_paths(node)
    else:
        n = SSHNode(_creds(node)).connect()
    fwd = _LocalForward(n.transport, remote_host, remote_port)
    port = fwd.start()
    return n, port, fwd


# --- diagnostics --------------------------------------------------------
def test_node(node: Node, allow_direct: bool = False) -> dict:
    """Probe SSH, the AmneziaWG container, and the 3x-ui API. Never raises.
    `allow_direct` bypasses the gate — the admin «connect directly» override."""
    result = {"ssh": False, "awg": False, "xui": False, "direct": allow_direct, "detail": "", "via": ""}
    try:
        with connect(node, allow_direct=allow_direct) as n:
            result["via"] = getattr(n, "via", "") or ""
            rc, out, _ = n.run("echo ok")
            result["ssh"] = rc == 0 and out.strip() == "ok"
            rc, dps, _ = n.run("docker ps --format '{{.Names}} {{.Image}}'")
            if rc == 0:
                result["awg"] = any(
                    ("awg" in l.lower() or "amnezia" in l.lower()) for l in dps.splitlines() if l.strip()
                )
            if node.has_xui:
                with n.tunnel(node.xui_port) as lport:
                    xui = XUIClient(f"http://127.0.0.1:{lport}/{node.xui_path}", node.xui_token)
                    ib = xui.find_vless_inbound()
                    result["xui"] = True
                    result["detail"] = f"vless inbound id={ib.inbound_id}"
    except Exception as e:  # diagnostics must always return something
        result["detail"] = f"{type(e).__name__}: {e}"
    return result


# Device configs, pool exits and gate relays live in `pool` (it builds on the
# connection helpers above); handlers call it directly.


def _pick_awg_port() -> int:
    """A fresh high UDP port for the AmneziaWG server. We avoid 443/80 and the
    'round' well-known ports that RU DPI tends to target, per the node-ban
    lesson, and stay below the ephemeral range to dodge source-port clashes."""
    return 20000 + secrets.randbelow(25000)  # 20000..44999


def provision_node(db: Session, node: Node) -> dict:
    """Stand up a fresh node end to end: install 3x-ui + the VLESS inbound, and
    deploy the AmneziaWG server (container). Persist the discovered params."""
    from .config import settings

    from . import jobs

    awg_port = _pick_awg_port()  # fresh random port per node (ban lesson)
    jobs.step("SSH и ключ парка", node)
    with connect(node) as n:
        provisioning.install_fleet_key(n, fleetkey.public_line(db))  # key-manage from here on
        jobs.step("Базовые пакеты", node)
        provisioning.ensure_base(n)  # fresh Debian lacks curl, which the installers need
        jobs.step("VLESS: 3x-ui и inbound", node)
        info = provisioning.install_3xui(n)
        provisioning.set_panel_localhost(n)  # panel reachable only via SSH tunnel
        provisioning.pin_xray_version(n, settings.xray_version, info["xui_port"])
        provisioning.create_vless_inbound(
            n, info["xui_path"], info["xui_port"], info["xui_token"], name=node.name
        )
        jobs.step("AmneziaWG", node)
        awg_info = provisioning.install_amneziawg(n, listen_port=awg_port)
        jobs.step("Служебное: fail2ban, подписка", node)
        provisioning.harden_subscription(n)  # no public :2096 sub server
        provisioning.disable_fail2ban(n)      # never ban the gate/panel
    node.xui_path = info["xui_path"]
    node.xui_port = info["xui_port"]
    node.xui_token = info["xui_token"]  # encrypted via setter
    node.awg_port = awg_port
    node.key_installed = True  # fleet key now in authorized_keys → key-managed
    if not node.awg_endpoint_host:
        node.awg_endpoint_host = node.public_host
    db.commit()
    return {**info, "awg_port": awg_port, "awg": awg_info}


# --- where a server goes out to the internet ------------------------------------
EGRESS_URL = "https://www.cloudflare.com/cdn-cgi/trace"
EGRESS_MAX_AGE_H = 24


def read_egress(n) -> tuple[str, str]:
    """(ip, country) the internet sees the server as — asked from the server itself
    (Cloudflare's trace: `ip=…`, `loc=XX`). ('', '') if it couldn't tell."""
    try:
        _rc, out, _ = n.run(f"curl -s --max-time 8 {EGRESS_URL} 2>/dev/null || "
                            f"wget -qO- -T 8 {EGRESS_URL} 2>/dev/null", timeout=25)
    except Exception:
        return "", ""
    kv = dict(line.split("=", 1) for line in (out or "").splitlines() if "=" in line)
    ip, loc = kv.get("ip", "").strip(), kv.get("loc", "").strip().upper()
    if not re.fullmatch(r"[0-9a-fA-F:.]{3,64}", ip):
        ip = ""
    if not re.fullmatch(r"[A-Z]{2}", loc) or loc in ("XX", "T1"):
        loc = ""
    return ip, loc


def note_egress(db: Session, node: Node, n) -> None:
    """Read and store the server's egress through an open session `n` (a country
    set by hand stays). Never raises."""
    from datetime import datetime, timezone

    try:
        ip, loc = read_egress(n)
        if ip:
            node.egress_ip = ip
        if loc and not node.egress_manual:
            node.egress_country = loc
        node.egress_checked_at = datetime.now(timezone.utc)
        db.commit()
    except Exception:
        db.rollback()


def egress_due(node: Node) -> bool:
    from datetime import datetime, timedelta, timezone

    t = node.egress_checked_at
    if t is None:
        return True
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - t > timedelta(hours=EGRESS_MAX_AGE_H)
