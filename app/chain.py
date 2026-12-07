"""Chain routes (gate → exit1 → exit2): ports and bookkeeping.

A chain route's clients enter through its gate pool like any gated route; the
gates forward to one of the route's exit1 servers (failover by priority, or the
pinned one), which forwards to exit2 — the single server of the route's pool that
terminates the protocols. Gates and exit1 only see ciphertext (app/relay.py).

An exit1 may be a regular exit of other routes (variant 1) or a server used only
for the chain (variant 2). Either way it keeps serving whatever else it serves:
the chain only adds a forward on the route's CHAIN PORTS — one per protocol,
unique across all chains and clear of every port the servers use themselves.
"""

from __future__ import annotations

import secrets

from sqlalchemy.orm import Session

from .models import ROLE_EXIT, SYNC_PENDING, ExitPool, Node, Route, RouteProto, RouteTransit

CHAIN_PORT_MIN, CHAIN_PORT_MAX = 18100, 19999
# Ports a server may use for something else: SSH, HTTP(S), 3x-ui's subscription
# and panel defaults, Xray's API.
RESERVED_PORTS = {22, 80, 443, 2096, 8666, 62789}


def _ports_in_use(db: Session) -> set[int]:
    """Ports chain ports must not take: other chains', and every port servers
    listen on for their own services."""
    used = set(RESERVED_PORTS)
    for (p,) in db.query(RouteProto.chain_port).filter(RouteProto.chain_port.isnot(None)):
        used.add(int(p))
    for ssh, xui, awg in db.query(Node.ssh_port, Node.xui_port, Node.awg_port):
        used.update(int(x) for x in (ssh, xui, awg) if x)
    for vless, awg in db.query(ExitPool.vless_port, ExitPool.awg_port):
        used.update(int(x) for x in (vless, awg) if x)
    return used


def alloc_chain_port(db: Session, avoid: set[int] | None = None) -> int:
    """A free chain port (random within the range, so chains don't line up)."""
    used = _ports_in_use(db) | set(avoid or ())
    free = [p for p in range(CHAIN_PORT_MIN, CHAIN_PORT_MAX + 1) if p not in used]
    if not free:
        raise ValueError("закончились порты для цепочек")
    return free[secrets.randbelow(len(free))]


def assign_chain_ports(db: Session, route: Route) -> list[RouteProto]:
    """Give every protocol of a chain route without a chain port one (flushes so
    the next allocation sees it). Returns the protocols that got a port."""
    if not route.chain:
        return []
    got = []
    for rp in route.protos_sorted:
        if rp.chain_port is None:
            rp.chain_port = alloc_chain_port(db)
            db.flush()
            got.append(rp)
    return got


def reassign_busy(db: Session, route: Route, busy: set[tuple[str, int]]) -> list[RouteProto]:
    """Move the route's chain ports that a server listens on (`busy`, from `ss`)
    to free ones. Returns the protocols whose port changed."""
    moved = []
    avoid = {p for _proto, p in busy}
    for rp in route.protos_sorted:
        if rp.chain_port is None:
            continue
        proto = "udp" if rp.protocol == "awg" else "tcp"
        if (proto, int(rp.chain_port)) in busy:
            rp.chain_port = alloc_chain_port(db, avoid=avoid)
            db.flush()
            moved.append(rp)
    return moved


def routes_via(db: Session, node: Node) -> list[Route]:
    """Chain routes `node` is an exit1 of."""
    return (
        db.query(Route)
        .join(RouteTransit, RouteTransit.route_id == Route.id)
        .filter(RouteTransit.node_id == node.id, Route.chain.is_(True))
        .order_by(Route.id)
        .all()
    )


def transit_node_ids(db: Session) -> set[int]:
    """Every server that is an exit1 of some chain."""
    return {
        nid
        for (nid,) in db.query(RouteTransit.node_id)
        .join(Route, Route.id == RouteTransit.route_id)
        .filter(Route.chain.is_(True))
    }


def chains_touching(db: Session, node: Node) -> dict[str, list[Route]]:
    """The chains that change when `node` is deleted — call it BEFORE deleting (the
    rows themselves are dropped by models._node_gone):
    {"via": chains it is an exit1 of or pinned in — their gates must rebuild the
    relay; "exit2": chains it is the only exit2 of — left without one, their exit1
    transits and gates must drop them}."""
    via = {r.id: r for r in routes_via(db, node)}
    for r in db.query(Route).filter(
        Route.chain.is_(True), (Route.pin_gate_id == node.id) | (Route.pin_transit_id == node.id)
    ):
        via[r.id] = r
    exit2 = [r for r in chain_routes_to(db, node.pool_id) if len(r.pool.members) <= 1]
    return {"via": sorted(via.values(), key=lambda r: r.id), "exit2": exit2}


def chain_routes_to(db: Session, pool_id: int | None) -> list[Route]:
    """Chain routes whose exit2 is in pool `pool_id`."""
    if pool_id is None:
        return []
    return db.query(Route).filter(Route.pool_id == pool_id, Route.chain.is_(True)).order_by(Route.id).all()


def set_transits(db: Session, route: Route, node_ids: list[int]) -> None:
    """Replace the route's exit1 list, in the given failover order."""
    want = []
    for nid in node_ids:
        if nid not in want:
            want.append(nid)
    have = {l.node_id: l for l in route.transit_links}
    for nid, link in list(have.items()):
        if nid not in want:
            route.transit_links.remove(link)
    for i, nid in enumerate(want):
        prio = (i + 1) * 10
        if nid in have:
            have[nid].priority = prio
        else:
            route.transit_links.append(RouteTransit(node_id=nid, priority=prio))
    db.flush()


def smart_client_port(db: Session, route: Route, protocol: str, usual: int) -> int | None:
    """Client port of a chain protocol: `usual` (the port an ordinary gated route
    uses, 443) if the gate pool's relay can take it next to the pool's other
    routes, else the chain port itself (unique across chains, so it never clashes
    with one; may with an ordinary route's own odd port — then set it by hand).
    Conservative: chains pinned to other gates count too."""
    from . import relay

    rp = route.proto(protocol)
    if rp is None or route.gate_pool_id is None:
        return None
    if not rp.chain_port:
        return usual
    services: list = []
    for r in (
        db.query(Route)
        .filter(Route.gate_pool_id == route.gate_pool_id, Route.id != route.id)
        .order_by(Route.id)
        .all()
    ):
        if r.pool is None or (r.chain and r.chain_problem):
            continue
        services.extend(relay.route_services(r))
    saved = rp.client_port
    rp.client_port = usual
    try:
        relay.layout(services + relay.route_services(route))
        return usual
    except relay.RelayConflict:
        return int(rp.chain_port)
    finally:
        rp.client_port = saved


# --- creating / changing a chain (used by the admin handlers) -------------
def exit2_pool(db: Session, route_name: str, node: Node, vless_port: int, awg_port: int) -> ExitPool:
    """The pool exit2 is the one server of: its own pool if no route uses it and it
    is alone there, else a fresh pool named after the route."""
    if node.pool_id is not None:
        ep = db.get(ExitPool, node.pool_id)
        if ep is not None and not ep.routes and len(ep.members) <= 1:
            return ep
    from .pool import create_pool  # (pool imports this module)

    ep = create_pool(db, route_name, vless_port=vless_port, awg_port=awg_port)
    node.pool_id = ep.id
    node.sync_state = SYNC_PENDING
    return ep


def check_exit2(db: Session, node: Node | None, route: Route | None = None) -> str:
    """'' if `node` may become the chain's exit2, else why not."""
    if node is None or node.role != ROLE_EXIT:
        return "Выберите сервер-выход для exit2"
    if route is not None and node.pool_id == route.pool_id:
        return ""
    if node.pool_id is not None:
        ep = db.get(ExitPool, node.pool_id)
        if ep is not None and (ep.routes or len(ep.members) > 1):
            return (f"«{node.name}» — в пуле «{ep.name}» другого маршрута: exit2 — отдельный сервер "
                    f"(свободный или один в свободном пуле)")
    return ""


def check_pin(route: Route, gate_id: int | None, transit_id: int | None) -> str:
    """'' if the chain may be pinned to this gate and exit1, else why not."""
    if gate_id is None or transit_id is None:
        return "Для закрепления выберите гейт и exit1"
    if gate_id not in {g.id for g in route.pool_gates}:
        return "Закреплённый гейт должен быть в пуле гейтов маршрута"
    if transit_id not in {t.id for t in route.transits}:
        return "Закреплённый exit1 должен быть среди exit1 цепочки"
    return ""


def ports_note(route: Route) -> str:
    """The chain ports on exit1, for messages: «VLESS :18123, …»."""
    return ", ".join(f"{rp.label} :{rp.chain_port}" for rp in route.protos_sorted if rp.chain_port)


def set_client_ports(db: Session, route: Route, usual: int) -> None:
    """Client ports of a chain's new protocols: the usual port if the gates can take
    it next to their other routes, else the chain port (see chain.smart_client_port)."""
    for rp in route.protos_sorted:
        if rp.client_port is None and rp.chain_port:
            rp.client_port = int(rp.chain_port)  # safe placeholder while deciding
    db.flush()
    for rp in route.protos_sorted:
        if rp.client_port == rp.chain_port:
            rp.client_port = smart_client_port(db, route, rp.protocol, usual)
            db.flush()

