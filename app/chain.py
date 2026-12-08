"""Routes through a transit pool («цепочки»: gate pool → transit pool → server pool):
transit ports and bookkeeping.

Clients enter through the route's gate pool like any gated route; the gates forward
the route's TRANSIT PORTS to a member of its transit pool (failover in the pool's
order, or the pinned member), which forwards to a live member of the route's server
pool (failover there too). Gates and transit servers only see ciphertext
(app/relay.py). A transit server may also be an ordinary exit of a server pool: the
transit only adds a forward on the routes' transit ports — one per protocol, unique
across all such routes and clear of every port the servers use themselves.
"""

from __future__ import annotations

import secrets

from sqlalchemy.orm import Session

from .models import ExitPool, Node, Route, RouteProto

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
    """Routes `node` forwards as a member of its transit pool."""
    if node.transit_pool_id is None:
        return []
    return [r for r in db.query(Route).filter(Route.transit_pool_id == node.transit_pool_id).order_by(Route.id)
            if any(t.id == node.id for t in r.transits)]


def transit_node_ids(db: Session) -> set[int]:
    """Every server that is in a transit pool."""
    return {nid for (nid,) in db.query(Node.id).filter(Node.transit_pool_id.isnot(None))}


def chains_touching(db: Session, node: Node) -> dict[str, list[Route]]:
    """Routes through transit pools that change when `node` is deleted — call it
    BEFORE deleting: {"via": routes it forwards as a transit server or is pinned in —
    their gates must rebuild the relay; "exits": routes through a transit whose server
    pool it is in — the transit servers must stop sending there}."""
    via = {r.id: r for r in routes_via(db, node)}
    for r in db.query(Route).filter(
        Route.transit_pool_id.isnot(None), (Route.pin_gate_id == node.id) | (Route.pin_transit_id == node.id)
    ):
        via[r.id] = r
    return {"via": sorted(via.values(), key=lambda r: r.id), "exits": chain_routes_to(db, node.pool_id)}


def chain_routes_to(db: Session, pool_id: int | None) -> list[Route]:
    """Routes through a transit pool whose server pool is `pool_id`."""
    if pool_id is None:
        return []
    return (db.query(Route).filter(Route.pool_id == pool_id, Route.transit_pool_id.isnot(None))
            .order_by(Route.id).all())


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


# --- changing a route through a transit (used by the admin handlers) ---------
def check_pin(route: Route, gate_id: int | None, transit_id: int | None) -> str:
    """'' if the route may be pinned to this gate and transit server, else why not."""
    if gate_id is None or transit_id is None:
        return "Для закрепления выберите гейт и сервер транзита"
    if gate_id not in {g.id for g in route.pool_gates}:
        return "Закреплённый гейт должен быть в пуле гейтов маршрута"
    if transit_id not in {t.id for t in route.transits}:
        return "Закреплённый сервер транзита должен быть в пуле транзита маршрута"
    return ""


def ports_note(route: Route) -> str:
    """The transit ports, for messages: «VLESS :18123, …»."""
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

