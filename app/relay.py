"""Gate relay: what a gate forwards, and the daemon that does it.

A gate is a transparent L4 forwarder in front of server pools. It never decrypts:
client → gate:PORT → server:PORT → internet, the client's obfuscation riding along
unchanged. Every gate of a gate pool runs the SAME relay, built from ALL routes
that use the gate pool — so one gate pool can front several protocols and several
server pools at once:

  * a port that carries ONE target (one server pool + port) is plain kernel DNAT
    (nftables), TCP or UDP;
  * a TCP port shared by several TLS routes (e.g. VLESS-Reality and NaiveProxy on
    443, or two Reality pools with different SNIs) is split by the SNI of the TLS
    ClientHello — an HAProxy in TCP mode reads it (never terminates TLS) and pipes
    the connection to the right pool;
  * UDP has no SNI, so two UDP routes (AmneziaWG) can't share a port.

A tiny daemon on the gate health-checks each server pool (active/standby by
priority, with hysteresis) and keeps both the nftables table and the HAProxy
backends pointed only at the live member, so a dead/banned server fails over with
no client reconfiguration.

Routes through a transit pool (gate pool → transit pool → server pool): the gates
forward the route's transit ports to the transit pool's members (failover across
them), and every member runs the same daemon as a TRANSIT (vespn-transit: own
nftables table, own config, ct-marked flows, no HAProxy) forwarding those ports to
the route's server pool — failover across its ready members, exactly like a gate.
A transit server that is an ordinary exit of a server pool keeps serving it
untouched: the transit only listens on transit ports nothing else uses and only
ever masquerades its own (marked) flows.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .node_ssh import SSHNode
from .provisioning import ProvisionError, TEMPLATE_PATH, _put_file, disable_fail2ban

NAIVE_SERVER_PORT = 443  # NaiveProxy (Caddy) listens on 443 on its servers
DEFAULT_NAIVE_CLIENT_PORT = 443
PLAN_VERSION = 2

# The transit on a transit-pool server (see the module doc).
TRANSIT_TABLE = "vespn_transit"
TRANSIT_MARK = 0x56E5  # conntrack mark of the flows the transit forwards
TRANSIT_DIR = "/etc/vespn-transit"
TRANSIT_CONF = TRANSIT_DIR + "/members.json"
TRANSIT_DAEMON_PATH = "/usr/local/bin/vespn-transit-daemon.py"
TRANSIT_UNIT = "vespn-transit"


# --------------------------------------------------------------------------
# The plan: panel-side, pure (testable without a gate)
# --------------------------------------------------------------------------
@dataclass
class Service:
    """One thing a route needs the gate to forward."""
    route: str          # route name (for messages)
    proto: str          # 'tcp' | 'udp'
    port: int           # port on the gate (what clients dial)
    group: str          # server pool key
    to_port: int        # port on the server
    sni: list[str] = field(default_factory=list)  # TLS server names (TCP only)

    @property
    def target(self) -> tuple[str, int]:
        return (self.group, self.to_port)


class RelayConflict(ValueError):
    """The routes of a gate pool can't be served by one relay (explains why)."""


def reality_server_names() -> list[str]:
    """SNIs the VLESS-Reality inbound answers to (from the inbound template — the
    same for every pool until pools get their own masquerade site)."""
    try:
        tpl = json.loads(TEMPLATE_PATH.read_text(encoding="utf-8"))
        names = tpl["streamSettings"]["realitySettings"]["serverNames"]
        return [str(n).lower() for n in names if n]
    except Exception:
        return []


def chain_group(route) -> str:
    """Relay group key, on the gates, of the transit servers carrying `route`: shared
    by every route of the transit pool (`t<pool id>`), or the route's own
    (`c<route id>`) when it is pinned or can't use every member (one is in its own
    server pool)."""
    tp = route.transit_pool
    if tp is not None and not route.chain_pinned and len(route.transits) == len(tp.members):
        return f"t{tp.id}"
    return f"c{route.id}"


def chain_group_name(route) -> str:
    """What the daemon calls that group in its log (the monitor reads it back)."""
    tp = route.transit_pool
    base = tp.name if tp is not None else "транзит"
    return base if chain_group(route).startswith("t") else f"{base}/{route.name}"


def server_port(route, proto: str) -> int:
    """The port `proto` listens on on the route's servers (its server pool)."""
    pool = route.pool
    if proto == "vless":
        return int(pool.vless_port)
    if proto == "awg":
        return int(pool.awg_port)
    return NAIVE_SERVER_PORT


def route_services(route) -> list[Service]:
    """What the gate must forward for `route` (a models.Route with its pool). A
    route through a transit pool is forwarded to its transit servers, on its transit ports."""
    pool = route.pool
    if pool is None:
        return []
    chain = bool(getattr(route, "chain", False))
    group = chain_group(route) if chain else str(pool.id)
    out: list[Service] = []
    for proto in route.active_protocols:  # a paused protocol isn't forwarded
        rp = route.proto(proto)
        own = int(rp.client_port) if rp.client_port else None
        if chain:
            if not rp.chain_port:
                continue
            to_port = int(rp.chain_port)
        else:
            to_port = server_port(route, proto)
        if proto == "vless":
            out.append(Service(route.name, "tcp", own or int(pool.vless_port), group, to_port,
                               list(getattr(pool, "reality_names", None) or reality_server_names())))
        elif proto == "awg":
            out.append(Service(route.name, "udp", own or int(pool.awg_port), group, to_port))
        elif proto == "naive":
            sni = [rp.client_host.lower()] if rp.client_host else []
            out.append(Service(route.name, "tcp", own or DEFAULT_NAIVE_CLIENT_PORT, group, to_port, sni))
    return out


def chain_served_by(route, gate) -> bool:
    """Whether `gate` relays the route (a pinned one: only its pinned gate)."""
    return gate is None or not route.chain_pinned or route.pin_gate_id == gate.id


def ready_members(pool) -> list:
    """The pool's exits the gates may send clients to. One still «ожидает
    синхронизации» — new, or moved in from another pool and not yet provisioned (it
    may still run the old pool's keys and has no client accounts) — is left out
    until its provisioning succeeds; its open port alone would make the daemon
    pick it. If no exit is ready yet (a fresh pool), all are used: nothing works
    yet that could be protected."""
    from .models import SYNC_PENDING

    members = list(pool.members)
    ready = [m for m in members if m.sync_state != SYNC_PENDING]
    return ready or members


def _empty_plan(skipped: list[str] | None = None) -> dict:
    return {"version": PLAN_VERSION, "interval": 5, "groups": {}, "dnat": [], "sni": [],
            "skipped": list(skipped or [])}


def build_plan(routes, gate=None, allow_empty: bool = False) -> dict:
    """Turn the routes of a gate pool into the daemon's config, or raise
    RelayConflict naming the routes that clash and what to change.

    `gate` builds the plan of that one gate: a pinned chain is relayed only by its
    pinned gate. A route through a transit that isn't ready (empty transit pool…)
    is left out (listed in plan["skipped"]) instead of blocking the other routes.
    `allow_empty`: a plan with nothing to forward is fine (this gate serves only
    chains pinned elsewhere) — the daemon then just keeps its table empty."""
    services: list[Service] = []
    groups: dict[str, dict] = {}
    skipped: list[str] = []
    for r in routes:
        if r.pool is None:
            continue
        chain = bool(getattr(r, "chain", False))
        if chain:
            if r.chain_problem:
                skipped.append(f"{r.name}: {r.chain_problem}")
                continue
            if not chain_served_by(r, gate):
                continue
        svc = route_services(r)
        if not svc:
            continue
        services.extend(svc)
        key = chain_group(r) if chain else str(r.pool.id)
        if key not in groups:
            if chain:
                name, members = chain_group_name(r), list(r.active_transits)
            else:
                name = r.pool.name
                members = sorted(ready_members(r.pool), key=lambda m: (m.priority, m.id))
            groups[key] = {
                "name": name,
                "exits": [m.public_host for m in members],
                "probe_tcp": [],
            }
        for s in svc:
            if s.proto == "tcp" and s.to_port not in groups[key]["probe_tcp"]:
                groups[key]["probe_tcp"].append(s.to_port)
    if not services:
        if allow_empty:
            return _empty_plan(skipped)
        if skipped:
            raise RelayConflict("маршрутам пула гейтов нечего пересылать: " + "; ".join(skipped))
        raise RelayConflict("маршрутам пула гейтов нечего пересылать (нет пулов серверов)")
    for key, g in groups.items():
        if not g["exits"]:
            raise RelayConflict(f"в пуле серверов «{g['name']}» нет серверов")

    dnat, sni = layout(services)
    for g in groups.values():
        g["probe_port"] = g["probe_tcp"][0] if g["probe_tcp"] else 22  # AWG-only: is the host up
        del g["probe_tcp"]
    return {"version": PLAN_VERSION, "interval": 5, "groups": groups, "dnat": dnat, "sni": sni,
            "skipped": skipped}


def layout(services: list[Service]) -> tuple[list[dict], list[dict]]:
    """Lay the services out on the gate's ports: (dnat entries, SNI-split ports),
    or raise RelayConflict naming the routes that clash and what to change."""
    dnat: list[dict] = []
    sni: list[dict] = []
    by_port: dict[tuple[str, int], list[Service]] = {}
    for s in services:
        by_port.setdefault((s.proto, s.port), []).append(s)

    for (proto, port), svcs in sorted(by_port.items()):
        targets: dict[tuple[str, int], list[Service]] = {}
        for s in svcs:
            targets.setdefault(s.target, []).append(s)
        if len(targets) == 1:
            (group, to_port), _ = next(iter(targets.items()))
            dnat.append({"proto": proto, "port": port, "group": group, "to_port": to_port})
            continue
        names = ", ".join(sorted({s.route for s in svcs}))
        if proto == "udp":
            raise RelayConflict(
                f"UDP-порт {port} нужен сразу нескольким маршрутам ({names}) — по UDP их не "
                f"развести: задайте маршрутам разные клиентские порты"
            )
        # TCP: split by SNI — every target needs its own, non-overlapping names.
        backends, seen = [], {}
        for (group, to_port), ts in targets.items():
            snis = sorted({n for t in ts for n in t.sni})
            rnames = ", ".join(sorted({t.route for t in ts}))
            if not snis:
                raise RelayConflict(
                    f"TCP-порт {port} делят маршруты ({names}), а у «{rnames}» нет SNI, по "
                    f"которому гейт мог бы отличить его трафик: задайте ему имя или другой порт"
                )
            for n in snis:
                if n in seen and seen[n] != rnames:
                    raise RelayConflict(
                        f"TCP-порт {port}: маршруты «{seen[n]}» и «{rnames}» отвечают на один "
                        f"SNI «{n}» — гейт их не различит: разные SNI или разные порты"
                    )
                seen[n] = rnames
            backends.append({"names": snis, "group": group, "to_port": to_port, "routes": rnames})
        sni.append({"port": port, "backends": backends})
    return dnat, sni


def transit_group(route) -> str:
    """Relay group key, on a transit server, of the route's server pool."""
    return f"x{route.pool_id}"


def build_transit_plan(routes, node) -> dict:
    """The transit config of `node`: for every route it forwards (as a member of the
    routes' transit pool), each active protocol's transit port → the route's server
    pool, with failover across the pool's ready members — the same as a gate does.
    The node itself is never a target. May be empty (then the transit is removed)."""
    groups: dict[str, dict] = {}
    dnat: list[dict] = []
    skipped: list[str] = []
    for r in routes:
        if not getattr(r, "chain", False) or r.pool is None:
            continue
        members = [m for m in sorted(ready_members(r.pool), key=lambda m: (m.priority, m.id)) if m.id != node.id]
        if not members:
            skipped.append(f"{r.name}: в пуле выходов нет других серверов")
            continue
        key = transit_group(r)
        tcp_ports: list[int] = []
        rows = []
        for proto in r.active_protocols:
            rp = r.proto(proto)
            if not rp.chain_port:
                continue
            p = "udp" if proto == "awg" else "tcp"
            to = server_port(r, proto)
            rows.append({"proto": p, "port": int(rp.chain_port), "group": key, "to_port": to})
            if p == "tcp":
                tcp_ports.append(to)
        if not rows:
            continue
        dnat.extend(rows)
        g = groups.setdefault(key, {"name": r.pool.name, "exits": [m.public_host for m in members],
                                    "probe_tcp": []})
        g["probe_tcp"] += [t for t in tcp_ports if t not in g["probe_tcp"]]
        g.setdefault("ssh", int(members[0].ssh_port or 22))
    for g in groups.values():
        g["probe_port"] = g["probe_tcp"][0] if g["probe_tcp"] else g["ssh"]
        del g["probe_tcp"], g["ssh"]
    seen: dict[tuple[str, int], str] = {}
    for d in dnat:
        k = (d["proto"], d["port"])
        if k in seen and seen[k] != d["group"]:
            raise RelayConflict(f"порт {d['proto']}/{d['port']} на транзите нужен двум маршрутам")
        seen[k] = d["group"]
    return {
        "version": PLAN_VERSION, "interval": 5, "groups": groups, "dnat": dnat, "sni": [],
        "table": TRANSIT_TABLE, "mark": TRANSIT_MARK, "haproxy": False, "tag": "vespn-transit",
        "skipped": skipped,
    }


def plan_ports(plan: dict) -> list[tuple[str, int]]:
    """(proto, port) pairs the plan listens on."""
    out = {(d["proto"], int(d["port"])) for d in plan.get("dnat", [])}
    out |= {("tcp", int(s["port"])) for s in plan.get("sni", [])}
    return sorted(out)


def plan_summary(plan: dict) -> str:
    parts = [f"{d['proto']}/{d['port']}→{plan['groups'][d['group']]['name']}:{d['to_port']}"
             for d in plan["dnat"]]
    for s in plan["sni"]:
        parts.append(f"tcp/{s['port']} по SNI → " + ", ".join(
            f"{plan['groups'][b['group']]['name']}:{b['to_port']}" for b in s["backends"]))
    if not parts:
        parts.append("пересылать нечего")
    if plan.get("skipped"):
        parts.append("пропущены: " + ", ".join(plan["skipped"]))
    return "; ".join(parts)


# --------------------------------------------------------------------------
# The daemon (runs on the gate, and on transit servers as the transit). Its code is
# app/remote/relay_daemon.py, shipped to the host as text: stdlib only, it runs on
# the host's own python3.
# --------------------------------------------------------------------------
RELAY_DAEMON = (Path(__file__).parent / "remote" / "relay_daemon.py").read_text(encoding="utf-8")

RELAY_SERVICE = """[Unit]
Description=VesPN gate relay daemon (health-checked nftables DNAT / SNI routing to server pools)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /usr/local/bin/vespn-relay-daemon.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
"""

# The transit on a transit-pool server (same daemon, its own config/table/mark). Ordered
# after Docker so its FORWARD rule lands after Docker set the chain up.
TRANSIT_SERVICE = f"""[Unit]
Description=VesPN transit (transit pool -> server pool: health-checked nftables DNAT on transit ports only)
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 {TRANSIT_DAEMON_PATH} {TRANSIT_CONF}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
"""

# HAProxy for SNI-split ports; started/reloaded by the relay daemon only when the
# plan has such ports (not enabled at boot on its own — the daemon brings it up).
SNI_SERVICE = """[Unit]
Description=VesPN gate SNI router (HAProxy, TCP mode — never terminates TLS)
After=network-online.target

[Service]
Type=notify
ExecStartPre=/usr/sbin/haproxy -c -q -f /etc/vespn-relay/haproxy.cfg
ExecStart=/usr/sbin/haproxy -Ws -f /etc/vespn-relay/haproxy.cfg
ExecReload=/usr/sbin/haproxy -c -q -f /etc/vespn-relay/haproxy.cfg
ExecReload=/bin/kill -USR2 $MAINPID
Restart=on-failure
"""


# --------------------------------------------------------------------------
# Installing it on a gate
# --------------------------------------------------------------------------
def install(node: SSHNode, plan: dict, allow_empty: bool = False) -> dict:
    """Set `node` up as the relay described by `plan`: daemon + systemd units,
    HAProxy if any port is SNI-split, ip_forward. Idempotent — re-running refreshes
    the files and restarts the daemon (which applies the new plan). An empty plan
    (`allow_empty`: this gate relays only chains pinned elsewhere) keeps the daemon
    with an empty table."""
    if not plan.get("dnat") and not plan.get("sni") and not allow_empty:
        raise ProvisionError("no ports to relay")
    need_haproxy = bool(plan.get("sni"))
    pkgs = "command -v nft >/dev/null 2>&1 || (apt-get update && apt-get install -y nftables) >/dev/null 2>&1; " \
           "command -v python3 >/dev/null 2>&1 || (apt-get update && apt-get install -y python3) >/dev/null 2>&1; " \
           "command -v conntrack >/dev/null 2>&1 || (apt-get update && apt-get install -y conntrack) >/dev/null 2>&1; "
    if need_haproxy:
        pkgs += ("command -v haproxy >/dev/null 2>&1 || (apt-get update && apt-get install -y haproxy) >/dev/null 2>&1; "
                 "systemctl disable --now haproxy >/dev/null 2>&1; ")  # we run our own unit
    node.run(pkgs + "true", timeout=600)
    if need_haproxy:
        rc, _, _ = node.run("command -v haproxy", timeout=15)
        if rc != 0:
            raise ProvisionError("не удалось установить HAProxy на гейт (нужен для разводки по SNI)")
    disable_fail2ban(node)  # must never ban the servers it relays to or the panel
    _put_file(node, "/etc/sysctl.d/99-vespn-relay.conf", "net.ipv4.ip_forward=1\n")
    node.run("sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1", timeout=20)
    node.run("mkdir -p /etc/vespn-relay", timeout=20)
    _put_file(node, "/etc/vespn-relay/members.json", json.dumps(plan, indent=2) + "\n")
    _put_file(node, "/usr/local/bin/vespn-relay-daemon.py", RELAY_DAEMON)
    _put_file(node, "/etc/systemd/system/vespn-relay.service", RELAY_SERVICE)
    _put_file(node, "/etc/systemd/system/vespn-sni.service", SNI_SERVICE)
    rc, out, err = node.run(
        "chmod +x /usr/local/bin/vespn-relay-daemon.py && systemctl daemon-reload && "
        "systemctl enable vespn-relay.service >/dev/null 2>&1 && "
        "systemctl restart vespn-relay.service 2>&1",
        timeout=60,
    )
    if rc != 0:
        raise ProvisionError(f"relay daemon setup failed:\n{(err or out)[-700:]}")
    node.run("sleep 6", timeout=15)  # two probe rounds → members come up, rules applied
    _rc, status, _ = node.run("systemctl is-active vespn-relay.service 2>&1", timeout=15)
    _rc, rules, _ = node.run("nft list table ip vespn_relay 2>&1", timeout=20)
    sni_state = ""
    if need_haproxy:
        _rc, sni_state, _ = node.run("systemctl is-active vespn-sni.service 2>&1", timeout=15)
    return {"daemon": status.strip(), "sni": sni_state.strip(), "rules": rules.strip()}


# --------------------------------------------------------------------------
# The transit on a transit-pool server
# --------------------------------------------------------------------------
def listening_ports(node: SSHNode) -> set[tuple[str, int]]:
    """(proto, port) of every socket listening on the server (`ss`), so a transit
    port never shadows one of its own services."""
    rc, out, _ = node.run("ss -Hlntu 2>/dev/null", timeout=20)
    busy: set[tuple[str, int]] = set()
    if rc != 0:
        return busy
    for line in out.splitlines():
        f = line.split()
        if len(f) < 5 or f[0] not in ("tcp", "udp"):
            continue
        port = f[4].rsplit(":", 1)[-1]
        if port.isdigit():
            busy.add((f[0], int(port)))
    return busy


def install_transit(node: SSHNode, plan: dict) -> dict:
    """Set the server up as a transit (see the module doc). Touches
    nothing the server already runs: its own table, unit and config, and a FORWARD
    accept for its own marked flows only. Refuses ports a local service listens on.
    Idempotent — re-running pushes the new plan and restarts the transit."""
    ports = plan_ports(plan)
    if not ports:
        raise ProvisionError("no ports to forward")
    busy = sorted(set(ports) & listening_ports(node))
    if busy:
        raise ProvisionError(
            "на сервере уже заняты порты цепочки: " + ", ".join(f"{p}/{n}" for p, n in busy))
    pkgs = "command -v nft >/dev/null 2>&1 || (apt-get update && apt-get install -y nftables) >/dev/null 2>&1; " \
           "command -v python3 >/dev/null 2>&1 || (apt-get update && apt-get install -y python3) >/dev/null 2>&1; " \
           "command -v conntrack >/dev/null 2>&1 || (apt-get update && apt-get install -y conntrack) >/dev/null 2>&1; "
    node.run(pkgs + "true", timeout=600)
    disable_fail2ban(node)  # must never ban the gates in front of it or the servers behind
    _put_file(node, "/etc/sysctl.d/99-vespn-transit.conf", "net.ipv4.ip_forward=1\n")
    node.run("sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1", timeout=20)
    node.run(f"mkdir -p {TRANSIT_DIR}", timeout=20)
    _put_file(node, TRANSIT_CONF, json.dumps(plan, indent=2) + "\n")
    _put_file(node, TRANSIT_DAEMON_PATH, RELAY_DAEMON)
    _put_file(node, f"/etc/systemd/system/{TRANSIT_UNIT}.service", TRANSIT_SERVICE)
    rc, out, err = node.run(
        f"chmod +x {TRANSIT_DAEMON_PATH} && systemctl daemon-reload && "
        f"systemctl enable {TRANSIT_UNIT}.service >/dev/null 2>&1 && "
        f"systemctl restart {TRANSIT_UNIT}.service 2>&1",
        timeout=60,
    )
    if rc != 0:
        raise ProvisionError(f"transit setup failed:\n{(err or out)[-700:]}")
    node.run("sleep 6", timeout=15)  # two probe rounds → the servers come up, rules applied
    _rc, status, _ = node.run(f"systemctl is-active {TRANSIT_UNIT}.service 2>&1", timeout=15)
    _rc, rules, _ = node.run(f"nft list table ip {TRANSIT_TABLE} 2>&1", timeout=20)
    return {"daemon": status.strip(), "rules": rules.strip()}


def uninstall_transit(node: SSHNode) -> bool:
    """Remove the transit (the server forwards no route any more). Leaves
    ip_forward on — other services (Docker) may rely on it. True if it was there."""
    rc, _, _ = node.run(f"test -e /etc/systemd/system/{TRANSIT_UNIT}.service || test -e {TRANSIT_CONF}",
                        timeout=15)
    rule = f"FORWARD -m connmark --mark 0x{TRANSIT_MARK:x} -j ACCEPT"
    node.run(
        f"systemctl disable --now {TRANSIT_UNIT}.service >/dev/null 2>&1; "
        f"nft delete table ip {TRANSIT_TABLE} >/dev/null 2>&1; "
        f"if command -v iptables >/dev/null 2>&1; then "
        f"for i in 1 2 3 4 5; do iptables -D {rule} >/dev/null 2>&1 || break; done; fi; "
        f"rm -f /etc/systemd/system/{TRANSIT_UNIT}.service {TRANSIT_DAEMON_PATH} "
        f"/etc/sysctl.d/99-vespn-transit.conf /run/vespn-transit.nft; rm -rf {TRANSIT_DIR}; "
        f"systemctl daemon-reload; true",
        timeout=60,
    )
    return rc == 0
