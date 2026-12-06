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

Chain routes (gate → exit1 → exit2): the gates forward the route's ports to its
exit1 servers (group `c<route id>`, failover across them) on the route's own
chain ports, and each exit1 runs the same daemon as a TRANSIT (vespn-transit:
own nftables table, own config, ct-marked flows, no HAProxy) forwarding those
ports to exit2. An exit1 that is a regular exit of other routes keeps serving
them untouched: the transit only listens on chain ports nothing else uses and
only ever masquerades its own (marked) flows.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

from .node_ssh import SSHNode
from .provisioning import ProvisionError, TEMPLATE_PATH, _put_file, disable_fail2ban

NAIVE_SERVER_PORT = 443  # NaiveProxy (Caddy) listens on 443 on its servers
DEFAULT_NAIVE_CLIENT_PORT = 443
PLAN_VERSION = 2

# The transit on a chain's exit1 (see the module doc).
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
    """Relay group key of a chain route's exit1 servers (on the gates)."""
    return f"c{route.id}"


def server_port(route, proto: str) -> int:
    """The port `proto` listens on on the route's servers (exit2 of a chain)."""
    pool = route.pool
    if proto == "vless":
        return int(pool.vless_port)
    if proto == "awg":
        return int(pool.awg_port)
    return NAIVE_SERVER_PORT


def route_services(route) -> list[Service]:
    """What the gate must forward for `route` (a models.Route with its pool). A
    chain route is forwarded to its exit1 servers, on its chain ports."""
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
    """Whether `gate` relays the chain route (a pinned chain: only its pinned gate)."""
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
    pinned gate. A chain that isn't ready (no exit1, exit2 not a single server…)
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
                name, members = f"{r.name}/exit1", list(r.active_transits)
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
    """Relay group key of a chain route's exit2 (on its exit1 servers)."""
    return f"x{route.id}"


def build_transit_plan(routes, node) -> dict:
    """The transit config of exit1 `node`: for every chain route it is an exit1 of,
    each active protocol's chain port → exit2's server port. Only chains with a
    single-server exit2 (and not `node` itself) count; the rest are skipped. May be
    empty (then the transit should be removed)."""
    groups: dict[str, dict] = {}
    dnat: list[dict] = []
    skipped: list[str] = []
    for r in routes:
        if not getattr(r, "chain", False) or r.pool is None:
            continue
        ex2 = r.exit2
        if ex2 is None:
            skipped.append(f"{r.name}: exit2 — не один сервер")
            continue
        if ex2.id == node.id:
            skipped.append(f"{r.name}: этот сервер — exit2 маршрута")
            continue
        tcp_ports: list[int] = []
        rows = []
        for proto in r.active_protocols:
            rp = r.proto(proto)
            if not rp.chain_port:
                continue
            p = "udp" if proto == "awg" else "tcp"
            to = server_port(r, proto)
            rows.append({"proto": p, "port": int(rp.chain_port), "group": transit_group(r), "to_port": to})
            if p == "tcp":
                tcp_ports.append(to)
        if not rows:
            continue
        dnat.extend(rows)
        groups[transit_group(r)] = {
            "name": f"{r.name}/exit2",
            "exits": [ex2.public_host],
            "probe_port": tcp_ports[0] if tcp_ports else int(ex2.ssh_port or 22),
        }
    seen: dict[tuple[str, int], str] = {}
    for d in dnat:
        k = (d["proto"], d["port"])
        if k in seen and seen[k] != d["group"]:
            raise RelayConflict(f"порт {d['proto']}/{d['port']} на exit1 нужен двум цепочкам")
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
# The daemon (runs on the gate; stdlib only)
# --------------------------------------------------------------------------
RELAY_DAEMON = r'''#!/usr/bin/env python3
"""VesPN gate relay daemon. Reads the relay plan the panel pushes to
/etc/vespn-relay/members.json, TCP-probes the members of every server pool with
hysteresis and keeps the gate pointed at the single highest-priority HEALTHY
member of each pool (active/standby): nftables DNAT for single-target ports, an
HAProxy (TCP mode, SNI routing, never terminates TLS) for TCP ports shared by
several TLS routes. The gate forwards ciphertext only; it never decrypts.

The same daemon runs on a chain route's exit1 as the transit to exit2, with its
own config (path in argv[1]) naming its own nftables table, a conntrack mark for
its flows (only those are masqueraded and let through a FORWARD policy DROP, e.g.
Docker's) and no HAProxy — so the server's own services are left alone."""
import json, os, re, shutil, socket, subprocess, sys, time

CONF = sys.argv[1] if len(sys.argv) > 1 else "/etc/vespn-relay/members.json"
HAP_FILE = "/etc/vespn-relay/haproxy.cfg"
UP, DOWN = 2, 2  # consecutive probes needed to flip a member up/down
FORWARD_EVERY = 30  # s between checks that the FORWARD accept rule is in place


def load():
    try:
        with open(CONF) as f:
            cfg = json.load(f)
    except Exception:
        return None
    if cfg.get("version") == 2:
        return cfg
    # v1 (one pool, same port in and out): keep old gates working after an update.
    exits = list(cfg.get("exits", []))
    tcp, udp = cfg.get("tcp_ports", []), cfg.get("udp_ports", [])
    probe = int(cfg.get("probe_port") or (tcp[0] if tcp else 0) or 22)
    return {
        "version": 2, "interval": int(cfg.get("interval", 5)),
        "groups": {"0": {"name": "pool", "exits": exits, "probe_port": probe}},
        "dnat": [{"proto": "tcp", "port": int(p), "group": "0", "to_port": int(p)} for p in tcp]
              + [{"proto": "udp", "port": int(p), "group": "0", "to_port": int(p)} for p in udp],
        "sni": [],
    }


def tcp_ok(ip, port, timeout=2.0):
    try:
        s = socket.create_connection((ip, int(port)), timeout=timeout)
        s.close()
        return True
    except Exception:
        return False


def table_of(cfg):
    t = str(cfg.get("table") or "vespn_relay")
    return t if re.match(r"^[a-z][a-z0-9_]{0,30}$", t) else "vespn_relay"


def mark_of(cfg):
    try:
        return int(cfg.get("mark") or 0)
    except Exception:
        return 0


def build_nft(cfg, active):
    t, mark = table_of(cfg), mark_of(cfg)
    lines = [
        "add table ip %s" % t,
        "flush table ip %s" % t,
        "add chain ip %s pre { type nat hook prerouting priority dstnat; policy accept; }" % t,
        "add chain ip %s post { type nat hook postrouting priority srcnat; policy accept; }" % t,
    ]
    setmark = " ct mark set 0x%x" % mark if mark else ""
    targets = set()
    for d in cfg.get("dnat", []):
        ip = active.get(d["group"])
        if not ip:
            continue  # no live member: drop rather than send to a dead one
        lines.append("add rule ip %s pre %s dport %d%s dnat to %s:%d"
                     % (t, d["proto"], int(d["port"]), setmark, ip, int(d["to_port"])))
        targets.add(ip)
    if targets and mark:
        # Only our own flows: the host may talk to the same address on its own.
        lines.append("add rule ip %s post ct mark 0x%x masquerade" % (t, mark))
    elif targets:
        lines.append("add rule ip %s post ip daddr { %s } masquerade" % (t, ", ".join(sorted(targets))))
    return "\n".join(lines) + "\n"


def build_haproxy(cfg, active):
    if not cfg.get("sni"):
        return ""
    out = [
        "global", "    maxconn 20000", "",
        "defaults", "    mode tcp", "    timeout connect 5s",
        "    timeout client 1h", "    timeout server 1h", "    option splice-auto", "",
    ]
    for s in cfg["sni"]:
        port = int(s["port"])
        out += ["frontend sni_%d" % port, "    bind :%d" % port,
                "    tcp-request inspect-delay 5s",
                "    tcp-request content accept if { req_ssl_hello_type 1 }"]
        for i, b in enumerate(s["backends"]):
            # HAProxy stops at 64 words a line and a Reality pool can answer to many
            # SNIs: split the list over lines of one named ACL (same name = OR).
            names = b["names"]
            for k in range(0, len(names), 40):
                out.append("    acl sni_%d_%d req_ssl_sni -i %s" % (port, i, " ".join(names[k:k + 40])))
            out.append("    use_backend b_%d_%d if sni_%d_%d" % (port, i, port, i))
        out.append("    default_backend b_%d_0" % port)  # unknown SNI: first (Reality → real site)
        out.append("")
        for i, b in enumerate(s["backends"]):
            out.append("backend b_%d_%d" % (port, i))
            ip = active.get(b["group"])
            if ip:
                out.append("    server s %s:%d" % (ip, int(b["to_port"])))
            out.append("")
    return "\n".join(out) + "\n"


def apply_nft(cfg, text):
    path = "/run/%s.nft" % table_of(cfg).replace("_", "-")
    with open(path, "w") as f:
        f.write(text)
    subprocess.run(["nft", "-f", path], check=False)


def apply_haproxy(text):
    if not text:
        subprocess.run(["systemctl", "stop", "vespn-sni"], check=False)
        return
    with open(HAP_FILE, "w") as f:
        f.write(text)
    if subprocess.run(["systemctl", "is-active", "--quiet", "vespn-sni"]).returncode == 0:
        subprocess.run(["systemctl", "reload", "vespn-sni"], check=False)
    else:
        subprocess.run(["systemctl", "start", "vespn-sni"], check=False)


def group_ports(cfg, key):
    """(proto, server port) of what the plan sends to the members of group `key`."""
    out = set()
    for d in cfg.get("dnat", []):
        if d["group"] == key:
            out.add((d["proto"], int(d["to_port"])))
    for s in cfg.get("sni", []):
        for b in s["backends"]:
            if b["group"] == key:
                out.add(("tcp", int(b["to_port"])))
    return sorted(out)


def drop_flows_to(ip, ports):
    """Forget conntrack entries of the flows we sent to `ip` (the old active server)
    — only those on the ports we forward there: the same address may also be a
    member of another group, or a host this server talks to on its own. Without
    this a UDP client that keeps sending (AmneziaWG keepalives) stays DNAT'ed to
    the dead server forever — its entry never times out."""
    for proto, port in ports:
        subprocess.run(["conntrack", "-D", "-p", proto, "--reply-src", ip, "--reply-port-src", str(port)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def ensure_forward(mark):
    """Let our marked flows through the iptables FORWARD chain: Docker (on a server
    that runs other services) sets its policy to DROP. Re-checked periodically —
    a firewall reload or a Docker restart may drop the rule."""
    if not mark or not shutil.which("iptables"):
        return
    rule = ["-m", "connmark", "--mark", "0x%x" % mark, "-j", "ACCEPT"]
    q = dict(stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    if subprocess.run(["iptables", "-C", "FORWARD"] + rule, **q).returncode != 0:
        subprocess.run(["iptables", "-I", "FORWARD", "1"] + rule, **q)


def main():
    state = {}
    last = None
    prev_active = {}
    prev_cfg = {}
    fwd_at = 0.0
    while True:
        cfg = load() or {"groups": {}, "dnat": [], "sni": [], "interval": 5}
        tag = re.sub(r"[^a-z0-9-]", "", str(cfg.get("tag") or "vespn-relay")) or "vespn-relay"
        mark = mark_of(cfg)
        if mark and time.time() - fwd_at >= FORWARD_EVERY:
            ensure_forward(mark)
            fwd_at = time.time()
        groups = cfg.get("groups", {})
        active, healthy_all = {}, {}
        for key, g in groups.items():
            probe = int(g.get("probe_port") or 22)
            exits = list(g.get("exits", []))  # priority order (lower index = preferred)
            for ip in exits:
                st = state.setdefault((key, ip), {"up": False, "s": 0, "f": 0})
                if tcp_ok(ip, probe):
                    st["s"] += 1; st["f"] = 0
                    if not st["up"] and st["s"] >= UP:
                        st["up"] = True
                else:
                    st["f"] += 1; st["s"] = 0
                    if st["up"] and st["f"] >= DOWN:
                        st["up"] = False
            healthy = [ip for ip in exits if state.get((key, ip), {}).get("up")]
            healthy_all[key] = healthy
            if healthy:
                active[key] = healthy[0]
        for k in list(state):
            if k[0] not in groups or k[1] not in groups[k[0]].get("exits", []):
                del state[k]
        sig = json.dumps([cfg.get("dnat"), cfg.get("sni"), cfg.get("table"), mark, active], sort_keys=True)
        if sig != last:
            apply_nft(cfg, build_nft(cfg, active))
            if cfg.get("haproxy", True):
                apply_haproxy(build_haproxy(cfg, active))
            last = sig
            for key, old in prev_active.items():
                if old and active.get(key) != old:
                    drop_flows_to(old, group_ports(prev_cfg, key))
            prev_active = dict(active)
            prev_cfg = cfg
            for key, g in groups.items():
                a = [active[key]] if key in active else []
                sys.stderr.write("%s: pool=%s active=%r (healthy=%r)\n"
                                 % (tag, g.get("name", key), a, healthy_all.get(key, [])))
            sys.stderr.flush()
        time.sleep(int(cfg.get("interval", 5)))


if __name__ == "__main__":
    main()
'''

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

# The transit on a chain's exit1 (same daemon, its own config/table/mark). Ordered
# after Docker so its FORWARD rule lands after Docker set the chain up.
TRANSIT_SERVICE = f"""[Unit]
Description=VesPN chain transit (exit1 -> exit2: health-checked nftables DNAT on chain ports only)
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
# The transit on a chain's exit1
# --------------------------------------------------------------------------
def listening_ports(node: SSHNode) -> set[tuple[str, int]]:
    """(proto, port) of every socket listening on the server (`ss`), so a chain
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
    """Set exit1 up as the transit of its chains (see the module doc). Touches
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
    disable_fail2ban(node)  # must never ban the gates in front of it or exit2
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
    node.run("sleep 6", timeout=15)  # two probe rounds → exit2 comes up, rules applied
    _rc, status, _ = node.run(f"systemctl is-active {TRANSIT_UNIT}.service 2>&1", timeout=15)
    _rc, rules, _ = node.run(f"nft list table ip {TRANSIT_TABLE} 2>&1", timeout=20)
    return {"daemon": status.strip(), "rules": rules.strip()}


def uninstall_transit(node: SSHNode) -> bool:
    """Remove the transit (the server is no longer an exit1 of any chain). Leaves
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
