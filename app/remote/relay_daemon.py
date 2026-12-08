#!/usr/bin/env python3
"""VesPN gate relay daemon. Reads the relay plan the panel pushes to
/etc/vespn-relay/members.json, TCP-probes the members of every server pool with
hysteresis and keeps the gate pointed at the single highest-priority HEALTHY
member of each pool (active/standby): nftables DNAT for single-target ports, an
HAProxy (TCP mode, SNI routing, never terminates TLS) for TCP ports shared by
several TLS routes. The gate forwards ciphertext only; it never decrypts.

The same daemon runs on transit-pool servers as the transit to a server pool, with its
own config (path in argv[1]) naming its own nftables table, a conntrack mark for
its flows (only those are masqueraded and let through a FORWARD policy DROP, e.g.
Docker's) and no HAProxy — so the server's own services are left alone."""
import json, re, shutil, socket, subprocess, sys, time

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
