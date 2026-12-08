"""Offline checks with fake SSH: monitor, path fallback, transit install/uninstall."""
import os
import pathlib
import sys
import tempfile
from contextlib import contextmanager

sys.stdout.reconfigure(encoding="utf-8")
PROJ = sys.argv[1] if len(sys.argv) > 1 else str(pathlib.Path(__file__).resolve().parent.parent)
tmp = tempfile.mkdtemp(prefix="vespn-chain2-")
os.environ.update(DATABASE_URL=f"sqlite:///{tmp}/panel.db", PANEL_SECRET_KEY="k" * 48,
                  KNOWN_HOSTS_FILE=os.path.join(tmp, "known_hosts"))
os.chdir(tmp)
os.makedirs("data", exist_ok=True)
sys.path.insert(0, PROJ)

from app import chain, monitor, node_ssh, nodes, relay  # noqa: E402
from app import pool as pool_ops  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402
from app.models import GatePool, Node, Route, RouteProto, TransitPool  # noqa: E402

init_db()
ok = 0


def check(cond, what):
    global ok
    if not cond:
        raise AssertionError(what)
    ok += 1


db = SessionLocal()
gp = GatePool(name="ru")
db.add(gp)
db.flush()


def node(name, ip, role="exit", **kw):
    n = Node(name=name, public_host=ip, ssh_host=ip, role=role, **kw)
    n.ssh_password = "pw"
    db.add(n)
    return n


g1 = node("g1", "10.0.0.1", "gate", gate_pool_id=gp.id, priority=10)
g2 = node("g2", "10.0.0.2", "gate", gate_pool_id=gp.id, priority=20)
p1 = pool_ops.create_pool(db, "eu")
tp = TransitPool(name="tr")
db.add(tp)
db.flush()
e1 = node("e1", "10.1.0.1", pool_id=p1.id, sync_state="synced", transit_pool_id=tp.id, transit_priority=10)
t1 = node("t1", "10.2.0.1", transit_pool_id=tp.id, transit_priority=20)
p2 = pool_ops.create_pool(db, "ch")
x2 = node("x2", "10.3.0.1", pool_id=p2.id, sync_state="synced")
db.flush()
r1 = Route(name="eu", gate_pool_id=gp.id, pool_id=p1.id)
ch = Route(name="ch", gate_pool_id=gp.id, pool_id=p2.id, transit_pool_id=tp.id)
db.add_all([r1, ch])
db.flush()
r1.protos.append(RouteProto(protocol="vless", enabled=True, client_port=443))
ch.protos.append(RouteProto(protocol="vless", enabled=True))
ch.protos.append(RouteProto(protocol="awg", enabled=True))
chain.assign_chain_ports(db, ch)
db.commit()
vport = ch.proto("vless").chain_port
aport = ch.proto("awg").chain_port

# --- path fallback: a dead gate is skipped in later paths -------------------
tried = []


class FakeSSH:
    def __init__(self, creds, jump=None):
        self.creds, self.jumps, self.via = creds, list(jump or []), ""

    def connect(self, timeout=30):
        hops = [j.host for j in self.jumps]
        tried.append(tuple(hops))
        if "10.0.0.1" in hops:  # g1 is dead
            e = OSError("g1 down")
            e.vespn_hop = "10.0.0.1"
            raise e
        if hops == ["10.0.0.2", "10.1.0.1"]:  # e1 can't reach the exit
            e = OSError("e1 → x2 refused")
            raise e
        return self

    def close(self):
        pass


real = nodes.SSHNode
nodes.SSHNode = FakeSSH
try:
    n = nodes._connect_via_paths(x2)
finally:
    nodes.SSHNode = real
check(n.via == "g2 → t1", f"via {n.via}")
check(tried == [("10.0.0.1", "10.1.0.1"), ("10.0.0.2", "10.1.0.1"), ("10.0.0.2", "10.2.0.1")],
      f"g1 tried once, then skipped: {tried}")

# --- the hop name of a failure in a nested jump ----------------------------
class BoomTransport:
    def open_channel(self, *a, **k):
        raise OSError("no route")


calls = []
orig_connect = node_ssh.SSHNode.connect


def fake_connect(self, timeout=30):
    calls.append((self.creds.host, [j.host for j in self.jumps]))
    if self.jumps:
        return orig_connect(self, timeout)
    if self.creds.host == "10.2.0.1":
        raise OSError("t1 auth failed")
    self.client = type("C", (), {"get_transport": lambda s: BoomTransport(), "close": lambda s: None})()
    return self


node_ssh.SSHNode.connect = fake_connect
try:
    try:
        node_ssh.SSHNode(node_ssh.NodeCredentials(host="10.3.0.1"),
                         jump=[node_ssh.NodeCredentials(host="10.0.0.2"),
                               node_ssh.NodeCredentials(host="10.2.0.1")]).connect()
    except Exception as e:
        hop = getattr(e, "vespn_hop", None)
finally:
    node_ssh.SSHNode.connect = orig_connect
check(hop == "10.2.0.1", f"failing hop named: {hop}")


# --- transit install / ports / uninstall with a recording session ------------
class Rec:
    def __init__(self, ss=""):
        self.cmds, self.files, self.ss = [], {}, ss

    def run(self, cmd, timeout=120):
        self.cmds.append(cmd)
        if cmd.startswith("ss -Hlntu"):
            return 0, self.ss, ""
        if "systemctl is-active" in cmd:
            return 0, "active\n", ""
        if cmd.startswith("nft list"):
            return 0, "table ip vespn_transit {}", ""
        return 0, "", ""


real_put = relay._put_file
relay._put_file = lambda n, path, text: n.files.__setitem__(path, text)
relay.disable_fail2ban = lambda n: None
try:
    ss_out = ("tcp   LISTEN 0  4096   0.0.0.0:22       0.0.0.0:*\n"
              "udp   UNCONN 0  0      [::]:17772       [::]:*\n"
              f"tcp   LISTEN 0  511    127.0.0.53%lo:{vport}  0.0.0.0:*\n")
    s = Rec(ss_out)
    check(relay.listening_ports(s) == {("tcp", 22), ("udp", 17772), ("tcp", vport)}, "ss parsed")
    plan = relay.build_transit_plan(chain.routes_via(db, e1), e1)
    try:
        relay.install_transit(s, plan)
        check(False, "busy port must be refused")
    except relay.ProvisionError as e:
        check(str(vport) in str(e), f"busy refusal names the port: {e}")
    s = Rec("tcp LISTEN 0 1 0.0.0.0:22 0.0.0.0:*\n")
    info = relay.install_transit(s, plan)
    check(info["daemon"] == "active", "transit up")
    check(relay.TRANSIT_CONF in s.files and relay.TRANSIT_DAEMON_PATH in s.files, "own config + daemon files")
    unit = s.files["/etc/systemd/system/vespn-transit.service"]
    check(f"{relay.TRANSIT_DAEMON_PATH} {relay.TRANSIT_CONF}" in unit and "docker.service" in unit, "unit")
    check(not any("vespn-relay" in c or "haproxy" in c for c in s.cmds), "no gate relay / haproxy touched")
    u = Rec()
    relay.uninstall_transit(u)
    joined = " ".join(u.cmds)
    check("nft delete table ip vespn_transit" in joined and "iptables -D FORWARD -m connmark --mark 0x56e5" in joined,
          "uninstall removes table + FORWARD rule")
    check("vespn_relay" not in joined and "ip_forward=0" not in joined, "uninstall leaves the rest")
finally:
    relay._put_file = real_put

# --- provision_transit: a busy transit port is moved, gates/other transit servers follow ---
moved_gates, moved_tr = [], []


@contextmanager
def fake_conn(n, allow_direct=False):
    yield Rec(f"tcp LISTEN 0 1 0.0.0.0:{vport} 0.0.0.0:*\n")


orig = (pool_ops.connect, relay.install_transit, pool_ops.provisioning.install_fleet_key,
        pool_ops.refresh_gate_relays, pool_ops.refresh_transits)
pool_ops.connect = fake_conn
relay.install_transit = lambda n, plan: {"daemon": "active", "rules": ""}
pool_ops.provisioning.install_fleet_key = lambda n, line: None
pool_ops.refresh_gate_relays = lambda db, gates: moved_gates.extend(g.name for g in gates) or "g"
pool_ops.refresh_transits = lambda db, ns, reassign=True: moved_tr.extend(n.name for n in ns) or "t"
try:
    out = pool_ops.provision_transit(db, e1)
finally:
    (pool_ops.connect, relay.install_transit, pool_ops.provisioning.install_fleet_key,
     pool_ops.refresh_gate_relays, pool_ops.refresh_transits) = orig
db.expire_all()
nv = db.get(Route, ch.id).proto("vless").chain_port
check(nv != vport and chain.CHAIN_PORT_MIN <= nv <= chain.CHAIN_PORT_MAX, "busy chain port moved")
check(sorted(moved_gates) == ["g1", "g2"] and moved_tr == ["t1"], f"followers {moved_gates} {moved_tr}")
check("перенесены" in out["summary"], out["summary"])
vport = nv

# --- monitor with fake sessions ---------------------------------------------
class Sess:
    def __init__(self, name, via=""):
        self.name, self.via = name, via

    def run(self, cmd, timeout=60):
        if "systemctl is-active vespn-relay" in cmd or "systemctl is-active vespn-transit" in cmd:
            return 0, "active\n", ""
        if "journalctl" in cmd and "grep active=" in cmd:
            return 0, ("vespn-relay: pool=eu active=['10.1.0.1'] (healthy=['10.1.0.1'])\n"
                       "vespn-relay: pool=tr active=['10.1.0.1'] (healthy=['10.1.0.1', '10.2.0.1'])\n"
                       "vespn-transit: pool=ch active=['10.3.0.1'] (healthy=['10.3.0.1'])\n"), ""
        if "/dev/tcp/" in cmd:
            return 0, "OPEN\n", ""
        if "nc -u" in cmd:
            return 0, "NA\n", ""
        return 0, "", ""


@contextmanager
def mon_conn(n, allow_direct=False):
    yield Sess(n.name, via="g1" if n.role == "exit" else "")


monitor.connect = mon_conn
snap = monitor.run_checks(db)
chain_rows = [r for r in snap["routes"] if r.get("chain")]
check(len(chain_rows) == 2 and all(r["active"] == ["e1"] for r in chain_rows), f"chain rows {chain_rows}")
check(chain_rows[0]["exits"][0]["tcp"] == {f"VLESS :{vport}": True}, chain_rows[0]["exits"][0]["tcp"])
x2row = next(n for n in snap["nodes"] if n["name"] == "x2")
check(x2row["mgmt_ok"] and x2row["via"] == "через g1 → e1", f"exit behind transit: mgmt {x2row}")
t1row = next(n for n in snap["nodes"] if n["name"] == "t1")
check(t1row["mgmt_ok"] and t1row["via"] == "через g1", f"transit server mgmt {t1row}")
tv = snap.get("transit_views", [])
check(len(tv) == 2 and all(v["active"] == ["x2"] for v in tv), f"each transit server sees the exit {tv}")
check(all(e["beyond"] == ["x2"] for row in chain_rows for e in row["exits"]), "gate rows carry the hop beyond")
check(not snap["problems"], f"problems {snap['problems']}")
print(monitor.summarize(snap))
print(f"OK: {ok} checks")
