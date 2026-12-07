"""«Применить» on a server moved in from another pool: its AmneziaWG still runs the old
pool's identity and must be replaced (an identical one is left alone). Monitoring: a
relay state that couldn't be read (slow journal) is «не проверено», not «демон не
работает» / «маршрут лежит»; a real failure still alerts.

Run: tests/run.sh converge"""
import socket
from contextlib import contextmanager

ok = True


def check(cond, msg):
    global ok
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    ok &= bool(cond)


from app import db as dbm, models as M  # noqa: E402

dbm.init_db()
from app import awg, monitor, pool as P  # noqa: E402
from app.config import settings  # noqa: E402

settings.brand_name = "СОКОЛ"
db = dbm.SessionLocal()
gp = M.GatePool(name="gp")
db.add(gp)
db.flush()
gate = M.Node(name="gate-1", public_host="198.51.100.1", ssh_host="198.51.100.1", role=M.ROLE_GATE, gate_pool_id=gp.id)
pa = P.create_pool(db, "admin-exit")
pb = P.create_pool(db, "old-pool")
x = M.Node(name="exit-moved", public_host="203.0.113.1", ssh_host="203.0.113.1", role=M.ROLE_EXIT,
           pool_id=pa.id, sync_state=M.SYNC_SYNCED, key_installed=True)
db.add_all([gate, x])
ra = M.Route(name="admin-route", pool_id=pa.id, gate_pool_id=gp.id)
db.add(ra)
db.flush()
db.add(M.RouteProto(route_id=ra.id, protocol="awg"))
db.commit()
check(pa.awg_public != pb.awg_public and pa.awg_params != pb.awg_params, "two pools: different AWG identities")

# --- the server's AWG files, as install_amneziawg writes them (+ a client peer)
files: dict = {}


def server_files(pool, port=None):
    conf = awg.render_server_conf(pool.awg_private, port or pool.awg_port, pool.awg_params, pool.awg_subnet)
    conf += "\n[Peer]\nPublicKey = cHViCg==\nPresharedKey = x\nAllowedIPs = 10.8.1.2/32\n"
    d = "/opt/amnezia/awg"
    files.clear()
    files.update({f"{d}/awg0.conf": conf, f"{d}/wireguard_server_public_key.key": pool.awg_public + "\n",
                  f"{d}/wireguard_psk.key": pool.awg_psk + "\n"})


class FakeAWG(P.AWGManager):
    def discover_container(self):
        self.container = "vespn-awg"
        return self.container

    def _read_container_file(self, path):
        if path not in files:
            raise RuntimeError("No such container: vespn-awg")
        return files[path]


P.AWGManager = FakeAWG

# --- 1. identity check
server_files(pa)
check(P.awg_identity_differs(object(), pa) == "", "same pool identity (as written by install) → nothing differs")
server_files(pb)
diff = P.awg_identity_differs(object(), pa)
check("ключи" in diff and "параметры обфускации" in diff, f"another pool's AWG → keys and params differ ({diff})")
server_files(pa, port=pa.awg_port + 1)
check(P.awg_identity_differs(object(), pa) == "порт", "only the port differs → «порт»")
files.clear()
check(P.awg_identity_differs(object(), pa).startswith("конфиг не прочитан"), "unreadable (stopped container) → reinstall")

# --- 2. «Применить» (only_missing) replaces a foreign AWG, keeps a matching one
installs = []


class FakeNode:
    def run(self, cmd, timeout=120):
        if cmd.startswith("docker ps -a"):
            return 0, "vespn-awg\nvespn-tgproxy\n", ""
        return 0, "", ""


@contextmanager
def fake_connect(node, allow_direct=False):
    yield FakeNode()


P.connect = fake_connect
P._exit_needs_gate = lambda node: False
P.fleetkey.public_line = lambda db: "ssh-ed25519 AAAA test"
for fn in ("install_fleet_key", "ensure_base", "disable_fail2ban", "install_telegram_proxy"):
    setattr(P.provisioning, fn, lambda *a, **k: None)
P.provisioning.install_amneziawg = lambda n, **kw: installs.append(kw) or {}
P.reconcile_exit = lambda db, pool, node, soft=False: {"ok": True}

server_files(pa)
info = P.provision_pool_exit(db, x, only_missing=True)
check(not installs and info["installed"] == ["AmneziaWG (уже стоит)"], f"matching AWG is left alone ({info['installed']})")
server_files(pb)
info = P.provision_pool_exit(db, x, only_missing=True)
check(len(installs) == 1 and installs[0]["pub"] == pa.awg_public and installs[0]["params"] == pa.awg_params
      and installs[0]["listen_port"] == pa.awg_port, "foreign AWG reinstalled with THIS pool's keys, params and port")
check("переустановлен" in info["installed"][0] and "ключи" in info["installed"][0],
      f"…and the job message says why ({info['installed'][0]})")

# --- 3. monitoring: unread relay state vs real failures
class G:
    def __init__(self, systemctl="active", journal="vespn-relay: pool=admin-exit active=['203.0.113.1'] (healthy=['203.0.113.1'])"):
        self.systemctl, self.journal, self.cmds = systemctl, journal, []

    def run(self, cmd, timeout=120):
        self.cmds.append(cmd)
        val = self.systemctl if cmd.startswith("systemctl") else self.journal
        if isinstance(val, Exception):
            raise val
        return 0, val + "\n", ""


g = G(journal=socket.timeout())
v = monitor._daemon_view(g, "admin-exit")
check(g.cmds[0].startswith("systemctl is-active"), "service state is asked first")
check(v["daemon"] == "active" and v.get("unknown") == "журнал релея не прочитан: таймаут", f"slow journal → unknown, daemon still active ({v})")
check("-b -n 2000" in g.cmds[1], "journal: only the tail since boot")
v = monitor._daemon_view(G(systemctl=socket.timeout()), "admin-exit")
check(v["daemon"] is None and v["unknown"] == "состояние релея не прочитано: таймаут", "systemctl timeout → unknown")
v = monitor._daemon_view(G(), "admin-exit")
check(v["daemon"] == "active" and v["active"] == ["203.0.113.1"] and not v.get("unknown"), "normal read")

monitor.connect = fake_connect
monitor._probe_tcp = lambda g, host, port, timeout=4: True
monitor._probe_udp = lambda g, host, port, timeout=3: "OPEN"
real_view = monitor._daemon_view


def run_with(gview):
    monitor._daemon_view = lambda g, pool_name=None: real_view(gview, pool_name)
    s = monitor.run_checks(db)
    return s, monitor.summarize(s)


snap, text = run_with(G(journal=socket.timeout()))
check(snap["problems"] == [], f"unread state: no alert ({snap['problems']})")
check("❔ admin-route · gate-1: журнал релея не прочитан: таймаут" in text, "…shown as ❔ with the reason")
snap, text = run_with(G(systemctl="failed"))
check(any("релей-демон не работает (failed)" in p for p in snap["problems"])
      and any("маршрут лежит" in p for p in snap["problems"]), "daemon really down → alert + route down")
snap, _ = run_with(G(journal="vespn-relay: pool=admin-exit active=[] (healthy=[])"))
check(any("НЕТ активного выхода" in p for p in snap["problems"]), "all exits down → alert")
snap, text = run_with(G())
check(snap["problems"] == [] and "✅ admin-route · gate-1: активен exit-moved" in text, "healthy → ✅")

# --- 4. relay: an exit still «ожидает синхронизации» gets no clients until it is ready
from app import relay  # noqa: E402

y = M.Node(name="exit-new", public_host="203.0.113.9", ssh_host="203.0.113.9", role=M.ROLE_EXIT,
           pool_id=pa.id, priority=1, sync_state=M.SYNC_PENDING)
gate2 = M.Node(name="gate-2", public_host="198.51.100.2", ssh_host="198.51.100.2", role=M.ROLE_GATE,
               gate_pool_id=gp.id, priority=200)
db.add_all([y, gate2])
db.commit()
db.refresh(pa)
plan = relay.build_plan([db.get(M.Route, ra.id)])
exits = plan["groups"][str(pa.id)]["exits"]
check(exits == ["203.0.113.1"], f"pending exit (moved / new) is not in the relay, even with a better priority ({exits})")
x.sync_state = M.SYNC_PENDING
db.commit()
exits = relay.build_plan([db.get(M.Route, ra.id)])["groups"][str(pa.id)]["exits"]
check(set(exits) == {"203.0.113.1", "203.0.113.9"}, "no exit ready yet (fresh pool) → all are used")

pushed = []
P.provision_gate_relay = lambda db, g: pushed.append(g.name) or {}
server_files(pa)
info = P.provision_pool_exit(db, x, only_missing=True)
check(sorted(pushed) == ["gate-1", "gate-2"] and info.get("relay") == "релей обновлён на гейтах: 2 из 2",
      f"pending exit ready → relay refreshed on every gate of its routes ({pushed}, {info.get('relay')})")
pushed.clear()
db.get(M.Node, x.id).sync_state = M.SYNC_SYNCED
db.commit()
info = P.provision_pool_exit(db, x, only_missing=True)
check(not pushed and "relay" not in info, "already-serving exit: «Применить» doesn't touch the gates")


def failing(db, g):
    if g.name == "gate-2":
        raise RuntimeError("ssh timeout")
    return {}


P.provision_gate_relay = failing
db.get(M.Node, x.id).sync_state = M.SYNC_PENDING
db.commit()
info = P.provision_pool_exit(db, x, only_missing=True)
check(info["relay"] == "релей обновлён на гейтах: 1 из 2 (не удалось: gate-2 — «Поднять релей»)", f"a failed gate is named ({info['relay']})")
db.get(M.Node, x.id).sync_state = M.SYNC_SYNCED
db.get(M.Node, y.id).sync_state = M.SYNC_SYNCED
db.commit()

# --- 5. monitor: an exit is manageable through ANY of its gates
class GateSess:
    def __init__(self, name):
        self.name = name


@contextmanager
def conn_by_name(node, allow_direct=False):
    yield GateSess(node.name)


monitor.connect = conn_by_name
monitor._daemon_view = lambda g, pool_name=None: {"daemon": "active", "active": ["203.0.113.1"], "healthy": [], "flaps_1h": 0}
# gate-1 can't reach exit-new's SSH, gate-2 can
monitor._probe_tcp = lambda g, host, port, timeout=4: not (g.name == "gate-1" and host == "203.0.113.9")
snap = monitor.run_checks(db)
row = next(n for n in snap["nodes"] if n["name"] == "exit-new")
check(row["mgmt_ok"] and row["via"] == "через gate-2", f"first gate can't, second can → manageable via the second ({row})")
monitor._probe_tcp = lambda g, host, port, timeout=4: host != "203.0.113.9"
snap = monitor.run_checks(db)
row = next(n for n in snap["nodes"] if n["name"] == "exit-new")
check(not row["mgmt_ok"] and row["via"] == "ни через один гейт (gate-1, gate-2)", f"no gate reaches it → ⛔, all gates named ({row['via']})")

from app.main import templates  # noqa: E402

try:
    templates.env.get_template("admin_monitor.html")
    check(True, "monitor page template compiles")
except Exception as e:
    check(False, f"monitor page template: {e}")

print("ALL PASS" if ok else "SOME FAILED")
raise SystemExit(0 if ok else 1)
