"""Telegram bot: exit choice by liveness, backup contents and size limit, the daily
summary, /traffic and /speed, brand in messages, monitoring of disabled routes and the
NaiveProxy port, speed incident alerts.

Run: tests/run.sh bot"""
import io
import os
import tarfile
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

ok = True


def check(cond, msg):
    global ok
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    ok &= bool(cond)


from app import db as dbm, models as M  # noqa: E402

dbm.init_db()
from app import monitor, pool as P, speed, tgbot  # noqa: E402
from app.config import settings  # noqa: E402

settings.brand_name = "СОКОЛ"
GB = 1024 ** 3
MSK = timezone(timedelta(hours=3))

# --- fleet
db = dbm.SessionLocal()
gp = M.GatePool(name="gp")
db.add(gp)
db.flush()
gate = M.Node(name="gate-1", public_host="198.51.100.1", ssh_host="198.51.100.1", role=M.ROLE_GATE, gate_pool_id=gp.id)
pa = P.create_pool(db, "pool-a")
pb = P.create_pool(db, "pool-b")
xa = M.Node(name="exit-a", public_host="203.0.113.1", ssh_host="203.0.113.1", role=M.ROLE_EXIT, pool_id=pa.id, priority=10, sync_state=M.SYNC_SYNCED)
xb = M.Node(name="exit-b", public_host="203.0.113.2", ssh_host="203.0.113.2", role=M.ROLE_EXIT, pool_id=pb.id, priority=20, sync_state=M.SYNC_SYNCED)
xc = M.Node(name="exit-c", public_host="203.0.113.3", ssh_host="203.0.113.3", role=M.ROLE_EXIT, pool_id=pb.id, priority=30, sync_state=M.SYNC_SYNCED)
db.add_all([gate, xa, xb, xc])
ra = M.Route(name="ra", pool_id=pa.id, gate_pool_id=gp.id)
rb = M.Route(name="rb-off", pool_id=pb.id, gate_pool_id=gp.id, enabled=False)
db.add_all([ra, rb])
db.flush()
for p in ("vless", "naive"):
    db.add(M.RouteProto(route_id=ra.id, protocol=p, client_port=443, client_host="n.example" if p == "naive" else ""))
db.add(M.RouteProto(route_id=rb.id, protocol="awg"))
grp = M.Group(name="g")
u = M.User(username="anna", password_hash="x", role=M.ROLE_CLIENT)
u.groups = [grp]
ra.groups = [grp]
rb.groups = [grp]
db.add(u)
db.flush()
for name, proto in (("phone", "vless"), ("pc", "naive"), ("tab", "awg")):
    db.add(M.Device(user_id=u.id, name=name, protocol=proto, route_id=ra.id if proto != "awg" else rb.id))
db.commit()
XA, XB, XC = xa.id, xb.id, xc.id

# --- 1. exit choice by liveness
cands = lambda: [e.name for e in tgbot._candidate_exits(db)]  # noqa: E731
check(cands() == ["exit-a", "exit-b", "exit-c"], "no history: priority order")
tgbot._last_good["id"] = XC
check(cands()[0] == "exit-c", "the exit that worked last goes first")
tgbot._bench(XA)
check("exit-a" not in cands(), "an exit whose proxy didn't answer is skipped")
tgbot._bad_until[XA] = time.monotonic() - 1
check("exit-a" in cands(), "…until the bench time is over")
for x in (XA, XB, XC):
    tgbot._bench(x)
check(len(cands()) == 3, "all benched: all are tried anyway")
tgbot._bad_until.clear()
tgbot._last_good["id"] = None

# --- 2. backup
now = datetime.now(timezone.utc)
db.add(M.NodeSample(node_id=XA, ok=True, raw_json="x" * 5000))
db.add(M.ProbeSample(kind="light", ok=True))
db.add(M.ProbeIncident(reason="r", snapshot="s" * 5000))
db.add(M.GateSample(node_id=gate.id, at=now - timedelta(days=30), hub_ok=True))
db.add(M.GateSample(node_id=gate.id, at=now - timedelta(days=2), hub_ok=True))
yday = (datetime.now(MSK).date() - timedelta(days=1)).isoformat()
db.add(M.TrafficDay(day=yday, node_id=XA, node_name="exit-a", device_name="phone", username="anna", protocol="vless", up=1 * GB, down=4 * GB))
db.add(M.TrafficDay(day=yday, node_id=XB, node_name="exit-b", device_name="tab", username="anna", protocol="awg", up=0, down=2 * GB))
db.commit()
os.makedirs(os.path.dirname(settings.known_hosts_file), exist_ok=True)
open(settings.known_hosts_file, "w").write("[203.0.113.1]:22 ssh-ed25519 AAAA\n")
fname, data = tgbot.make_backup()
tar = tarfile.open(fileobj=io.BytesIO(data))
names = tar.getnames()
check(fname.startswith("backup-") and fname.endswith(".tar.gz"), f"backup file name without the product name ({fname})")
check(set(names) == {"panel.db", "env.txt", "ssh_known_hosts"}, f"backup: db, env and SSH host keys ({names})")
env = tar.extractfile("env.txt").read().decode()
check("PANEL_SECRET_KEY=" in env and "BRAND_NAME=" not in env or "PANEL_SECRET_KEY=" in env, "backup: env carries PANEL_SECRET_KEY")
import sqlite3  # noqa: E402
import tempfile  # noqa: E402

tmp = tempfile.mktemp()
open(tmp, "wb").write(tar.extractfile("panel.db").read())
c = sqlite3.connect(tmp)
cnt = lambda t: c.execute(f"select count(*) from {t}").fetchone()[0]  # noqa: E731
check(cnt("node_samples") == 0 and cnt("probe_samples") == 0 and cnt("probe_incidents") == 0,
      "backup: speed telemetry left out")
check(cnt("gate_samples") == 1, "backup: gate journal only for the last 14 days")
check(cnt("traffic_days") == 2 and cnt("devices") == 3 and cnt("nodes") == 4, "backup: config, devices, traffic history kept")
c.close()
d0 = dbm.SessionLocal()
check(d0.query(M.NodeSample).count() == 1, "the live DB is untouched")
d0.close()

sent, docs = [], []
tgbot.send_message = lambda chat, text: sent.append(text) or True
tgbot.send_document = lambda chat, fname, data, caption="": docs.append((fname, len(data), caption)) or True
tgbot._cfg.update(chats=["1"], enabled=True)
tgbot._send_backup()
check(docs and "МБ" in docs[-1][2] and "храните приватно" in docs[-1][2], "backup caption shows the size")
real = tgbot.make_backup
tgbot.make_backup = lambda: ("backup-x.tar.gz", b"\0" * (51 * 1024 * 1024))
docs.clear()
sent.clear()
tgbot._send_backup()
check(not docs and sent and "больше лимита Telegram" in sent[-1], "over 50 MB: not sent, a warning instead")
tgbot.make_backup = lambda: ("backup-x.tar.gz", b"\0" * (45 * 1024 * 1024))
tgbot._send_backup()
check(docs and "близок к лимиту" in docs[-1][2], "close to the limit: sent with a warning")
tgbot.make_backup = real

# --- 3. summary
d = dbm.SessionLocal()
dev = d.query(M.Device).filter_by(name="phone").one()
dev.retire_at = now + timedelta(days=1)
d.commit()
txt = tgbot.daily_stats(d)
print(txt)
check(txt.startswith("📊 СОКОЛ") and "VesPN" not in txt, "summary: brand from BRAND_NAME")
check("Naive 1" in txt and "AWG 1" in txt and "VLESS 1" in txt, "summary: devices by protocol incl. NaiveProxy")
check("Трафик за" in txt and "7,0 ГБ" in txt and "exit-a 5,0 ГБ" in txt, "summary: yesterday's traffic by server")
check("без доступа к маршруту: 1" in txt, "summary: devices without access (AWG on a switched-off route)")
check("будет удалено»: 1" in txt, "summary: devices marked for deletion")
check("Маршрут rb-off" in txt and "выключен" in txt, "summary: routes with state")

# --- 4. commands
sent.clear()
tgbot._handle("1", "/help")
check("/traffic" in sent[-1] and "/speed" in sent[-1], "/help lists /traffic and /speed")
tgbot._handle("1", "/speed")
check("выключены" in sent[-1], "/speed when measurements are off")
d.add(M.TrafficDay(day=datetime.now(MSK).date().isoformat(), node_id=XA, node_name="exit-a", device_name="phone",
                   user_id=u.id, device_id=dev.id, username="anna", protocol="vless", up=0, down=3 * GB))
d.commit()
tgbot._handle("1", "/traffic")
check("3,0 ГБ" in sent[-1] and "exit-a" in sent[-1] and "anna" in sent[-1], "/traffic: today by server and top people")
speed.set_config(d, True, 60, alerts=False)
tgbot._handle("1", "/speed@SomeBot")
check("Скорость маршрутов" in sent[-1], "/speed when on (bot-suffixed command)")

# --- 5. monitoring: disabled route skipped, NaiveProxy port probed
probed = []


@contextmanager
def fake_connect(node, allow_direct=False):
    yield object()


monitor.connect = fake_connect
monitor._probe_tcp = lambda g, host, port, timeout=4: probed.append((host, port)) or port != 443
monitor._probe_udp = lambda g, host, port, timeout=3: "OPEN"
monitor._daemon_view = lambda g, pool_name=None: {"daemon": "active", "active": ["203.0.113.1"], "healthy": [], "flaps_1h": 0}
snap = monitor.run_checks(d)
routes_seen = {r["route"] for r in snap["routes"]}
check(routes_seen == {"ra"}, f"monitor: a switched-off route is not checked ({routes_seen})")
check(("203.0.113.1", pa.vless_port) in probed and ("203.0.113.1", 443) in probed, "monitor: VLESS and NaiveProxy ports both probed")
r0 = snap["routes"][0]
check(r0["down"] and "Naive :443 ✗" in r0["down"][0], f"monitor: which port failed is named ({r0['down']})")
check(monitor.summarize(snap).startswith("🩺 СОКОЛ"), "monitor text: brand")

# --- 6. speed incident alerts
alerts = []
tgbot.broadcast = lambda text: alerts.append(text) or True
speed.snapshot = lambda db, route, entry: "snap"
route = d.get(M.Route, ra.id)
g = d.get(M.Node, gate.id)
speed._incident(d, route, "vless", g, "скорость 2 Мбит/с при обычных 80", {}, None, [])
check(not alerts, "alerts off: an incident is not sent")
speed.set_config(d, True, 60, alerts=True)
d.query(M.ProbeIncident).delete()
d.commit()
speed._incident(d, route, "vless", g, "скорость 2 Мбит/с при обычных 80", {}, None, [])
check(alerts and "🐢" in alerts[-1] and "ra" in alerts[-1] and "2 Мбит/с" in alerts[-1], "alerts on: an incident goes to the bot")
check(speed.config(d)["alerts"] is True, "the switch is stored")
d.close()

print("BOT_TEST", "PASS" if ok else "FAIL")
raise SystemExit(0 if ok else 1)
