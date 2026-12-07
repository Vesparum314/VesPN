"""Traffic: daily history per device × server (Moscow days), VLESS / AWG cumulative
counters with resets, NaiveProxy from the access log, gates from journal counters,
servers that don't answer, deleted devices keeping history, the page (periods incl.
a calendar month, tabs).

Run: tests/run.sh traffic"""
import os
import re
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import requests

ok = True


def check(cond, msg):
    global ok
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    ok &= bool(cond)


from app import db as dbm, models as M  # noqa: E402

dbm.init_db()
from app import naive, pool as P, traffic as T  # noqa: E402
from app.main import app  # noqa: E402
from app.security import hash_password  # noqa: E402

GB = 1024 ** 3

# --- fleet: route «rv» (VLESS+AWG+Naive) with two exits, one gate
db = dbm.SessionLocal()
db.add(M.User(username="admin", password_hash=hash_password(os.environ["ADMIN_PASSWORD"]), role=M.ROLE_ADMIN))
gp = M.GatePool(name="gp")
db.add(gp)
db.flush()
gate = M.Node(name="gate-1", public_host="198.51.100.1", ssh_host="198.51.100.1", role=M.ROLE_GATE, gate_pool_id=gp.id)
pool = P.create_pool(db, "pool-rv")
x1 = M.Node(name="exit-a", public_host="203.0.113.1", ssh_host="203.0.113.1", role=M.ROLE_EXIT, pool_id=pool.id,
            sync_state=M.SYNC_SYNCED, xui_path="p")
x2 = M.Node(name="exit-b", public_host="203.0.113.2", ssh_host="203.0.113.2", role=M.ROLE_EXIT, pool_id=pool.id,
            sync_state=M.SYNC_SYNCED, xui_path="p")
x1.xui_token = x2.xui_token = "tok"
db.add_all([gate, x1, x2])
r = M.Route(name="rv", pool_id=pool.id, gate_pool_id=gp.id)
db.add(r)
db.flush()
for p in ("vless", "awg", "naive"):
    db.add(M.RouteProto(route_id=r.id, protocol=p, client_port=443, client_host="n.example" if p == "naive" else ""))
anna = M.User(username="anna", password_hash="x", role=M.ROLE_ADMIN)
db.add(anna)
db.flush()
devs = {}
for name, proto in (("phone", "vless"), ("tab", "awg"), ("pc", "naive"), ("old", "vless")):
    d = M.Device(user_id=anna.id, name=name, protocol=proto, route_id=r.id)
    db.add(d)
    db.flush()
    cfg = M.IssuedConfig(device_id=d.id, pool_id=pool.id, route_id=r.id, protocol=proto,
                         identifier=f"id-{name}", uuid="u-" + name if proto == "vless" else "")
    if proto == "naive":
        cfg.secret = "pw"
    db.add(cfg)
    devs[name] = d.id
db.commit()
X1, X2, GATE = x1.id, x2.id, gate.id
db.close()

# --- fake servers
COUNT = {}     # (node, ident) -> (up, down) cumulative
NAIVE = {}     # node -> {login: (down, up)} new since the last read
DOWN = set()   # nodes that don't answer


class FakeXUI:
    def __init__(self, url, token):
        self.node = FakeXUI.current

    def get_client_traffic(self, email):
        return COUNT.get((self.node, email), (0, 0))


class FakeAWG:
    def __init__(self, n):
        self.node = n.name

    def discover_container(self):
        pass

    def peer_transfer(self):
        return {ident: v for (node, ident), v in COUNT.items() if node == self.node and ident == "id-tab"}


class FakeConn:
    def __init__(self, name):
        self.name = name

    @contextmanager
    def tunnel(self, port):
        FakeXUI.current = self.name
        yield 1


@contextmanager
def fake_connect(node, allow_direct=False):
    if node.name in DOWN:
        raise OSError("no route to host")
    yield FakeConn(node.name)


def fake_read(n, inode, off):
    got = NAIVE.pop(n.name, {})
    return got, "77", off + 100


T.connect = fake_connect
T.XUIClient = FakeXUI
T.AWGManager = FakeAWG
naive.read_traffic = fake_read


def q():
    return dbm.SessionLocal()


def rows():
    d = q()
    out = {(x.device_name, x.node_name): (x.up, x.down) for x in d.query(M.TrafficDay).all()}
    d.close()
    return out


# round 1: baselines only (pre-tracking history can't be dated)
COUNT.update({("exit-a", "id-phone"): (1 * GB, 10 * GB), ("exit-b", "id-phone"): (0, 2 * GB),
              ("exit-a", "id-tab"): (1 * GB, 5 * GB), ("exit-a", "id-old"): (0, 1 * GB)})
d = q()
res = T.collect_traffic(d)
d.close()
check(res["members_ok"] == 2 and res["members_fail"] == 0, "collect: both exits answered")
check(rows() == {}, "first sight of cumulative counters sets the baseline only")

# round 2: growth, a counter reset, naive log
COUNT.update({("exit-a", "id-phone"): (2 * GB, 13 * GB), ("exit-b", "id-phone"): (0, 2 * GB + 500),
              ("exit-a", "id-tab"): (0, 1 * GB),            # container restarted: counter reset
              ("exit-a", "id-old"): (0, 1 * GB)})
NAIVE["exit-a"] = {"id-pc": (4 * GB, 1 * GB), "p0123": (9 * GB, 9 * GB)}  # p0123 = speed probe account
NAIVE["exit-b"] = {"id-pc": (1 * GB, 0)}
d = q()
T.collect_traffic(d)
d.close()
got = rows()
check(got.get(("phone", "exit-a")) == (1 * GB, 3 * GB) and got.get(("phone", "exit-b")) == (0, 500),
      "VLESS: only the growth since the last reading, per server")
check(got.get(("tab", "exit-a")) == (0, 1 * GB), "AWG counter reset: the current value is the growth")
check(got.get(("pc", "exit-a")) == (1 * GB, 4 * GB) and got.get(("pc", "exit-b")) == (0, 1 * GB),
      "NaiveProxy: bytes from the access log, down/up by login")
check(not any(k[0].startswith("p0") for k in got) and ("old", "exit-a") not in got,
      "speed-probe login and idle devices add nothing")
d = q()
st = d.get(M.TrafficStat, devs["phone"])
check(st.down_total == 3 * GB + 500, "device running total (subscription header) follows")
day = d.query(M.TrafficDay).first().day
check(day == datetime.now(timezone(timedelta(hours=3))).date().isoformat(), "rows are dated by the Moscow day")
d.close()

# a server that doesn't answer
DOWN.add("exit-b")
d = q()
res = T.collect_traffic(d)
d.close()
check(res["members_fail"] == 1, "an unreachable exit is counted as failed")

# gate journal counters → gate traffic
d = q()
now = datetime.now(timezone.utc)
for i, rx in enumerate((10 * GB, 12 * GB, 1 * GB, 3 * GB)):  # a reboot between 2nd and 3rd
    d.add(M.GateSample(node_id=GATE, at=now - timedelta(minutes=30 - i * 5), hub_ok=True, rx_bytes=rx, tx_bytes=rx))
d.commit()
ser = T._gate_series(d, d.get(M.Node, GATE), T.period_days("today")[0])
check(ser == [2 * GB + 1 * GB + 2 * GB], f"gate: received bytes from journal deltas, reboot handled ({ser})")
d.close()

# delete a device: its history stays
d = q()
d.delete(d.get(M.Device, devs["pc"]))
d.commit()
ov = T.overview(d, "7")
d.close()
check(sum(1 for x in rows() if x[0] == "pc") == 2, "deleted device: its rows stay (named)")
d = q()
check(d.query(M.TrafficDay).filter_by(device_name="pc").filter(M.TrafficDay.device_id.isnot(None)).count() == 0
      and d.get(M.TrafficStat, devs["pc"]) is None, "deleted device: rows unlinked, counter baselines dropped")
nd = M.Device(id=devs["pc"], user_id=d.query(M.User).filter_by(username="anna").one().id, name="new", protocol="vless")
d.add(nd)
d.commit()
check(d.query(M.TrafficDay).filter_by(device_id=devs["pc"]).count() == 0, "a new device reusing the id inherits nothing")
d.delete(nd)
d.commit()
d.close()
anna_p = next(p for p in ov["people"] if p["user"] and p["user"].username == "anna")
gone = [x for x in anna_p["devices"] if x["gone"]]
check(gone and gone[0]["name"] == "pc" and gone[0]["total"] == 6 * GB, "people: a deleted device listed as gone with its traffic")
check(anna_p["total"] == 4 * GB + 500 + 1 * GB + 6 * GB, "people: person total includes the deleted device")
g = next(x for x in ov["groups"] if x["name"] == "rv")
ea = next(e for e in g["exits"] if e["node"].name == "exit-a")
eb = next(e for e in g["exits"] if e["node"].name == "exit-b")
check(ea["total"] == 4 * GB + 1 * GB + 5 * GB and ea["proto"] == {"vless": 4 * GB, "awg": 1 * GB, "naive": 5 * GB},
      "servers: exit total and per-protocol split")
check(eb["stale"] and not ea["stale"], "servers: the exit that didn't answer is flagged")
check(g["gates"][0]["total"] == 5 * GB, "servers: gate row from its counters")
check(ov["active"] == 2 and ov["busiest"]["node"].name == "exit-a", "tiles: active devices, busiest server")

# --- page
import uvicorn  # noqa: E402

B = "http://127.0.0.1:8768"
threading.Thread(target=uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8768, log_level="warning")).run,
                 daemon=True).start()
for _ in range(100):
    try:
        requests.get(B + "/healthz", timeout=1)
        break
    except Exception:
        time.sleep(0.1)
adm = requests.Session()
adm.post(B + "/login", data={"username": "admin", "password": os.environ["ADMIN_PASSWORD"]})
pg = adm.get(B + "/admin/traffic").text
check("exit-a" in pg and "gate-1" in pg and "10,0 ГБ" in pg, "page: servers tab with Russian sizes")
check("exit-b</b> не ответил" in pg and "нет ответа" in pg, "page: warning for the exit that didn't answer")
check('class="pb-naive"' in pg and "--proto-naive" in pg, "page: protocol split, Naive in its own colour")
pg = adm.get(B + "/admin/traffic?period=today&tab=ppl").text
check("anna" in pg and 'class="gone"' in pg and "удалено" in pg, "page: people tab, deleted device greyed")
month = datetime.now(timezone(timedelta(hours=3))).strftime("%Y-%m")
pg = adm.get(B + f"/admin/traffic?period=m:{month}").text
check(re.search(r'<option value="m:' + month + '" selected', pg) and "10,0 ГБ" in pg, "page: calendar month period")
check(adm.get(B + "/admin/traffic?period=30").status_code == 200, "page: 30 days")

# retention
d = q()
d.add(M.TrafficDay(day="2000-01-01", node_name="x", device_name="y", up=1, down=1))
d.commit()
DOWN.clear()
T.collect_traffic(d)
check(d.query(M.TrafficDay).filter_by(day="2000-01-01").count() == 0, "history older than 3 months is purged")
d.close()

print("TRAFFIC_TEST", "PASS" if ok else "FAIL")
raise SystemExit(0 if ok else 1)
