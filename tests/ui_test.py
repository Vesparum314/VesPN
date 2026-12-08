"""The admin's «why» and «what if»: monitor cards (cause, who is hit, what to do), the
gate × exit matrix, consequences of deleting / unpooling, route states for clients,
alert muting.

The fleet: gate pool «old» (old-cloud-gate, gate-ruvds) and «rucloud» (rc-1, rc-2);
admin-route = old → {exit-bit, exit-kz}; vless-test = rucloud → {exit-aeza};
Claude-1 = old → transit pool «transit-dk» (exit-dk) → pool «Claude-1» (exit-claude); exit-pl
is a spare server.
Who sees whom is below (`SEES`); exit-kz is dead.

Run: tests/run.sh ui"""
from contextlib import contextmanager
from datetime import datetime, timezone

ok = True


def check(cond, msg):
    global ok
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    ok &= bool(cond)


from app import db as dbm, models as M  # noqa: E402

dbm.init_db()
from app import chain as C, impact, monitor, pool as P  # noqa: E402
from app.config import settings  # noqa: E402

settings.brand_name = "СОКОЛ"
db = dbm.SessionLocal()


def node(name, ip, role=M.ROLE_EXIT, **kw):
    n = M.Node(name=name, public_host=ip, ssh_host=ip, role=role, sync_state=M.SYNC_SYNCED, **kw)
    db.add(n)
    db.flush()
    return n


gp_old, gp_ru = M.GatePool(name="old"), M.GatePool(name="rucloud")
db.add_all([gp_old, gp_ru])
db.flush()
g1 = node("old-cloud-gate", "198.51.100.1", M.ROLE_GATE, gate_pool_id=gp_old.id, priority=1)
g2 = node("gate-ruvds", "198.51.100.2", M.ROLE_GATE, gate_pool_id=gp_old.id, priority=2)
g3 = node("rc-1", "198.51.100.3", M.ROLE_GATE, gate_pool_id=gp_ru.id)
g4 = node("rc-2", "198.51.100.4", M.ROLE_GATE, gate_pool_id=gp_ru.id)
p_admin = P.create_pool(db, "admin")
p_test = P.create_pool(db, "vless-test")
bit = node("exit-bit", "203.0.113.1", pool_id=p_admin.id, priority=1)
kz = node("exit-kz", "203.0.113.2", pool_id=p_admin.id, priority=2)
aeza = node("exit-aeza", "203.0.113.3", pool_id=p_test.id)
pl = node("exit-pl", "203.0.113.4")
dk = node("exit-dk", "203.0.113.5")
claude = node("exit-claude", "203.0.113.6")
ra = M.Route(name="admin-route", pool_id=p_admin.id, gate_pool_id=gp_old.id)
rt = M.Route(name="vless-test", pool_id=p_test.id, gate_pool_id=gp_ru.id)
db.add_all([ra, rt])
db.flush()
for r in (ra, rt):
    db.add(M.RouteProto(route_id=r.id, protocol="vless", client_port=443))
p_claude = P.create_pool(db, "Claude-1", vless_port=17781, awg_port=17782)
claude.pool_id = p_claude.id
tpool = M.TransitPool(name="transit-dk")
db.add(tpool)
db.flush()
dk.transit_pool_id = tpool.id
rc = M.Route(name="Claude-1", pool_id=p_claude.id, gate_pool_id=gp_old.id, transit_pool_id=tpool.id)
db.add(rc)
db.flush()
rc.protos.append(M.RouteProto(protocol="vless", enabled=True))
db.flush()
db.refresh(rc)
C.assign_chain_ports(db, rc)
C.set_client_ports(db, rc, 443)

grp_all, grp_test = M.Group(name="all"), M.Group(name="test")
db.add_all([grp_all, grp_test])
db.flush()
ra.groups.append(grp_all)
rc.groups.append(grp_all)
rt.groups.extend([grp_all, grp_test])
now = datetime.now(timezone.utc)
users = {}
for name, groups in (("ivan", [grp_all]), ("olga", [grp_test]), ("petr", [grp_test])):
    u = M.User(username=name, password_hash="x", role=M.ROLE_CLIENT)
    u.groups.extend(groups)
    db.add(u)
    users[name] = u
db.flush()
dev = {}
for uname, dname, proto, route, mode, fetched in (
        ("ivan", "phone", "vless", rt, M.ROUTE_ALL, now),      # subscription: survives on admin-route
        ("ivan", "laptop", "vless", rt, M.ROUTE_ONE, None),    # one link on vless-test: lost
        ("olga", "phone", "vless", rt, M.ROUTE_ALL, now),      # only route she has: lost
        ("petr", "router", "awg", rt, M.ROUTE_ONE, None)):     # AWG on vless-test: lost
    d = M.Device(user_id=users[uname].id, name=dname, protocol=proto, route_id=route.id,
                 route_mode=mode, sub_fetched_at=fetched)
    db.add(d)
    dev[(uname, dname)] = d
db.add(M.RouteProto(route_id=rt.id, protocol="awg"))
db.commit()

# --- who sees whom (by host; every port) ---------------------------------
SEES = {
    "old-cloud-gate": {"exit-bit", "exit-aeza", "exit-pl", "exit-dk"},
    "gate-ruvds": {"exit-aeza", "exit-pl"},
    "rc-1": {"exit-bit", "exit-pl", "exit-dk"},
    "rc-2": {"exit-bit", "exit-pl", "exit-dk"},
    "exit-dk": {"exit-claude"},  # transit → its exit
}
by_ip = {n.public_host: n.name for n in db.query(M.Node)}


class Sess:
    def __init__(self, name):
        self.name = name

    def run(self, cmd, timeout=None):
        return 0, "", ""  # no batch answer → per-target _probe_tcp below


@contextmanager
def fake_connect(n, allow_direct=False):
    yield Sess(n.name)


def probe(g, host, port, timeout=4):
    return by_ip.get(host) in SEES.get(g.name, set())


def view(g, pool_name=None):
    """The relay's live state: the first member of the group the gate sees."""
    s = dbm.SessionLocal()
    try:
        tp = s.query(M.TransitPool).filter_by(name=(pool_name or "").split("/")[0]).first()
        if tp is not None:
            members = tp.nodes
        else:
            members = s.query(M.ExitPool).filter_by(name=pool_name).one().members
        live = [m.public_host for m in members if m.name in SEES.get(g.name, set())]
    finally:
        s.close()
    return {"daemon": "active", "active": live[:1], "healthy": live, "flaps_1h": 0}


monitor.connect = fake_connect
monitor._probe_tcp = probe
monitor._probe_udp = lambda g, host, port, timeout=3: "OPEN"
monitor._daemon_view = view

snap = monitor.run_checks(db)
m = snap["matrix"]
cols = {c["name"]: c for c in m["exits"]}
check([c["name"] for c in m["exits"]] == ["exit-bit", "exit-kz", "exit-aeza", "exit-dk", "exit-pl"],
      f"matrix columns: route exits by pool, then transit, then spare; nothing behind a transit ({list(cols)})")
check(cols["exit-dk"]["kind"] == "transit" and cols["exit-dk"]["label"] == "транзит"
      and cols["exit-pl"]["label"] == "SSH" and cols["exit-bit"]["label"] == "VLESS",
      "each column probed on its own traffic port (VLESS / chain port / SSH)")
cell = lambda g, e: m["cells"][str(g.id)][str(cols[e]["id"])]  # noqa: E731
check(cell(g2, "exit-bit") == [False, True] and cell(g2, "exit-pl") == [True, False]
      and cell(g3, "exit-aeza") == [False, True], "cells: [sees, the route goes through it]")
check(not cols["exit-kz"]["alive"] and cols["exit-aeza"]["alive"] and cols["exit-pl"]["seen"] == 4,
      "an exit nobody sees is dead; one seen by any gate is alive")
check([(t["route"], t["transit"]) for t in m["tails"]] == [("Claude-1", "exit-dk")],
      f"transit → exit tail per transit server ({m['tails']})")

D = {d["key"]: d for d in snap["diagnoses"]}
dt = D[f"route:{rt.id}"]
check(dt["sev"] == "bad" and dt["kind"] == "link" and "блокировку между сетями" in dt["text"]
      and "exit-aeza виден с old-cloud-gate, gate-ruvds" in dt["text"],
      f"vless-test: down because its gates can't see a live exit ({dt['text']})")
hrefs = [a.get("href") for a in dt["actions"]]
check(hrefs[0] == f"/admin/scenarios?node={pl.id}&pool={p_test.id}" and "Перенести exit-pl" in dt["actions"][0]["label"],
      f"suggests moving a spare server both rucloud gates see ({dt['actions'][:2]})")
check(dt["impact"] == {"devices": 4, "users": 3, "lost": 3, "subs": 1, "stranded": 2},
      f"impact: 3 devices lost, 1 subscription switches, olga+petr stranded ({dt['impact']})")

da = D[f"route:{ra.id}"]
check(da["sev"] == "warn" and da["kind_label"] == "работает на 1 гейте из 2" and da["cause_label"] == "гейт не видит выход"
      and da["text"].startswith("Через old-cloud-gate всё в порядке."), f"admin-route: partial ({da['kind_label']}: {da['text']})")
dc = D[f"route:{rc.id}"]
pin = dc["actions"][0]
check(dc["sev"] == "warn" and dc["chain"] and pin["post"] == f"/admin/routes/{rc.id}/chain"
      and pin["fields"] == {"pinned": "1", "pin_gate_id": g1.id, "pin_transit_id": dk.id},
      f"chain on 1 gate of 2: offers pinning to the working gate ({pin})")
check(any(a.get("fields") == {"transit_pool_id": tpool.id} and a["post"] == f"/admin/nodes/{pl.id}/transit_pool"
          for a in dc["actions"]), "…and a server gate-ruvds sees, for its transit pool")
dk_card = D[f"node:{kz.id}"]
check(dk_card["kind"] == "server" and "Клиенты не страдают: admin-route" in dk_card["text"],
      f"exit-kz: a card of its own, clients still served by the other exit ({dk_card['text']})")
check(monitor.route_states(snap) == {ra.id: "warn", rt.id: "bad", rc.id: "warn"}, "route states for clients")

# since survives the next check; ack clears when the route works again
since = dt["since"]
monitor.set_ack(db, rt.id, True)
snap = monitor.run_checks(db)
D = {d["key"]: d for d in snap["diagnoses"]}
check(D[f"route:{rt.id}"]["since"] == since, "card keeps its «since» across checks")
check(monitor.acks(db) == {rt.id}, "«чиним» stays while the route is down")
SEES["rc-1"].add("exit-aeza")
SEES["rc-2"].add("exit-aeza")
snap = monitor.run_checks(db)
check(f"route:{rt.id}" not in {d["key"] for d in snap["diagnoses"]} and monitor.acks(db) == set(),
      "route back → card gone, «чиним» cleared by itself")

# alerts: muted cards don't count
sig = monitor.alert_signature(snap, {})
monitor.set_mute(db, f"node:{kz.id}", 7)
check(f"node:{kz.id}:warn" in sig and f"node:{kz.id}:warn" not in monitor.alert_signature(snap, monitor.mutes(db)),
      "a muted card leaves the alert signature")
text = monitor.summarize(snap, monitor.mutes(db))
check("Что сломано и почему" in text and "🔕 exit-kz" in text, "Telegram text: the cards, muted marked")

# --- consequences ----------------------------------------------------------
imp = impact.routes_impact(db, {rt.id})
rows = {r["user"]: r for r in imp["rows"]}
check(imp["stranded"] == ["olga", "petr"] and imp["no_alt"] == ["olga", "petr"] and rows["olga"]["outcome"].startswith("без VPN")
      and "«laptop»" in rows["ivan"]["outcome"] and "admin-route" in rows["ivan"]["outcome"],
      f"delete vless-test: who is stranded, whose single link dies ({[r['outcome'] for r in imp['rows']]})")
check([r["user"] for r in imp["rows"]][:2] == ["olga", "petr"], "stranded people listed first")
alive = monitor.alive_ids(snap)
ni = impact.node_impact(db, bit, "unpool", alive)
check([r.name for r in ni["down"]] == ["admin-route"] and ni["impact"]["lost"] == 0 and ni["impact"]["subs"] == 1,
      "unpool exit-bit: the other exit of the pool is dead → admin-route goes down")
ni = impact.node_impact(db, dk, "delete", alive)
check([r.name for r in ni["down"]] == ["Claude-1"], "delete the only transit server → the route goes down")
ni = impact.node_impact(db, dk, "unpool", alive)
check(not ni["down"], "a transit server outside exit pools: «unpool» changes nothing")
ni = impact.node_impact(db, g2, "unpool", alive)
check(not ni["down"] and {r.name for r, _ in ni["weak"]} == {"admin-route", "Claude-1"},
      "a gate leaving a 2-gate pool: routes weaker, not down")

# --- the page renders -------------------------------------------------------
from app.main import templates  # noqa: E402


class _URL:
    path = "/admin/monitor"


class _Req:
    url = _URL()
    session: dict = {}


html = templates.env.get_template("admin_monitor.html").render(
    request=_Req(), user=db.get(M.User, users["ivan"].id), snap=snap, tg={"enabled": False, "chat_raw": "",
    "token_set": False, "api_base": "", "backup_hour": 6, "monitor_minutes": 60}, history=[],
    acks=set(), mutes=monitor.mutes(db), flashes=[], announcements=[])
check('id="mxt"' in html and "Что сломано и почему" in html and "Не напоминать 7 дней" in html
      and "без напоминаний до" in html, "monitor page: cards, matrix, marks")


# --- background jobs: steps, history, «обычно», stop -----------------------
import threading  # noqa: E402
import time  # noqa: E402

from app import jobs  # noqa: E402


def wait_idle(nid, sec=10):
    for _ in range(sec * 20):
        s = dbm.SessionLocal()
        try:
            if s.get(M.Node, nid).job_state != M.JOB_RUNNING:
                return True
        finally:
            s.close()
        time.sleep(0.05)
    return False


def two_steps(db_, n):
    jobs.step("один", n)
    jobs.note("строка лога", n)
    jobs.step("два", n)
    jobs.step("чужой шаг", bit)  # another server's step inside this job: ignored
    return "готово"


check(jobs.start_node_job(db, db.get(M.Node, pl.id), "provision", two_steps), "job starts")
check(wait_idle(pl.id), "job finishes")
h = jobs.history(db, 5)[0]
check(h.state == "done" and [s["t"] for s in h.steps] == ["один", "два"] and h.steps[0]["note"] == "строка лога"
      and h.tail and h.tail[0][1] == "строка лога", f"history: steps, notes, log ({h.steps}, {h.tail})")

gate_ev, go_ev = threading.Event(), threading.Event()


def blocking(db_, n):
    jobs.step("один", n)
    gate_ev.set()
    go_ev.wait(10)
    jobs.step("два", n)
    return "не дойдёт"


db.expire_all()
check(jobs.start_node_job(db, db.get(M.Node, pl.id), "provision", blocking), "second job starts")
gate_ev.wait(5)
run = next(r for r in jobs.running() if r["node_id"] == pl.id)
check([(s["t"], s["state"]) for s in run["steps"]] == [("один", "run"), ("два", "todo")] and run["total"] == 2,
      f"running job: current step + the ones ahead from the last run ({run['steps']})")
check(not jobs.start_node_job(db, db.get(M.Node, pl.id), "provision", blocking), "a second click is refused")
check(jobs.request_stop(pl.id), "stop requested")
go_ev.set()
check(wait_idle(pl.id), "stopped job ends")
h = jobs.history(db, 5)[0]
db.expire_all()
check(h.state == "stopped" and "перед шагом «два»" in h.message and db.get(M.Node, pl.id).job_state == M.JOB_ERROR,
      f"stopped before the next step; the server shows it unfinished ({h.message})")

# --- scenarios: move / replace ---------------------------------------------
from app import nodes as N, scenarios  # noqa: E402

N.connect = fake_connect
db.expire_all()
pre = scenarios.preflight(db, db.get(M.Node, bit.id), db.get(M.ExitPool, p_test.id))
no = [c["t"] for c in pre["checks"] if c["state"] == "no"]
check(pre["blocking"] and any("admin-route" in t for t in no),
      f"moving exit-bit away would leave admin-route without a live exit → refused ({no})")
check(any(c["t"].startswith("Сервер виден не со всех") or c["t"].startswith("Гейты пула") for c in pre["checks"]),
      "preflight probes the new pool's gates")
pre = scenarios.preflight(db, db.get(M.Node, pl.id), db.get(M.ExitPool, p_test.id), replace=db.get(M.Node, aeza.id))
check(not pre["blocking"] and pre["plan"][-1].startswith("Убрать «exit-aeza»"), f"replace aeza by pl: ok, plan {pre['plan']}")

pushed = []
P.refresh_gate_relays = lambda db_, gates: pushed.append(sorted(g.name for g in gates)) or "релей обновлён"


def fake_provision(db_, node, only_missing=False):
    node.sync_state = M.SYNC_SYNCED
    db_.commit()
    return {"installed": ["VLESS XHTTP :17771"], "reconcile": {"ok": True}, "relay": "релей обновлён"}


P.provision_pool_exit = fake_provision
msg = scenarios.run_move(db, db.get(M.Node, pl.id), p_test.id, aeza.id)
db.expire_all()
check(db.get(M.Node, pl.id).pool_id == p_test.id and db.get(M.Node, aeza.id).pool_id is None
      and pushed == [["rc-1", "rc-2"]] and "«exit-aeza» убран из пула" in msg,
      f"replace: new server in, old out, relay rebuilt ({pushed}; {msg})")
SEES["rc-1"].discard("exit-aeza")
SEES["rc-2"].discard("exit-aeza")
try:
    scenarios.run_move(db, db.get(M.Node, aeza.id), p_test.id)
    check(False, "a server no gate sees must stop the move")
except RuntimeError as e:
    check("ни один сервер перед пулом не видит его" in str(e), f"move stops when the new gates can't reach it ({e})")

# --- speed thresholds ------------------------------------------------------
from datetime import timedelta  # noqa: E402

from app import speed  # noqa: E402

db.expire_all()
ra_, g1_ = db.get(M.Route, ra.id), db.get(M.Node, g1.id)


def heavy(mbps, ago_min, ok_=True):
    db.add(M.ProbeSample(kind=M.PROBE_HEAVY, route_id=ra.id, protocol="vless", entry_id=g1.id, ok=ok_,
                         mbps=mbps if ok_ else None, at=datetime.now(timezone.utc) - timedelta(minutes=ago_min)))
    db.commit()


for i, v in enumerate([80, 85, 90, 84, 82, 31, 88, 86, 79, 83, 12, 87]):
    heavy(v, 60 * 24 * 6 - i * 600)
st = speed.week_stats(db, ra_, "vless", g1_)
check(st["n"] == 12 and st["suggest"] == 30.0 and st["min"] == 12, f"week stats → suggested floor ({st})")
key = speed.thr_key(ra_, "vless", g1_)
speed.set_thresholds(db, {key: {"mbps": 30, "n": 2, "tg": True}}, {"quiet": "", "repeat_h": 3, "recovery": True})
ep = speed._episodes(speed._target_q(db, M.PROBE_HEAVY, ra_, "vless", g1_, datetime.now(timezone.utc) - timedelta(days=7))
                     .order_by(M.ProbeSample.at).all(), 30, 1)
check(len(ep) == 1 and ep[0]["vals"] == [12], "what-if: one dip below 30 (n=1)")
sent = []
heavy(9, 20)
check(speed.check_threshold(db, ra_, "vless", g1_, send=sent.append) is None, "one low probe of 2: no alarm yet")
heavy(11, 10)
check(speed.check_threshold(db, ra_, "vless", g1_, send=lambda t: sent.append(t) or True) == "alarm"
      and "2 раз подряд ниже порога 30" in sent[-1], f"two in a row → alarm ({sent[-1:]})")
heavy(None, 5, ok_=False)
check(speed.check_threshold(db, ra_, "vless", g1_, send=lambda t: sent.append(t) or True) == "held" and len(sent) == 1,
      "still low within the repeat window → no second message")
heavy(70, 1)
check(speed.check_threshold(db, ra_, "vless", g1_, send=lambda t: sent.append(t) or True) == "recovered"
      and "восстановилась — 70 Мбит/с" in sent[-1], "back above → «восстановилась»")
msk = timezone(timedelta(hours=3))
check(speed._in_quiet("01:00-08:00", datetime(2026, 12, 8, 3, 0, tzinfo=msk))
      and not speed._in_quiet("01:00-08:00", datetime(2026, 12, 8, 9, 0, tzinfo=msk))
      and speed._in_quiet("23:00-07:00", datetime(2026, 12, 8, 1, 0, tzinfo=msk)), "quiet hours (also over midnight)")

# --- the pages, over HTTP ----------------------------------------------------
from fastapi.testclient import TestClient  # noqa: E402

from app import tgbot  # noqa: E402
from app.security import hash_password  # noqa: E402

tgbot.start_bot = lambda: None
speed.start = lambda: None
SEES["rc-1"].discard("exit-pl")  # vless-test down again: its gates see none of its exits
SEES["rc-2"].discard("exit-pl")
SEES["rc-1"].discard("exit-aeza")
SEES["rc-2"].discard("exit-aeza")
db.expire_all()
snap = monitor.run_checks(db)
for n, cc in ((bit, "NL"), (kz, "DE"), (claude, "NL")):  # where the exits come out
    db.get(M.Node, n.id).egress_country = cc
u = db.get(M.User, users["ivan"].id)
u.password_hash = hash_password("Cl1entPass9")
if not db.query(M.User).filter_by(username="admin").first():
    db.add(M.User(username="admin", password_hash=hash_password("Adm1nPass9"), role=M.ROLE_ADMIN))
db.commit()
from app.main import app  # noqa: E402

with TestClient(app, base_url="https://testserver") as c:
    r = c.post("/login", data={"username": "admin", "password": "Adm1nPass9"}, follow_redirects=False)
    check(r.status_code == 303, "admin login")
    c2 = TestClient(app, base_url="https://testserver")
    c2.post("/login", data={"username": "ivan", "password": "Cl1entPass9"})
    r = c2.get("/")
    check(r.status_code == 200 and "Маршрут vless-test сейчас не работает" in r.text and "«laptop»" in r.text
          and "доступно маршрутов: 2 из 3" in r.text, "client: outage banner, device states")
    import json
    import re
    mj = json.loads(re.search(r'id="cmap-data">(.*?)</script>', r.text, re.S).group(1))
    blob = json.dumps(mj, ensure_ascii=False)
    MR = {x["name"]: x for x in mj["routes"]}
    check(sorted(MR) == ["Claude-1", "admin-route", "vless-test"], f"client map: ivan's routes ({sorted(MR)})")
    leak = [x for x in ("exit-bit", "exit-kz", "exit-aeza", "exit-dk", "exit-claude", "old-cloud-gate", "gate-ruvds",
                        '"rc-1', "transit-dk", "rucloud", "203.0.113.") if x in blob]
    check(not leak, f"client map: no server or pool names, no transit/exit addresses ({leak})")
    check("198.51.100.1" in blob and "admin-route · 1" in blob and "Claude-1 · 2" in blob,
          "client map: entries by address with their names in the app")
    check(MR["admin-route"]["exit_now"] == ["nl"] and MR["admin-route"]["exit_all"] == ["nl", "de"]
          and not MR["admin-route"]["transit"], f"client map: sites see NL now, DE is the spare ({MR['admin-route']})")
    xp = next(p for p in mj["cols"][2]["pools"] if p["key"] == MR["admin-route"]["path"][-1])
    check(xp["flags"] == ["nl", "de"] and [s["name"] for s in xp["servers"]] == ["основной", "резервный"]
          and xp["servers"][0]["now"] and xp["servers"][1]["dot"] == "bad" and xp["servers"][1]["cc"] == "de",
          f"client map: a two-country exit pool — flags, main/spare, «сейчас», the dead one ({xp})")
    check(MR["Claude-1"]["transit"] and len(MR["Claude-1"]["path"]) == 3
          and mj["cols"][1]["pools"][0]["servers"][0]["name"] == "сервер транзита", "client map: the route through a transit")
    check(MR["vless-test"]["sev"] == "bad" and MR["vless-test"]["strands"] and all(x["broken"] for x in MR["vless-test"]["strands"])
          and sorted(MR["vless-test"]["devs"]) == ["laptop", "phone"] and MR["admin-route"]["devs"] == ["phone"],
          "client map: the down route is broken on every entry; devices per route")
    check('data-map="' in r.text and "/static/scheme.js" in r.text, "client map: devices are linked to the map")
    r = c2.get("/devices/" + str(dev[("ivan", "laptop")].id))
    check(r.status_code == 200 and "сейчас не работает" in r.text and "все мои маршруты" in r.text,
          "client device page: the route is down, switch to the subscription")
    r = c.get("/admin/park")
    check(r.status_code == 200 and 'id="opsdrawer"' in r.text and 'class="sumrow"' in r.text
          and 'data-impact="/admin/impact/route/' in r.text and "/move" in r.text and "основной" in r.text
          and 'data-rfilter="problems"' in r.text, "park: summary, filter, ops drawer, impact forms, order arrows")
    check("Сейчас · путь клиента через каждый вход" in r.text, "park: route card shows the path through each gate")
    sd = json.loads(re.search(r'id="scheme-data">(.*?)</script>', r.text, re.S).group(1))
    xs = {x["name"]: (p, x) for p in sd["cols"][2]["pools"] for x in p["servers"]}
    check(xs["exit-bit"][1]["now"] and not xs["exit-kz"][1]["now"] and xs["exit-bit"][0]["flags"] == ["nl", "de"]
          and not xs["exit-claude"][1]["now"] and xs["exit-claude"][0]["flags"] == [],
          "park scheme: «сейчас» at the active exit of a pool of several, flags for a mixed-country pool")
    r = c.get(f"/admin/impact/route/{rt.id}")
    check(r.status_code == 200 and "Удалить маршрут «vless-test»" in r.text and 'data-confirm-name="vless-test"' in r.text
          and "olga, petr" in r.text and 'name="announce"' in r.text, "impact dialog for a route: people, typed confirm")
    r = c.get(f"/admin/impact/node/{bit.id}?action=unpool")
    check(r.status_code == 200 and "Перестанут работать: admin-route" in r.text and "/admin/scenarios?replace=" in r.text,
          "impact dialog for unpool: the route going down + the replace scenario")
    r = c.post("/admin/impact/grant", data={"group_id": grp_all.id, "user_ids": [users["olga"].id]})
    db.expire_all()
    check(r.status_code == 200 and grp_all in db.get(M.User, users["olga"].id).groups, "grant: olga gets another route")
    RT = rt.id
    r = c.post(f"/admin/routes/{RT}/delete", data={"announce": "1"}, follow_redirects=False)
    db.expire_all()
    a = db.query(M.Announcement).order_by(M.Announcement.id.desc()).first()
    check(r.status_code == 303 and db.get(M.Route, RT) is None and a is not None and "vless-test" in a.text
          and a.expires_at is not None, "route deleted with a 3-day announcement to its people")
    j = c.get("/admin/ops").json()
    check(j["history"][0]["state"] == "stopped" and j["history"][0]["retry"], "ops: history with retry")
    r = c.get(f"/admin/scenarios?node={dk.id}&pool={p_admin.id}&check=1")
    check(r.status_code == 200 and "Проверка и план" in r.text and "Останется сервером транзита" in r.text,
          "scenario page: checks and plan")
    r = c.post(f"/admin/nodes/{kz.id}/move", data={"dir": "up"}, follow_redirects=False)
    db.expire_all()
    check(r.status_code == 303 and db.get(M.Node, kz.id).priority < db.get(M.Node, bit.id).priority, "▲ moves exit-kz to main")
    # rename
    def ren(kind, id_, name):
        return c.post("/admin/rename", data={"kind": kind, "id": id_, "name": name, "back": "/admin/park"},
                      follow_redirects=False)
    ren("node", bit.id, "  exit-bit   new ")
    ren("node", g1.id, "gate-ruvds")  # taken
    ren("gatepool", gp_old.id, "")    # empty
    rc_pool = db.get(M.Route, rc.id).pool_id
    ren("route", rc.id, "Claude-2")
    ren("group", grp_all.id, "все")
    db.expire_all()
    check(db.get(M.Node, bit.id).name == "exit-bit new" and db.get(M.Node, g1.id).name == "old-cloud-gate"
          and db.get(M.GatePool, gp_old.id).name == "old", "rename a server; a taken or empty name is refused")
    check(db.get(M.Route, rc.id).name == "Claude-2" and db.get(M.ExitPool, rc_pool).name == "Claude-2"
          and db.get(M.Group, grp_all.id).name == "все", "rename a route — its own pool follows; a group")
    r = c.get("/admin/park")
    check('data-rename="route:' in r.text and 'data-rename="exitpool:' in r.text and 'data-rename="node:' in r.text,
          "park: rename buttons")
    for path in ("/admin/monitor", "/admin/speed"):
        r = c.get(path)
        check(r.status_code == 200, f"{path} renders")
    r = c.post("/admin/speed/whatif", data={f"mbps_{key}": "30", f"n_{key}": "1", f"tg_{key}": "1"})
    check(r.status_code == 200 and "rows" in r.json(), f"what-if endpoint ({r.json() if r.status_code == 200 else r.status_code})")

print("ALL PASS" if ok else "SOME FAILED")
raise SystemExit(0 if ok else 1)
