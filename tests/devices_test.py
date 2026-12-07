"""Devices: the new «Новое устройство» form, ROUTE_ALL / ROUTE_ONE modes, the mode
switch, access revocation, «будет удалено» marks, subscription fetch tracking,
admin-edited protocol descriptions.

Run: tests/run.sh devices"""
import base64
import json
import os
import re
import threading
import time
from contextlib import contextmanager

import requests

ok = True


def check(cond, msg):
    global ok
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    ok &= bool(cond)


from app import db as dbm, models as M  # noqa: E402

dbm.init_db()
from app import naive, pool as P  # noqa: E402
from app.main import app  # noqa: E402

# --- no SSH: issuance and syncs are recorded, not run
P._vless_add = lambda *a, **k: None
naive.push_pool = lambda db, pool, exclude=None: (1, [])


class FakeMgr:
    def __init__(self, n): pass
    def discover_container(self): pass
    def upsert_peer(self, *a, **k): pass
    def del_peer(self, *a): pass


@contextmanager
def fake_connect(node, allow_direct=False):
    yield object()


P.connect = fake_connect
P.AWGManager = FakeMgr
synced = []
P.reconcile_pools_async = lambda ids=None: synced.append(ids)

# --- fleet: three routes behind one gate pool
db = dbm.SessionLocal()
gp = M.GatePool(name="gp")
db.add(gp)
db.flush()
db.add(M.Node(name="gate", public_host="198.51.100.1", ssh_host="198.51.100.1", role=M.ROLE_GATE, gate_pool_id=gp.id))
pools, routes = {}, {}
for name, protos in (("ra", ["vless", "naive", "awg"]), ("rb", ["vless"]), ("rc", ["vless", "awg"])):
    pool = P.create_pool(db, f"pool-{name}")
    db.add(M.Node(name=f"x-{name}", public_host=f"203.0.113.{len(pools) + 1}", ssh_host=f"203.0.113.{len(pools) + 1}",
                  role=M.ROLE_EXIT, pool_id=pool.id, sync_state=M.SYNC_SYNCED, xui_path="p"))
    r = M.Route(name=name, pool_id=pool.id, gate_pool_id=gp.id)
    db.add(r)
    db.flush()
    for p in protos:
        db.add(M.RouteProto(route_id=r.id, protocol=p, client_port=443,
                            client_host=f"{p}.{name}.example" if p == "naive" else ""))
    pools[name], routes[name] = pool.id, r.id
g_all = M.Group(name="all")
g_b = M.Group(name="only-b")
db.add_all([g_all, g_b])
db.flush()
for n in ("ra", "rb", "rc"):
    db.get(M.Route, routes[n]).groups = [g_all]
db.get(M.Route, routes["rb"]).groups = [g_all, g_b]
from app.security import hash_password  # noqa: E402

ivan = M.User(username="ivan", password_hash=hash_password("Kx7pass9word"), role=M.ROLE_CLIENT)
ivan.groups = [g_all]
db.add(ivan)
db.add(M.User(username="admin", password_hash=hash_password(os.environ["ADMIN_PASSWORD"]), role=M.ROLE_ADMIN))
db.commit()
GID_ALL, GID_B, IVAN = g_all.id, g_b.id, ivan.id
db.close()


def q():
    return dbm.SessionLocal()


import uvicorn  # noqa: E402

B = "http://127.0.0.1:8767"
threading.Thread(target=uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8767, log_level="warning")).run,
                 daemon=True).start()
for _ in range(100):
    try:
        requests.get(B + "/healthz", timeout=1)
        break
    except Exception:
        time.sleep(0.1)
adm = requests.Session()
adm.post(B + "/login", data={"username": "admin", "password": os.environ["ADMIN_PASSWORD"]})
cl = requests.Session()
cl.post(B + "/login", data={"username": "ivan", "password": "Kx7pass9word"})

# --- the form
dash = cl.get(B + "/").text
m = re.search(r"var ROUTES = (\{.*?\}), IDS", dash)
by_proto = json.loads(m.group(1)) if m else {}
check(by_proto == {"vless": ["ra", "rb", "rc"], "naive": ["ra"], "awg": ["ra", "rc"]}, f"form: routes per protocol ({by_proto})")
check(dash.index('name="protocol"') < dash.index('id="route"'), "form: protocol before route")
check('value="one"' in dash and "только один маршрут" in dash, "form: «только один маршрут» checkbox")


def dev(name):
    d = q()
    try:
        x = d.query(M.Device).filter_by(name=name).first()
        if x is not None:
            d.expunge(x)
        return x
    finally:
        d.close()


def did(name):
    return dev(name).id


r = cl.post(B + "/devices", data={"name": "phone", "protocol": "vless"}, allow_redirects=False)
ph = dev("phone")
check(r.status_code == 303 and r.headers["location"] == f"/devices/{ph.id}", "create: goes straight to the device page")
check(ph.route_mode == "all" and ph.route_id == routes["ra"], "subscription device: mode all, home = first usable route")
cl.post(B + "/devices", data={"name": "mac", "protocol": "vless", "route_mode": "one", "route_id": str(routes["rb"])})
check(dev("mac").route_mode == "one" and dev("mac").route_id == routes["rb"], "one-route device on the chosen route")
cl.post(B + "/devices", data={"name": "tab", "protocol": "awg", "route_id": str(routes["rc"])})
check(dev("tab").route_mode == "one" and dev("tab").route_id == routes["rc"], "AmneziaWG: always one route")
cl.post(B + "/devices", data={"name": "tab2", "protocol": "awg"})
check(dev("tab2") is None, "AmneziaWG without a route is refused")
cl.post(B + "/devices", data={"name": "nv", "protocol": "naive", "route_mode": "one", "route_id": str(routes["rb"])})
check(dev("nv") is None, "one-route device on a route without that protocol is refused")
cl.post(B + "/devices", data={"name": "nv", "protocol": "naive"})

# issue configs (device page)
for n in ("phone", "mac", "tab", "nv"):
    pg = cl.get(B + f"/devices/{did(n)}")
    check(pg.status_code == 200 and "Не удалось" not in pg.text and "Нет доступа" not in pg.text, f"{n}: config issued")


def sub_hosts(name):
    d = q()
    x = d.get(M.Device, did(name))
    tok = x.sub_token
    d.close()
    body = requests.get(B + f"/s/{tok}").text
    links = base64.b64decode(body).decode().split()
    return [re.sub(r"^.*#", "", l) for l in links]


labels = sub_hosts("phone")
check({l.split("%20")[0] for l in labels} >= {"ra", "rb", "rc"} and labels[0].startswith("ra"),
      f"subscription (all): every VLESS route, home first ({labels})")
check({l.split("%20")[0] for l in sub_hosts("mac")} == {"rb"}, "subscription (one): only its route")
check(dev("phone").sub_fetched_at is not None, "subscription fetch recorded")
pg = cl.get(B + f"/devices/{did('phone')}").text
check("Приложение обновляло подписку" in pg, "device page: when the app last fetched it")
check("<details class=\"alt\"" in pg and "одна ссылка" in pg, "device page: subscription first, single link folded")
pg = cl.get(B + f"/devices/{did('nv')}").text
check("ещё ни разу не загружало" in pg, "device page: never-fetched hint")

d = q()


def on_pool(name, proto, pool_name):
    d.expire_all()
    cfg = d.query(M.IssuedConfig).filter_by(device_id=did(name)).one()
    return cfg.id in {c.id for c in P.pool_proto_configs(d, d.get(M.ExitPool, pools[pool_name]), proto)}


check(all(on_pool("phone", "vless", p) for p in ("ra", "rb", "rc")), "all-mode account on every pool")
check(on_pool("mac", "vless", "rb") and not on_pool("mac", "vless", "ra") and not on_pool("mac", "vless", "rc"),
      "one-route account only on its pool")
d.close()

# dashboard cards
dash = cl.get(B + "/").text
check("Подписка · 3 маршрута" in dash and "Один маршрут: rb" in dash and "Маршрут: rc" in dash, "cards show the mode")

# --- mode switch
synced.clear()
cl.post(B + f"/devices/{did('phone')}/mode", data={"route_mode": "one", "route_id": str(routes["rc"])})
check(dev("phone").route_mode == "one" and dev("phone").route_id == routes["rc"] and synced, "switch to one route (+ sync)")
check({l.split("%20")[0] for l in sub_hosts("phone")} == {"rc"}, "…subscription narrows to it, same URL")
cl.post(B + f"/devices/{did('phone')}/mode", data={"route_mode": "all"})
check(dev("phone").route_mode == "all" and len(sub_hosts("phone")) >= 3, "switch back to every route")
cl.post(B + f"/devices/{did('tab')}/mode", data={"route_mode": "all"})
check(dev("tab").route_mode == "one", "AmneziaWG can't switch to all")
other = requests.Session()
adm.post(B + "/admin/users", data={"username": "petr", "role": "client"})
other.post(B + "/login", data={"username": "petr", "password": "change-me-123"})
other.post(B + "/change-password", data={"new_password": "Zq4pass8word", "confirm": "Zq4pass8word"})
other.post(B + f"/devices/{did('mac')}/mode", data={"route_mode": "all"})
check(dev("mac").route_mode == "one", "someone else's device can't be switched")

# --- revocation: ivan keeps only group «only-b» (route rb)
synced.clear()
adm.post(B + f"/admin/users/{IVAN}/group", data={"group_id": GID_B, "action": "add"})
adm.post(B + f"/admin/users/{IVAN}/group", data={"group_id": GID_ALL, "action": "remove"})
check(len(synced) == 2, "group changes start a background sync")
check({l.split("%20")[0] for l in sub_hosts("phone")} == {"rb"}, "revoked routes leave the subscription")
d = q()
check(not on_pool("phone", "vless", "ra") and on_pool("phone", "vless", "rb"), "…and the account leaves their pools")
tab_cfg = d.query(M.IssuedConfig).filter_by(device_id=did("tab")).one().id
check(tab_cfg not in {c.id for c in P.pool_awg_peers(d, d.get(M.ExitPool, pools["rc"]))}, "AWG peer of a revoked route leaves the pool")
d.close()
dash = cl.get(B + "/").text
check(dash.count("Нет доступа к маршруту") == 2, "cards: AWG and naive device on revoked routes show «нет доступа»")
check("Подписка · 1 маршрут" in dash and "Один маршрут: rb" in dash, "…the rest keep working")
pg = cl.get(B + f"/devices/{did('phone')}")
check(dev("phone").route_id == routes["rb"] and "vless://" in pg.text, "home route moves to a usable one, link follows")
pg = cl.get(B + f"/devices/{did('tab')}").text
check("нет доступа к маршруту устройства" in pg.lower(), "AWG device page explains no access")
users = adm.get(B + "/admin/users").text
check("без доступа: 2" in users, "users page counts devices without access")
synced.clear()
adm.post(B + f"/admin/users/{IVAN}/group", data={"group_id": GID_ALL, "action": "add"})
adm.post(B + f"/admin/routes/{routes['rc']}/groups", data={"group_ids": [GID_ALL, GID_B]})
d = q()
check(tab_cfg in {c.id for c in P.pool_awg_peers(d, d.get(M.ExitPool, pools["rc"]))} and synced,
      "access back: the same AWG peer is wanted again")
d.close()
synced.clear()
adm.post(B + f"/admin/routes/{routes['rc']}/groups", data={})  # nobody
check(synced and "rc" not in {l.split("%20")[0] for l in sub_hosts("phone")}, "route access change: sync + subscription follows")
adm.post(B + f"/admin/routes/{routes['rc']}/groups", data={"group_ids": [GID_ALL, GID_B]})

# --- protocol descriptions
cl.post(B + "/admin/apps/descriptions", data={"vless": "взлом"})
check("взлом" not in cl.get(B + "/").text, "a client can't edit descriptions")
adm.post(B + "/admin/apps/descriptions", data={"vless": "Наш основной протокол", "naive": "", "awg": ""})
dash = cl.get(B + "/").text
m = re.search(r"DESC = (\{.*?\});", dash)
desc = json.loads(m.group(1)) if m else {}
check(desc.get("vless") == "Наш основной протокол" and desc.get("naive", "").startswith("Выглядит как обычный HTTPS-сайт"),
      f"admin description shown, empty = default ({desc})")
check("Наш основной протокол" in adm.get(B + "/admin/apps").text, "apps page has the descriptions form")

# --- retire marks: the route goes away
d = q()
d.get(M.Device, did("phone")).route_id = routes["rb"]  # a subscription device whose home is rb
d.commit()
d.close()
r = adm.post(B + "/admin/devices/retire/mark", data={"route_id": routes["rb"], "day": "2026-11-26"})
d = q()
names = sorted(x.name for x in d.query(M.Device).filter(M.Device.retire_at.isnot(None)).all())
rb_leaving = d.get(M.Route, routes["rb"]).retiring
d.close()
check(names == ["mac"], f"route mark: only devices tied to the route («one route») are marked ({names})")
check(dev("phone").retire_at is None and dev("phone").route_id != routes["rb"],
      "route mark: a subscription device just gets another home route")
check(rb_leaving and "rb" not in json.loads(re.search(r"var ROUTES = (\{.*?\}), IDS", cl.get(B + "/").text).group(1)).get("vless", []),
      "route mark: the route is hidden from new devices")
cl.post(B + "/devices", data={"name": "fresh", "protocol": "vless"})
check(dev("fresh").route_id != routes["rb"], "…and never taken as a new device's home")
check("Уходящие маршруты" in adm.get(B + "/admin/users").text, "users page lists leaving routes")
dash = cl.get(B + "/").text
check(dash.count("Будет удалено 26.11") == 1, "owner sees «Будет удалено 26.11» on the card")
check("будет удалено 26.11.2026" in cl.get(B + f"/devices/{did('mac')}").text, "…and on the device page")
users = adm.get(B + "/admin/users").text
check("Устройства на удаление · 1" in users and "на удаление: 1" in users, "users page: the marked list and per-user count")
adm.post(B + f"/admin/devices/{did('mac')}/retire", data={"day": ""})
check(dev("mac").retire_at is None, "unmark one device")
adm.post(B + f"/admin/devices/{did('mac')}/retire", data={"day": "2026-11-26"})
cl.post(B + "/admin/devices/retire/delete")
check(dev("mac") is not None, "a client can't delete marked devices")
synced.clear()
r = adm.post(B + "/admin/devices/retire/delete")
check(dev("mac") is None and dev("phone") is not None and synced and "Удалено устройств: 1" in r.text,
      "delete marked: gone, the rest stay, servers synced")
adm.post(B + "/admin/devices/retire/mark", data={"route_id": routes["ra"], "day": "2026-12-01"})
adm.post(B + "/admin/devices/retire/clear")
d = q()
check(d.query(M.Device).filter(M.Device.retire_at.isnot(None)).count() == 0
      and d.query(M.Route).filter(M.Route.retiring.is_(True)).count() == 0, "clear all marks (and leaving routes)")
d.close()
d = q()
d.query(M.Device).filter_by(name="fresh").delete()
d.commit()
d.close()

# a subscription device with no other route to go to is marked too
d = q()
d.get(M.Device, did("phone")).route_id = routes["rb"]
d.commit()
d.close()
adm.post(B + f"/admin/routes/{routes['rc']}/groups", data={"group_ids": [GID_ALL]})
adm.post(B + f"/admin/users/{IVAN}/group", data={"group_id": GID_ALL, "action": "remove"})  # left: only rb
adm.post(B + "/admin/devices/retire/mark", data={"route_id": routes["rb"], "day": "2026-11-26"})
check(dev("phone").retire_at is not None and dev("phone").route_id == routes["rb"],
      "route mark: a subscription device with nowhere to go is marked")
adm.post(B + "/admin/devices/retire/clear")
adm.post(B + f"/admin/users/{IVAN}/group", data={"group_id": GID_ALL, "action": "add"})
adm.post(B + f"/admin/routes/{routes['rc']}/groups", data={"group_ids": [GID_ALL, GID_B]})

# an old single link still on the leaving route (mode says «subscription», home elsewhere)
cl.post(B + "/devices", data={"name": "oldlink", "protocol": "vless", "route_id": str(routes["rb"])})
cl.get(B + f"/devices/{did('oldlink')}")  # issue its config
d = q()
for n in ("oldlink", "phone"):
    d.query(M.IssuedConfig).filter_by(device_id=did(n)).one().route_id = routes["rc"]  # link → rc
d.commit()
d.close()
check(dev("phone").sub_fetched_at is not None and dev("oldlink").sub_fetched_at is None, "setup: phone fetched, oldlink never")
r = adm.post(B + "/admin/devices/retire/mark", data={"route_id": routes["rc"], "day": "2026-11-27"})
check(dev("oldlink").retire_reason == "nosub" and dev("oldlink").route_id == routes["rb"],
      "route leaves: a never-fetched device whose issued link points at it is marked «nosub»")
check(dev("phone").retire_at is None, "…a device whose app fetched the subscription is not")
check(dev("tab").retire_reason == "route", "…AWG on the route still marked «route»")
check("со старой ссылкой на него" in r.text, "flash explains both kinds")
adm.post(B + "/admin/devices/retire/mark", data={"route_id": routes["rc"], "day": "2026-11-27"})
d = q()
check(d.query(M.Device).filter(M.Device.retire_at.isnot(None)).count() == 2, "running it again changes nothing")
d.close()
sub_hosts("oldlink")
check(dev("oldlink").retire_at is None, "adding the subscription clears it")
adm.post(B + "/admin/devices/retire/clear")
d = q()
d.query(M.Device).filter_by(name="oldlink").delete()
d.commit()
d.close()

# --- «без подписки»: marks only devices whose subscription no app fetched; self-clearing
cl.post(B + "/devices", data={"name": "linkonly", "protocol": "vless"})
cl.post(B + "/devices", data={"name": "tab3", "protocol": "awg", "route_id": str(routes["ra"])})
adm.post(B + "/admin/devices/retire/mark", data={"route_id": routes["rc"], "day": "2026-11-27"})
r = adm.post(B + "/admin/devices/retire/nosub", data={"day": "2026-11-28"})
d = q()
nosub = sorted(x.name for x in d.query(M.Device).filter_by(retire_reason="nosub").all())
d.close()
check(nosub == ["linkonly", "nv"], f"nosub mark: only VLESS/Naive never fetched, not already marked ({nosub})")
check(dev("tab3").retire_at is None and dev("tab").retire_reason == "route",
      "nosub mark: AWG untouched, a route mark stays a route mark")
pg = cl.get(B + f"/devices/{did('linkonly')}").text
check("если приложение не начнёт загружать подписку" in pg and "пометка снимется сама" in pg, "nosub: device page explains what to do")
check("если не добавить в приложение подписку" in cl.get(B + "/").text, "nosub: card text")
check("пока нет подписки" in adm.get(B + "/admin/users").text, "nosub: shown in the marked list")
sub_hosts("linkonly")
check(dev("linkonly").retire_at is None and dev("linkonly").retire_reason is None, "first subscription fetch clears the nosub mark")
check(dev("nv").retire_reason == "nosub", "other nosub devices stay marked")
d = q()
t = d.get(M.Device, did("tab"))
t.sub_token = "tok-tab"
d.commit()
d.close()
requests.get(B + "/s/tok-tab")
check(dev("tab").retire_reason == "route" and dev("tab").retire_at is not None, "a route mark doesn't clear on fetch")
adm.post(B + "/admin/devices/retire/clear")

# --- background sync failure doesn't take an exit out of service
P2 = __import__("app.pool", fromlist=["x"])
d = q()
pool = d.get(M.ExitPool, pools["ra"])
node = pool.members[0]


@contextmanager
def broken(node, allow_direct=False):
    raise OSError("ssh down")
    yield


P2.connect = broken
res = P2.reconcile_exit(d, pool, node, soft=True)
d.refresh(node)
check(not res["ok"] and node.sync_state == M.SYNC_SYNCED, "soft sync failure keeps the exit «synced»")
res = P2.reconcile_exit(d, pool, node)
d.refresh(node)
check(node.sync_state == M.SYNC_UNREACHABLE, "a regular sync failure still marks it unreachable")
d.close()

print("DEVICES_TEST", "PASS" if ok else "FAIL")
raise SystemExit(0 if ok else 1)
