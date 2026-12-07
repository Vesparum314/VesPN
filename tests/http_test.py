"""End-to-end over HTTP on a DB migrated from the pre-gate-pool schema.

Node-side effects (SSH to servers, DNS provider APIs, ACME) are replaced by
recorders; everything else — models, migrations, routes, relay plans, issuance,
link/config generation, subscriptions, templates — is the real code under a
real uvicorn."""
import base64
import json
import re
import sys
import threading
import time
from contextlib import contextmanager
from urllib.parse import parse_qs, unquote, urlparse

import requests

ok = True
results = []
PROTO_SET = set


def check(cond, msg):
    global ok
    results.append(("PASS " if cond else "FAIL ") + msg)
    print(results[-1], flush=True)
    ok &= bool(cond)


# ---------------------------------------------------------------- mocks
from app import db as dbm, models as M  # noqa: E402

dbm.init_db()
dbm.init_db()  # idempotent

from app import awg, dns, naive, pool as P, tgbot  # noqa: E402

calls = {"vless_add": [], "naive_push": [], "dns": [], "awg_peer": []}
P._vless_add = lambda node, email, cid, sub, flow: calls["vless_add"].append((node.name, email, flow))


def fake_push(db, pool, exclude=None):
    users = naive.pool_users(db, pool, exclude)
    calls["naive_push"].append((pool.name, sorted(u for u, _ in users), sorted(exclude or [])))
    return len(pool.members), []


naive.push_pool = fake_push
dns.set_a_records = lambda p, fqdn, ips: calls["dns"].append((fqdn, list(ips)))


class FakeMgr:
    def __init__(self, n): pass
    def discover_container(self): pass
    def upsert_peer(self, pub, address, name=""): calls["awg_peer"].append((pub[:8], address))
    def del_peer(self, pub): pass


@contextmanager
def fake_connect(node, allow_direct=False):
    yield object()


P.AWGManager = FakeMgr
P.connect = fake_connect
tgbot.start_bot = lambda: None  # no scheduler / network in the test

from app.main import app  # noqa: E402
import uvicorn  # noqa: E402

srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8021, log_level="warning"))
threading.Thread(target=srv.run, daemon=True).start()
B = "http://127.0.0.1:8021"
for _ in range(100):
    try:
        requests.get(B + "/login", timeout=1)
        break
    except Exception:
        time.sleep(0.1)


def q():
    return dbm.SessionLocal()


s = requests.Session()
r = s.post(B + "/login", data={"username": "admin", "password": "Adm1nPass9"}, allow_redirects=False)
check(r.status_code == 303, "admin login")

# ---------------------------------------------------------------- migration
d = q()
legacy = d.query(M.Route).filter_by(name="rucloud-1").one()
check(legacy.protocols == ["vless", "awg"] and legacy.protocol == "*" and legacy.gate_pool is not None
      and legacy.pool.vless_transport == "tcp",
      "migrated: legacy route -> gate pool, protocols VLESS+AWG rows, pool stays TCP+Vision")
check(all(rp.client_port is None and rp.enabled for rp in legacy.protos), "migrated rows: no own port, enabled")
check(legacy.pool.awg_version == "2", "migrated: legacy pool keeps AWG 2.0")
check(d.query(M.Route).filter_by(name="rucloud-1").one().port_for("vless") == 17771,
      "legacy route keeps pool ports")
d.close()
dbm.init_db()  # restart: the protocol migration must not run twice
d = q()
check(d.query(M.RouteProto).count() == 2, "protocol migration is one-time (no duplicate rows on restart)")
d.close()

# ---------------------------------------------------------------- fleet
for name, ip, role in (("gate-a", "198.51.100.1", "gate"), ("gate-b", "198.51.100.2", "gate"),
                       ("gate-c", "198.51.100.3", "gate"), ("ex-v", "203.0.113.11", "exit"),
                       ("ex-n", "203.0.113.12", "exit"), ("ex-a", "203.0.113.13", "exit")):
    s.post(B + "/admin/nodes", data={"name": name, "public_host": ip, "role": role})
d = q()
ids = {n.name: n.id for n in d.query(M.Node).all()}
d.close()
check(all(k in ids for k in ("gate-a", "gate-b", "gate-c", "ex-v", "ex-n", "ex-a")), "servers added")

s.post(B + "/admin/dns", data={"name": "zone", "kind": "desec", "zone": "test.dedyn.io", "token": "tok"})
for rname, proto, gate in (("vless-1", "vless", "gate-a"), ("naive-1", "naive", "gate-b"), ("awg-1", "awg", "gate-c")):
    s.post(B + "/admin/park/route", data={"name": rname, "protocols": [proto], "entry": f"gate:{ids[gate]}"})
d = q()
R = {r.name: r for r in d.query(M.Route).all()}
check({"vless-1", "naive-1", "awg-1"} <= set(R), "three routes created")
check(R["vless-1"].pool.vless_transport == "xhttp" and R["vless-1"].pool.xhttp_path.startswith("/"),
      "new pool: XHTTP with a path")
check(R["awg-1"].pool.awg_version == "3.1", "new pool: AWG 3.1")
check(all(R[n].port_for(R[n].protocols[0]) == 443 for n in ("vless-1", "naive-1", "awg-1")),
      "new routes: client port 443")
pid = {n: R[n].pool_id for n in R}
rid = {n: R[n].id for n in R}
dns_id = d.query(M.DnsProvider).one().id
tok = d.query(M.DnsProvider).one()
check(tok.token == "tok" and tok.token_enc != "tok", "DNS token stored encrypted")
d.close()

for ex, rn in (("ex-v", "vless-1"), ("ex-n", "naive-1"), ("ex-a", "awg-1")):
    s.post(B + f"/admin/nodes/{ids[ex]}/pool", data={"pool_id": str(pid[rn])})
d = q()
for ex in ("ex-v", "ex-n", "ex-a"):
    n = d.get(M.Node, ids[ex])
    n.sync_state = "synced"
    n.xui_path, n.xui_token = "p", "t"
d.commit()
d.close()

# naive without host -> blocked
d = q()
check("имя хоста" in d.get(M.Route, rid["naive-1"]).proto_block_reason("naive"),
      "naive without host is blocked")
d.close()

# route addresses (DNS sync mocked)
s.post(B + f"/admin/routes/{rid['vless-1']}/protos/vless/address",
       data={"client_host": "v.test.dedyn.io", "client_port": "443", "dns_provider_id": str(dns_id)})
s.post(B + f"/admin/routes/{rid['naive-1']}/protos/naive/address",
       data={"client_host": "n.test.dedyn.io", "client_port": "443", "dns_provider_id": str(dns_id)})
s.post(B + f"/admin/routes/{rid['awg-1']}/protos/awg/address",
       data={"client_host": "a.test.dedyn.io", "client_port": "443", "dns_provider_id": str(dns_id)})
s.post(B + f"/admin/routes/{rid['vless-1']}/protos/vless/address",
       data={"client_host": "x.other.org", "client_port": "443", "dns_provider_id": str(dns_id)})
d = q()
check(d.get(M.Route, rid["vless-1"]).proto("vless").client_host == "v.test.dedyn.io", "host outside zone rejected")
check(("v.test.dedyn.io", ["198.51.100.1"]) in calls["dns"] and ("a.test.dedyn.io", ["198.51.100.3"]) in calls["dns"],
      f"DNS sync: hostnames -> gate IPs ({calls['dns'][:3]})")
st = dns.get_state(d, d.get(M.Route, rid["vless-1"]).proto("vless").id)
check(st.get("ips") == ["198.51.100.1"] and not st.get("error"), "DNS state stored")
d.close()

p = s.get(B + "/admin/park")
check(p.status_code == 200 and "3.1</span>" in p.text and "XHTTP" in p.text and "Применить" in p.text,
      "park: AWG 3.1 / XHTTP shown, «Применить» on routes")
check("Выпустить серт" in p.text and "DNS ✓" in p.text and "Серверы и пулы" in p.text and "Требует внимания" in p.text,
      "park: naive cert button, DNS status, sections")

# ---------------------------------------------------------------- relay plans
d = q()
plans = {n: P.gate_pool_plan(d, d.get(M.Route, rid[n]).gate_pool_id) for n in ("vless-1", "naive-1", "awg-1")}
check(plans["vless-1"]["dnat"] == [{"proto": "tcp", "port": 443, "group": str(pid["vless-1"]), "to_port": 17771}],
      "plan A: TCP 443 -> VLESS 17771")
check(plans["naive-1"]["dnat"][0]["to_port"] == 443 and plans["awg-1"]["dnat"][0]["proto"] == "udp",
      "plan B: TCP 443 -> naive 443; plan C: UDP 443 -> AWG")
gpa = d.get(M.Route, rid["vless-1"]).gate_pool_id
d.close()
# merge: naive + awg onto gate pool A
for n in ("naive-1", "awg-1"):
    s.post(B + f"/admin/routes/{rid[n]}/entry", data={"entry": f"gatepool:{gpa}"})
d = q()
plan = P.gate_pool_plan(d, gpa)
check(len(plan["sni"]) == 1 and plan["sni"][0]["port"] == 443 and len(plan["sni"][0]["backends"]) == 2,
      "merged plan: TCP 443 split by SNI (VLESS + naive)")
names = {b["group"]: b["names"] for b in plan["sni"][0]["backends"]}
check(names[str(pid["naive-1"])] == ["n.test.dedyn.io"] and "www.sony.co.uk" in names[str(pid["vless-1"])],
      "merged plan: naive SNI = its domain, VLESS SNI = Reality names")
check(any(x["proto"] == "udp" and x["port"] == 443 for x in plan["dnat"]), "merged plan: AWG on UDP 443")
check(P.gate_pool_problem(d, gpa) == "", "merged plan: no conflict")
d.close()

# VLESS pool settings (own SNI)
s.post(B + f"/admin/pools/{pid['vless-1']}/vless",
       data={"transport": "xhttp", "xhttp_path": "/abc", "reality_target": "www.example.com:443",
             "reality_names": "www.example.com example.com"})
d = q()
vp = d.get(M.ExitPool, pid["vless-1"])
check(vp.xhttp_path == "/abc" and vp.reality_names == ["www.example.com", "example.com"]
      and vp.reality_sni == "www.example.com", "pool VLESS settings saved; SNI from target")
check(P.gate_pool_plan(d, gpa)["sni"][0]["backends"][0]["names"] in (["example.com", "www.example.com"], ["n.test.dedyn.io"]),
      "relay uses the pool's own SNIs")
d.close()

# ---------------------------------------------------------------- devices
for nm, proto, rn in (("phone", "vless", "vless-1"), ("karing", "naive", "naive-1"), ("tab", "awg", "awg-1")):
    s.post(B + "/devices", data={"name": nm, "protocol": proto, "route_id": str(rid[rn])})
s.post(B + "/devices", data={"name": "wrong", "protocol": "awg", "route_id": str(rid["vless-1"])})
d = q()
devs = {x.name: x.id for x in d.query(M.Device).all()}
check("wrong" not in devs, "device on a route of another protocol is refused")
d.close()
pages = {nm: s.get(B + f"/devices/{devs[nm]}") for nm in ("phone", "karing", "tab")}
check(all(pg.status_code == 200 and "Не удалось" not in pg.text for pg in pages.values()),
      "device pages render, configs issued")
d = q()
cfg = {nm: d.query(M.IssuedConfig).filter_by(device_id=devs[nm]).one() for nm in ("phone", "karing", "tab")}
vl = cfg["phone"].payload
u = urlparse(vl)
qs = {k: v[0] for k, v in parse_qs(u.query).items()}
check(u.scheme == "vless" and u.hostname == "v.test.dedyn.io" and u.port == 443, f"VLESS link host/port ({vl[:60]}…)")
check(qs.get("type") == "xhttp" and qs.get("path") == "/abc" and qs.get("security") == "reality"
      and qs.get("sni") == "www.example.com" and qs.get("pbk") == vp.reality_public and "flow" not in qs,
      "VLESS link: xhttp, path, reality, sni, pbk, no flow")
check(any(e == cfg["phone"].identifier and f == "" for _, e, f in calls["vless_add"]), "VLESS client pushed with empty flow (XHTTP)")
nv = cfg["karing"].payload
check(nv.startswith("naive+https://") and "@n.test.dedyn.io:443" in nv and cfg["karing"].secret
      and cfg["karing"].secret_enc != cfg["karing"].secret, "naive link + encrypted password")
check(any(cfg["karing"].identifier in users for _, users, _ in calls["naive_push"]), "naive user pushed to its pool")
doc = awg.decode_vpn(cfg["tab"].payload)
blk = doc["containers"][0]["awg"]
inner = json.loads(blk["last_config"])
check(doc["containers"][0]["container"] == "amnezia-awg2" and blk["protocol_version"] == "3.1",
      "AWG vpn://: container amnezia-awg2, protocol_version 3.1")
check(inner.get("HeaderProtectionKey") and inner.get("RandomTrailers") == "on" and inner["hostName"] == "a.test.dedyn.io"
      and str(inner["port"]) == "443" and inner["persistent_keep_alive"] == "25-35",
      "AWG config: 3.1 keys, endpoint = route host:443, keepalive range")
check("HeaderProtectionKey = " in inner["config"] and "Endpoint = a.test.dedyn.io:443" in inner["config"],
      "AWG inner .conf text has 3.1 keys and endpoint")
ios = awg.client_conf_from_vpn(cfg["tab"].payload)
check("HeaderProtectionKey" in ios and "PersistentKeepalive = 25-35" in ios, "iOS .conf carries 3.1 keys")
check("5.0.1.5" in pages["tab"].text, "AWG device page: AmneziaVPN 5.0.1.5+ note")
legacy_dev = d.query(M.Device).filter_by(name="Телефон").one().id
d.close()

iv = requests.Session(); iv.post(B + "/login", data={"username": "ivan", "password": "Cl1entPass9"})
lp = iv.get(B + f"/devices/{legacy_dev}")
d = q()
lc = d.query(M.IssuedConfig).filter_by(device_id=legacy_dev).one()
lu = urlparse(lc.payload)
lq = {k: v[0] for k, v in parse_qs(lu.query).items()}
check(lp.status_code == 200 and lu.hostname == "195.0.2.10" and lu.port == 17771 and lq.get("type") == "tcp"
      and lq.get("flow") == "xtls-rprx-vision" and lc.uuid == "u-1",
      f"legacy device: link rebuilt TCP+Vision on gate:17771, same uuid ({lc.payload[:50]}…)")
d.close()

# ---------------------------------------------------------------- subscriptions
d = q()
tok_phone = d.get(M.Device, devs["phone"]).sub_token
tok_kar = d.get(M.Device, devs["karing"]).sub_token
d.close()
check(tok_phone and len(tok_phone) >= 30 and tok_kar, "subscription tokens minted")
SUBH = {"Host": "sub.test"}
r = requests.get(B + f"/s/{tok_phone}", headers={**SUBH, "User-Agent": "v2rayNG/1.10"})
links = base64.b64decode(r.text).decode().splitlines() if r.status_code == 200 else []
check(r.status_code == 200 and r.headers.get("profile-update-interval") == "12"
      and "subscription-userinfo" in r.headers, "sub (v2rayNG): 200 + profile headers")
hosts = [urlparse(l).hostname for l in links]
labels = [unquote(urlparse(l).fragment) for l in links]
check("v.test.dedyn.io" in hosts and "198.51.100.1" in hosts, f"sub VLESS: 'auto' by name + gate by IP ({labels})")
check(any("rucloud-1" in lb for lb in labels), "sub VLESS also lists the owner's legacy VLESS route")
r = requests.get(B + f"/s/{tok_phone}", headers={**SUBH, "User-Agent": "Karing/1.0"})
check(r.status_code == 200 and r.headers["content-type"].startswith("application/json"),
      "sub (Karing, VLESS): sing-box JSON (legacy TCP route is sing-box-capable)")
outs = [o for o in json.loads(r.text)["outbounds"] if o["type"] == "vless"]
check(outs and all(o.get("flow") == "xtls-rprx-vision" for o in outs), "sing-box JSON: only TCP+Vision VLESS (no XHTTP)")
r = requests.get(B + f"/s/{tok_kar}", headers={**SUBH, "User-Agent": "Karing/1.0"})
j = json.loads(r.text) if r.status_code == 200 and r.text.startswith("{") else {}
nouts = [o for o in j.get("outbounds", []) if o["type"] == "naive"]
check(nouts and {o["server"] for o in nouts} >= {"n.test.dedyn.io", "198.51.100.1"}
      and all(o["tls"]["server_name"] == "n.test.dedyn.io" for o in nouts),
      "sub naive (Karing): naive outbounds by name and gate IP, SNI = domain")
check(any(o["type"] == "urltest" for o in j.get("outbounds", [])), "sing-box JSON has urltest group")
r = requests.get(B + f"/s/{tok_kar}", headers={**SUBH, "User-Agent": "v2rayNG"})
nl = base64.b64decode(r.text).decode().splitlines()
check(nl and all("@n.test.dedyn.io:" in l for l in nl), "sub naive (base64): domain entries only")
check(requests.get(B + "/s/nope-nope-nope-nope", headers=SUBH).status_code == 404, "unknown token -> 404")
s.post(B + f"/devices/{devs['phone']}/sub/rotate")
check(requests.get(B + f"/s/{tok_phone}", headers=SUBH).status_code == 404, "rotated token -> old 404")

# ---------------------------------------------------------------- misc pages
check(s.get(B + "/admin/journal").status_code == 200, "journal page")
check(s.get(B + "/admin/monitor").status_code == 200, "monitor page")
check(s.get(B + "/").status_code == 200, "dashboard")
check(s.post(B + f"/admin/nodes/{ids['ex-v']}/converge", allow_redirects=False).status_code == 303, "bring-to-pool starts")
n_before = len(calls["naive_push"])
s.post(B + f"/devices/{devs['karing']}/delete")
check(len(calls["naive_push"]) > n_before and any(ex for _, _, ex in calls["naive_push"][n_before:]),
      "deleting a naive device re-pushes users without it")
# conflict: second VLESS pool on the same gate pool, same port, template SNIs vs own SNIs -> ok; same SNIs -> conflict
s.post(B + "/admin/park/route", data={"name": "vless-2", "protocols": ["vless"], "entry": f"gatepool:{gpa}"})
d = q()
v2 = d.query(M.Route).filter_by(name="vless-2").one()
d.add(M.Node(name="ex-v2", public_host="203.0.113.21", ssh_host="203.0.113.21", role="exit", pool_id=v2.pool_id))
d.commit()
check(P.gate_pool_problem(d, gpa) == "", "two Reality pools with different SNIs share 443")
d.get(M.ExitPool, v2.pool_id).reality_names = ["www.example.com"]
d.commit()
check("один SNI" in P.gate_pool_problem(d, gpa), "same SNI on two pools -> conflict reported")
d.close()
check(s.get(B + "/admin/park").status_code == 200, "park renders at the end")

# ---------------------------------------------------------------- protocols per route
d = q()
v2id = d.query(M.Route).filter_by(name="vless-2").one().id
d.close()
s.post(B + f"/admin/routes/{v2id}/delete")  # drop the SNI-clash fixture above
d = q()
check(P.gate_pool_problem(d, gpa) == "", "no conflict left after removing the clashing route")
n_routes = d.query(M.Route).count()
d.close()
s.post(B + "/admin/park/route", data={"name": "steal", "protocols": ["vless"], "entry": "direct",
                                      "pool_id": str(pid["vless-1"])})
d = q()
check(d.query(M.Route).count() == n_routes, "an exit pool can't be taken by a second route")
d.close()
s.post(B + "/admin/park/route", data={"name": "none", "protocols": [], "entry": "direct"})
d = q()
check(d.query(M.Route).filter_by(name="none").first() is None, "a route needs at least one protocol")
d.close()

# add AWG to vless-1 (own UDP port on the same gate pool as awg-1 -> conflict until changed)
s.post(B + f"/admin/routes/{rid['vless-1']}/protos/add", data={"protocol": "awg"})
d = q()
rv = d.get(M.Route, rid["vless-1"])
check(rv.protocols == ["vless", "awg"] and PROTO_SET(rv.pool.protocols) == {"vless", "awg"},
      "protocol added to a route -> its pool carries it")
check("UDP" in P.gate_pool_problem(d, gpa), "two routes' AWG on one UDP port of a gate pool -> conflict")
d.close()
s.post(B + f"/admin/routes/{rid['vless-1']}/protos/awg/address", data={"client_port": "8443"})
d = q()
check(P.gate_pool_problem(d, gpa) == "", "own UDP port resolves the AWG clash")
d.close()

# pause VLESS on vless-1: configs stay, relay/subscriptions/servers drop it
d = q()
phone_cfg_before = d.query(M.IssuedConfig).filter_by(device_id=devs["phone"]).one().payload
d.close()
s.post(B + f"/admin/routes/{rid['vless-1']}/protos/vless/toggle")
d = q()
rv = d.get(M.Route, rid["vless-1"])
plan = P.gate_pool_plan(d, gpa)
fwd = [b for x in plan["sni"] for b in x["backends"]] + plan["dnat"]
check(not rv.serves("vless") and rv.has("vless"), "paused: route has VLESS but doesn't serve it")
check(all(str(b.get("group")) != str(pid["vless-1"]) or b.get("to_port") != 17771 for b in fwd),
      "paused: relay no longer forwards VLESS of the route")
check(P.pool_proto_configs(d, rv.pool, "vless") == [], "paused: no VLESS accounts wanted on the pool")
check(d.query(M.IssuedConfig).filter_by(device_id=devs["phone"]).one().payload == phone_cfg_before,
      "paused: issued config kept")
d.close()
pg = s.get(B + f"/devices/{devs['phone']}")
check(pg.status_code == 200 and "приостановлен" in pg.text and "vless://" in pg.text,
      "paused: device page shows the kept config with a note")
s.post(B + "/devices", data={"name": "late", "protocol": "vless", "route_mode": "one", "route_id": str(rid["vless-1"])})
d = q()
check(d.query(M.Device).filter_by(name="late").first() is None, "paused: no new one-route devices on it")
d.close()
s.post(B + "/devices", data={"name": "late2", "protocol": "vless", "route_id": str(rid["vless-1"])})
d = q()
late2 = d.query(M.Device).filter_by(name="late2").first()
check(late2 is not None and late2.route_id != rid["vless-1"] and late2.route_mode == "all",
      "paused: a subscription device gets another usable route as home")
if late2 is not None:
    d.delete(late2)
    d.commit()
d.close()
s.post(B + f"/admin/routes/{rid['vless-1']}/protos/vless/delete")
d = q()
check(d.get(M.Route, rid["vless-1"]).has("vless"), "a paused protocol with devices can't be removed")
d.close()
s.post(B + f"/admin/routes/{rid['vless-1']}/protos/vless/toggle")
d = q()
rv = d.get(M.Route, rid["vless-1"])
check(rv.serves("vless") and len(P.pool_proto_configs(d, rv.pool, "vless")) >= 1,
      "resumed: VLESS served again, accounts wanted again")
d.close()
# remove the (unused) AWG again: pause, then delete
s.post(B + f"/admin/routes/{rid['vless-1']}/protos/awg/toggle")
s.post(B + f"/admin/routes/{rid['vless-1']}/protos/awg/delete")
d = q()
check(not d.get(M.Route, rid["vless-1"]).has("awg"), "an unused paused protocol is removed")
d.close()
check(s.post(B + f"/admin/routes/{rid['vless-1']}/apply", allow_redirects=False).status_code == 303,
      "«Применить» starts")
check(s.get(B + "/admin/park").status_code == 200, "park renders after protocol changes")
# the card's switch: off -> on adds a protocol the route lacks; on -> off without devices removes it
s.post(B + f"/admin/routes/{rid['vless-1']}/protos/naive/toggle")
d = q()
check(d.get(M.Route, rid["vless-1"]).serves("naive"), "switch on: a missing protocol is added")
d.close()
s.post(B + f"/admin/routes/{rid['vless-1']}/protos/naive/toggle")
d = q()
check(not d.get(M.Route, rid["vless-1"]).has("naive"), "switch off without devices: the protocol is removed")
d.close()
pk = s.get(B + "/admin/park")
# dashboard: protocol first; per protocol only the routes that take devices now
dash = s.get(B + "/")
m = re.search(r"var ROUTES = (\{.*?\}), IDS", dash.text)
by_proto = json.loads(m.group(1)) if m else {}
check(by_proto.get("naive") == ["naive-1"] and "rucloud-1" in by_proto.get("vless", [])
      and "rucloud-1" in by_proto.get("awg", []), f"dashboard offers routes per protocol ({by_proto})")
check("vless-1" not in by_proto.get("vless", []), "dashboard hides a route that can't take devices now")
check('name="protocol"' in dash.text and dash.text.index('name="protocol"') < dash.text.index('id="route"'),
      "dashboard: protocol picked before route")
s.post(B + "/devices", data={"name": "no-such", "protocol": "awg", "route_id": str(rid["vless-1"])})
d = q()
check(d.query(M.Device).filter_by(name="no-such").first() is None, "device for a protocol the route lacks is refused")
d.close()
# recommended client apps: admin-edited list, shown in the device form
s.post(B + "/admin/apps", data={"protocol": "vless", "platform": "android", "name": "v2rayNG", "version": "1.10.4",
                               "url": "https://github.com/2dust/v2rayNG/releases/tag/1.10.4", "note": "APK arm64", "position": "10"})
s.post(B + "/admin/apps", data={"protocol": "vless", "platform": "ios", "name": "Bad", "url": "javascript:alert(1)"})
s.post(B + "/admin/apps", data={"protocol": "naive", "platform": "any", "name": "Karing", "version": "1.1.2",
                               "url": "https://github.com/KaringX/karing/releases/tag/v1.1.2"})
d = q()
apps = {a.name: a for a in d.query(M.ClientApp).all()}
d.close()
check(set(apps) == {"v2rayNG", "Karing"}, f"apps: added, non-http link refused ({sorted(apps)})")
s.post(B + f"/admin/apps/{apps['Karing'].id}/toggle")
s.post(B + f"/admin/apps/{apps['v2rayNG'].id}", data={"protocol": "vless", "platform": "android", "name": "v2rayNG",
       "version": "1.10.5", "url": "https://github.com/2dust/v2rayNG/releases/tag/1.10.5", "note": "", "position": "10"})
dash = s.get(B + "/")
check('id="apps"' in dash.text and 'data-app-proto="vless"' in dash.text and "версия 1.10.5" in dash.text
      and 'data-app-list="naive"' not in dash.text,
      "apps panel: own protocol tabs, edited version shown, a protocol with only hidden apps has no tab")
check(s.get(B + "/admin/apps").status_code == 200 and "Приложения" in s.get(B + "/admin/apps").text, "apps admin page renders")
iv_apps = requests.Session(); iv_apps.post(B + "/login", data={"username": "ivan", "password": "Cl1entPass9"})
iv_apps.post(B + "/admin/apps", data={"protocol": "awg", "platform": "any", "name": "Evil", "url": "https://x.example"})
d = q()
check(d.query(M.ClientApp).filter_by(name="Evil").first() is None, "a client can't edit the apps list")
d.close()
s.post(B + f"/admin/apps/{apps['Karing'].id}/delete")
d = q()
check(d.query(M.ClientApp).count() == 1, "app deleted")
d.close()
# certificate: a second issue while one runs is refused, the card shows «выпускается»
from app.routers import common as AM  # NaiveProxy cert state (was in app.main)
d = q()
nrp = d.get(M.Route, rid["naive-1"]).proto("naive")
nid = nrp.id
d.close()
AM.CERT_BUSY.add(nid)
r = s.post(B + f"/admin/routes/{rid['naive-1']}/cert", allow_redirects=True)
check("уже выпускается" in r.text and "выпускается…" in r.text, "cert: second issue refused, card shows it in progress")
st = s.get(B + "/admin/park/status").json()
check(nid in st.get("certs", []), "status endpoint reports the issuing certificate")
AM.CERT_BUSY.discard(nid)
check(pk.status_code == 200 and 'role="switch"' in pk.text and pk.text.count('id="rt-') >= 3
      and "Готовность" in pk.text and "Пулы гейтов" in pk.text, "park: route cards with switches and readiness")

# change a route's exit pool: only to a free pool
s.post(B + "/admin/pools", data={"name": "spare"})
d = q()
spare = d.query(M.ExitPool).filter_by(name="spare").one().id
d.close()
s.post(B + f"/admin/routes/{rid['awg-1']}/pool", data={"pool_id": str(pid['naive-1'])})
d = q()
check(d.get(M.Route, rid["awg-1"]).pool_id == pid["awg-1"], "a route can't move onto a pool used by another route")
d.close()
s.post(B + f"/admin/routes/{rid['awg-1']}/pool", data={"pool_id": str(spare)})
d = q()
check(d.get(M.Route, rid["awg-1"]).pool_id == spare and not d.get(M.ExitPool, pid["awg-1"]).routes,
      "route moved to a free exit pool; the old one is free")
d.close()
pk = s.get(B + "/admin/park")
check(pk.status_code == 200 and "Настройки VLESS" in pk.text and 'name="transport"' in pk.text
      and 'action="/admin/routes/' in pk.text and '/pool"' in pk.text,
      "park: VLESS settings, exit-pool switch on routes")

srv.should_exit = True
print("E2E_HTTP", "PASS" if ok else "FAIL", f"({sum(r.startswith('PASS') for r in results)}/{len(results)})")
sys.exit(0 if ok else 1)
