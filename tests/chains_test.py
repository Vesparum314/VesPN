"""Offline checks of chain routes (no SSH): run with the panel's venv python."""
import os
import pathlib
import sqlite3
import sys
import tempfile

sys.stdout.reconfigure(encoding="utf-8")
sys.stderr.reconfigure(encoding="utf-8")
PROJ = sys.argv[1] if len(sys.argv) > 1 else str(pathlib.Path(__file__).resolve().parent.parent)
tmp = tempfile.mkdtemp(prefix="vespn-chain-")
PW = "Zx9!kLm#2pQr$7vT"
os.environ.update(
    DATABASE_URL=f"sqlite:///{tmp}/panel.db",
    PANEL_SECRET_KEY="k" * 48,
    ADMIN_USERNAME="admin",
    ADMIN_PASSWORD=PW,
    KNOWN_HOSTS_FILE=os.path.join(tmp, "known_hosts"),
)
os.chdir(tmp)
os.makedirs("data", exist_ok=True)
sys.path.insert(0, PROJ)

from fastapi.testclient import TestClient  # noqa: E402

from app import chain, jobs, main, nodes, park, relay, speed  # noqa: E402
from app import pool as pool_ops  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import GatePool, Node, Route, RouteProto  # noqa: E402

calls: list[tuple[str, str]] = []


def fake_job(db, node, kind, fn):
    calls.append((node.name, kind))
    return True


jobs.start_node_job = fake_job

ok = 0


def check(cond, what):
    global ok
    if not cond:
        raise AssertionError(what)
    ok += 1


with TestClient(main.app) as c:
    r = c.post("/login", data={"username": "admin", "password": PW}, follow_redirects=False)
    check(r.status_code == 303, "login")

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
    p1 = pool_ops.create_pool(db, "eu", vless_port=17771, awg_port=17772)
    e1 = node("e1", "10.1.0.1", pool_id=p1.id, sync_state="synced")
    t1 = node("t1", "10.2.0.1")
    x2 = node("x2", "10.3.0.1")
    db.flush()
    r1 = Route(name="eu", gate_pool_id=gp.id, pool_id=p1.id)
    db.add(r1)
    db.flush()
    db.add(RouteProto(route_id=r1.id, protocol="vless", enabled=True, client_port=443))
    db.add(RouteProto(route_id=r1.id, protocol="awg", enabled=True, client_port=443))
    db.commit()

    # --- create the chain over HTTP --------------------------------------
    r = c.post("/admin/park/route", data={
        "name": "ch", "entry": f"gatepool:{gp.id}", "protocols": ["vless", "awg"],
        "client_port": "443", "kind": "chain", "exit2_id": str(x2.id),
        "transit_ids": [str(e1.id), str(t1.id)],
    }, follow_redirects=False)
    check(r.status_code == 303, "create chain")
    db.expire_all()
    ch = db.query(Route).filter_by(name="ch").one()
    check(ch.chain and not ch.chain_pinned, "chain flags")
    check(ch.exit2 is not None and ch.exit2.name == "x2", "exit2")
    check([t.name for t in ch.transits] == ["e1", "t1"], "transits order")
    check(x2.pool_id == ch.pool_id and x2.sync_state == "pending", "exit2 got the chain's pool")
    cps = {rp.protocol: rp.chain_port for rp in ch.protos}
    check(all(chain.CHAIN_PORT_MIN <= p <= chain.CHAIN_PORT_MAX for p in cps.values()), f"chain ports {cps}")
    check(len(set(cps.values())) == len(cps), "chain ports unique")
    # the ordinary route holds 443 for both protocols (same Reality SNIs, UDP 443)
    cl = {rp.protocol: rp.client_port for rp in ch.protos}
    check(cl == cps, f"client ports fell back to chain ports: {cl} vs {cps}")
    check(ch.chain_problem == "", f"chain_problem: {ch.chain_problem}")
    print("hops:", ch.hops)

    # --- gate plan ----------------------------------------------------
    plan = pool_ops.gate_pool_plan(db, gp.id, gate=g1)
    key = f"c{ch.id}"
    check(key in plan["groups"], "chain group in gate plan")
    check(plan["groups"][key]["exits"] == ["10.1.0.1", "10.2.0.1"], "chain group members = exit1s")
    check(plan["groups"][key]["probe_port"] == cps["vless"], "probe through the chain port")
    d = {(x["proto"], x["port"]): x for x in plan["dnat"]}
    check(d[("tcp", cps["vless"])]["to_port"] == cps["vless"] and d[("tcp", cps["vless"])]["group"] == key, "gate dnat vless")
    check(d[("udp", cps["awg"])]["to_port"] == cps["awg"], "gate dnat awg")
    check(d[("tcp", 443)]["group"] == str(p1.id), "ordinary route unchanged")
    print("gate plan:", relay.plan_summary(plan))

    # --- transit plan ---------------------------------------------------
    tp = relay.build_transit_plan(chain.routes_via(db, e1), e1)
    td = {(x["proto"], x["port"]): x for x in tp["dnat"]}
    check(td[("tcp", cps["vless"])]["to_port"] == 17771, "transit vless → exit2 server port")
    check(td[("udp", cps["awg"])]["to_port"] == 17772, "transit awg → exit2 server port")
    check(tp["groups"][f"x{ch.id}"]["exits"] == ["10.3.0.1"], "transit target = exit2")
    check(tp["table"] == "vespn_transit" and tp["mark"] == relay.TRANSIT_MARK and tp["haproxy"] is False, "transit flags")
    print("transit plan:", relay.plan_summary(tp))
    # exit2 is never a transit of its own chain
    check(relay.build_transit_plan(chain.routes_via(db, x2), x2)["dnat"] == [], "no transit on exit2")

    # --- daemon rendering ---------------------------------------------
    ns: dict = {"__name__": "daemon"}
    exec(compile(relay.RELAY_DAEMON, "daemon", "exec"), ns)
    nft_t = ns["build_nft"](tp, {f"x{ch.id}": "10.3.0.1"})
    print(nft_t)
    check("add table ip vespn_transit" in nft_t, "own table")
    check(f"tcp dport {cps['vless']} ct mark set 0x56e5 dnat to 10.3.0.1:17771" in nft_t, "marked dnat")
    check("post ct mark 0x56e5 masquerade" in nft_t, "masquerade only marked flows")
    check("vespn_relay" not in nft_t, "doesn't touch the gate table")
    nft_g = ns["build_nft"](plan, {key: "10.1.0.1", str(p1.id): "10.1.0.1"})
    check("add table ip vespn_relay" in nft_g and "ct mark" not in nft_g, "gate nft unchanged in shape")
    check(ns["group_ports"](plan, key) == sorted([("tcp", cps["vless"]), ("udp", cps["awg"])]), "precise conntrack ports")
    check(ns["build_haproxy"](tp, {}) == "", "no haproxy on transit")

    # --- management paths ----------------------------------------------
    paths = [[h.name for h in p] for p in nodes._mgmt_paths(x2)]
    check(paths == [["g1", "e1"], ["g1", "t1"], ["g2", "e1"], ["g2", "t1"]], f"exit2 paths {paths}")
    check([[h.name for h in p] for p in nodes._mgmt_paths(t1)] == [["g1"], ["g2"]], "dedicated exit1 via gates")
    check(nodes._exit_needs_gate(t1) and nodes._exit_needs_gate(x2), "gate-only management")
    check([[h.name for h in p] for p in nodes._mgmt_paths(e1)] == [["g1"], ["g2"]], "pooled exit1 unchanged")

    # --- pin the whole chain -------------------------------------------
    calls.clear()
    r = c.post(f"/admin/routes/{ch.id}/chain", data={
        "exit2_id": str(x2.id), "pinned": "1", "pin_gate_id": str(g2.id), "pin_transit_id": str(t1.id),
    }, follow_redirects=False)
    db.expire_all()
    ch = db.get(Route, ch.id)
    check(ch.chain_pinned and [g.name for g in ch.gates] == ["g2"], "pinned gate")
    check([t.name for t in ch.active_transits] == ["t1"], "pinned exit1")
    check(("g1", "relay") in calls and ("g2", "relay") in calls, f"relay rebuilt on both gates {calls}")
    pg1 = pool_ops.gate_pool_plan(db, gp.id, gate=g1)
    pg2 = pool_ops.gate_pool_plan(db, gp.id, gate=g2)
    check(key not in pg1["groups"] and key in pg2["groups"], "pinned chain only on its gate")
    check(pg2["groups"][key]["exits"] == ["10.2.0.1"], "pinned exit1 only")
    check(nodes._mgmt_paths(x2)[0][0].name == "g2" and nodes._mgmt_paths(x2)[0][1].name == "t1", "pinned path first")
    check(pool_ops.gate_pool_problem(db, gp.id) == "", "no relay problem")
    tg = speed._gate_tcp_targets(db, g2)
    check((t1.id, "10.2.0.1", cps["vless"]) in tg, f"speed targets the exit1 chain port {tg}")
    check(all(x[0] != t1.id for x in speed._gate_tcp_targets(db, g1)), "not from the other gate")

    # --- park page renders ---------------------------------------------
    r = c.get("/admin/park")
    check(r.status_code == 200, f"park page {r.status_code}")
    html = r.text
    check("цепочка" in html and "exit1 :" in html and "Настройки цепочки" in html, "chain UI rendered")
    check("t1" in html and "exit1 цепочек — вне пулов" in html, "dedicated exit1 listed")
    steps = park.readiness(ch, {}, "")
    print("readiness:", [(s["t"], s["ok"]) for s in steps])

    # --- add naive: port + smart client port ---------------------------
    r = c.post(f"/admin/routes/{ch.id}/protos/add", data={"protocol": "naive"}, follow_redirects=False)
    db.expire_all()
    ch = db.get(Route, ch.id)
    nrp = ch.proto("naive")
    check(nrp is not None and nrp.chain_port and nrp.chain_port not in cps.values(), "naive chain port")
    check(nrp.client_port == nrp.chain_port, "naive without SNI can't share 443 → chain port")

    # --- unpinned chain w/o other routes: the usual port ---------------
    gp2 = GatePool(name="ru2")
    db.add(gp2)
    db.flush()
    g3 = node("g3", "10.0.0.3", "gate", gate_pool_id=gp2.id)
    x3 = node("x3", "10.3.0.3")
    db.commit()
    r = c.post("/admin/park/route", data={
        "name": "ch2", "entry": f"gatepool:{gp2.id}", "protocols": ["vless", "awg"],
        "client_port": "443", "kind": "chain", "exit2_id": str(x3.id), "transit_ids": [str(e1.id)],
    }, follow_redirects=False)
    db.expire_all()
    ch2 = db.query(Route).filter_by(name="ch2").one()
    check({rp.protocol: rp.client_port for rp in ch2.protos} == {"vless": 443, "awg": 443}, "free gate pool → 443")
    tp2 = relay.build_transit_plan(chain.routes_via(db, e1), e1)
    check(len({(d["proto"], d["port"]) for d in tp2["dnat"]}) == len(tp2["dnat"]) == 5, "e1 serves both chains, no clash")

    # --- validation ------------------------------------------------------
    r = c.post("/admin/park/route", data={
        "name": "bad", "entry": "direct", "protocols": ["vless"], "kind": "chain",
        "exit2_id": str(x3.id), "transit_ids": [str(t1.id)],
    }, follow_redirects=False)
    db.expire_all()
    check(db.query(Route).filter_by(name="bad").first() is None, "x3 is taken / direct refused")
    r = c.post(f"/admin/routes/{ch.id}/pool", data={"pool_id": str(p1.id)}, follow_redirects=False)
    db.expire_all()
    check(db.get(Route, ch.id).pool_id != p1.id, "pool change refused for a chain")
    r = c.post(f"/admin/routes/{ch.id}/entry", data={"entry": "direct"}, follow_redirects=False)
    db.expire_all()
    check(db.get(Route, ch.id).gate_pool_id == gp.id, "direct entry refused for a chain")

    # --- take the pinned exit1 out -------------------------------------
    calls.clear()
    r = c.post(f"/admin/routes/{ch.id}/transits/{t1.id}/delete", follow_redirects=False)
    db.expire_all()
    ch = db.get(Route, ch.id)
    check(not ch.chain_pinned and [t.name for t in ch.transits] == ["e1"], "exit1 removed, unpinned")
    check(("t1", "transit") in calls, f"transit job on removed exit1 {calls}")
    check(relay.build_transit_plan(chain.routes_via(db, t1), t1)["dnat"] == [], "t1 transit becomes empty")

    # --- exit2 swap ---------------------------------------------------
    x4 = node("x4", "10.3.0.4")
    db.commit()
    r = c.post(f"/admin/routes/{ch.id}/chain", data={"exit2_id": str(x4.id)}, follow_redirects=False)
    db.expire_all()
    ch = db.get(Route, ch.id)
    check(ch.exit2.name == "x4" and db.get(Node, x2.id).pool_id is None, "exit2 swapped, old one freed")

    # --- monitor-ish read helpers + attention --------------------------
    att = park.attention(db.query(Route).all(), db.query(GatePool).all(), [], {}, {})
    print("attention:", [a["text"] for a in att][:4])

    # --- delete: exit1 servers get their transit job ------------------
    calls.clear()
    r = c.post(f"/admin/routes/{ch2.id}/delete", follow_redirects=False)
    check(("e1", "transit") in calls, f"transit job after delete {calls}")

    # --- node deletion clears pins/links -------------------------------
    db.expire_all()
    ch = db.get(Route, ch.id)
    ch.chain_pinned, ch.pin_gate_id, ch.pin_transit_id = True, g1.id, e1.id
    node("e5", "10.1.0.5", pool_id=p1.id, sync_state="synced")  # «eu» keeps a server
    db.commit()
    db.delete(db.get(Node, e1.id))
    db.commit()
    db.expire_all()
    ch = db.get(Route, ch.id)
    check(ch.transits == [] and ch.pin_transit_id is None, "deleted node leaves the chain")
    check(ch.chain_problem == "не выбран ни один exit1", ch.chain_problem)
    plan = pool_ops.gate_pool_plan(db, gp.id, gate=g1)
    check(f"c{ch.id}" not in plan["groups"] and any("ch" in x for x in plan["skipped"]), "broken chain skipped, not blocking")

    # --- deleting the PINNED exit1 (another one left): unpinned, keeps running --
    t3 = node("t3", "10.2.0.3")
    x5 = node("x5", "10.3.0.5")
    db.commit()
    c.post("/admin/park/route", data={
        "name": "ch3", "entry": f"gatepool:{gp.id}", "protocols": ["vless"], "client_port": "443",
        "kind": "chain", "exit2_id": str(x5.id), "transit_ids": [str(t1.id), str(t3.id)],
    }, follow_redirects=False)
    db.expire_all()
    ch3 = db.query(Route).filter_by(name="ch3").one()
    c.post(f"/admin/routes/{ch3.id}/chain", data={
        "exit2_id": str(x5.id), "pinned": "1", "pin_gate_id": str(g1.id), "pin_transit_id": str(t3.id),
    }, follow_redirects=False)
    db.expire_all()
    check(db.get(Route, ch3.id).chain_pinned, "ch3 pinned to g1 + t3")
    calls.clear()
    r = c.post(f"/admin/nodes/{t3.id}/delete", follow_redirects=False)
    check(r.status_code == 303, "delete pinned exit1")
    db.expire_all()
    ch3 = db.get(Route, ch3.id)
    check(not ch3.chain_pinned and ch3.pin_gate_id is None and ch3.pin_transit_id is None, "whole pin dropped")
    check([t.name for t in ch3.transits] == ["t1"] and ch3.chain_problem == "", f"chain keeps running ({ch3.chain_problem})")
    check(("g1", "relay") in calls and ("g2", "relay") in calls, f"its gates rebuild the relay {calls}")
    check(f"c{ch3.id}" in pool_ops.gate_pool_plan(db, gp.id, gate=g2)["groups"], "back on every gate")

    # --- deleting exit2: exit1 transits and gates drop the chain -----------
    calls.clear()
    c.post(f"/admin/nodes/{x5.id}/delete", follow_redirects=False)
    db.expire_all()
    ch3 = db.get(Route, ch3.id)
    check(ch3.chain_problem == "не выбран exit2", ch3.chain_problem)
    check(("t1", "transit") in calls and ("g1", "relay") in calls, f"transit + relay rebuilt {calls}")
    check(all(d["group"] != f"x{ch3.id}" for d in relay.build_transit_plan(chain.routes_via(db, t1), t1)["dnat"]),
          "t1 no longer forwards ch3")

    # --- an unrelated server: no relay/transit jobs -------------------------
    calls.clear()
    lone = node("lone", "10.9.0.1")
    db.commit()
    c.post(f"/admin/nodes/{lone.id}/delete", follow_redirects=False)
    check(calls == [], f"nothing rebuilt for a server outside chains {calls}")
    db.close()

# --- migration of an old DB (no chain columns / table) -----------------
dbf = os.path.join(tmp, "panel.db")
con = sqlite3.connect(dbf)
con.execute("PRAGMA foreign_keys=OFF")
con.execute("DROP TABLE route_transits")
keep = [r[1] for r in con.execute("PRAGMA table_info(routes)")
        if r[1] not in ("chain", "chain_pinned", "pin_gate_id", "pin_transit_id")]
con.execute(f"CREATE TABLE routes_old AS SELECT {', '.join(keep)} FROM routes")
con.execute("DROP TABLE routes")
con.execute("ALTER TABLE routes_old RENAME TO routes")
con.execute("ALTER TABLE route_protocols DROP COLUMN chain_port")
n_routes = con.execute("SELECT count(*) FROM routes").fetchone()[0]
con.commit()
con.close()
from app.db import init_db  # noqa: E402

init_db()
con = sqlite3.connect(dbf)
rc = {r[1] for r in con.execute("PRAGMA table_info(routes)")}
pc = {r[1] for r in con.execute("PRAGMA table_info(route_protocols)")}
tt = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
con.close()
check({"chain", "chain_pinned", "pin_gate_id", "pin_transit_id"} <= rc, "routes migrated")
check("chain_port" in pc and "route_transits" in tt, "protocols + table migrated")
con = sqlite3.connect(dbf)
check(con.execute("SELECT count(*) FROM routes WHERE chain = 0").fetchone()[0] == n_routes, "old routes = not chains")
con.close()
print(f"OK: {ok} checks")
