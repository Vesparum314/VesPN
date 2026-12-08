"""Offline checks of routes through a transit pool (gate pool → transit pool → server
pool), no SSH: creation over HTTP, the gate and transit plans, the daemon's rules,
management paths, pinning, ports, membership changes, deletions, the migration of
old chains (exit1 list + one exit2) into transit pools."""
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
from app.models import GatePool, Node, Route, RouteProto, TransitPool  # noqa: E402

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
    x2b = node("x2b", "10.3.0.2")
    db.flush()
    r1 = Route(name="eu", gate_pool_id=gp.id, pool_id=p1.id)
    db.add(r1)
    db.flush()
    db.add(RouteProto(route_id=r1.id, protocol="vless", enabled=True, client_port=443))
    db.add(RouteProto(route_id=r1.id, protocol="awg", enabled=True, client_port=443))
    db.commit()

    # --- the transit pool and the route over HTTP --------------------------
    c.post("/admin/transitpools", data={"name": "tr"}, follow_redirects=False)
    db.expire_all()
    tp = db.query(TransitPool).filter_by(name="tr").one()
    calls.clear()
    for n in (e1, t1):
        c.post(f"/admin/nodes/{n.id}/transit_pool", data={"transit_pool_id": str(tp.id)}, follow_redirects=False)
    db.expire_all()
    check([n.name for n in db.get(TransitPool, tp.id).nodes] == ["e1", "t1"], "transit members in the order added")
    check(db.get(Node, e1.id).pool_id == p1.id, "e1 stays an exit of «eu» (two roles)")
    check(("e1", "transit") in calls and ("t1", "transit") in calls, f"new members get the transit {calls}")
    r = c.post("/admin/park/route", data={
        "name": "ch", "entry": f"gatepool:{gp.id}", "protocols": ["vless", "awg"],
        "client_port": "443", "transit_pool_id": str(tp.id), "pool_id": "",
    }, follow_redirects=False)
    check(r.status_code == 303, "create a route through the transit")
    db.expire_all()
    ch = db.query(Route).filter_by(name="ch").one()
    check(ch.chain and not ch.chain_pinned and ch.transit_pool_id == tp.id, "route goes through the transit pool")
    for n in (x2, x2b):
        c.post(f"/admin/nodes/{n.id}/pool", data={"pool_id": str(ch.pool_id)}, follow_redirects=False)
    db.expire_all()
    ch = db.get(Route, ch.id)
    check([n.name for n in ch.exits] == ["x2", "x2b"], "several exits behind the transit")
    check([t.name for t in ch.transits] == ["e1", "t1"], "transits in the pool's order")
    cps = {rp.protocol: rp.chain_port for rp in ch.protos}
    check(all(chain.CHAIN_PORT_MIN <= p <= chain.CHAIN_PORT_MAX for p in cps.values()), f"transit ports {cps}")
    check(len(set(cps.values())) == len(cps), "transit ports unique")
    cl = {rp.protocol: rp.client_port for rp in ch.protos}
    check(cl == cps, f"client ports fell back to transit ports: {cl} vs {cps}")  # «eu» holds 443
    check(ch.chain_problem == "", f"chain_problem: {ch.chain_problem}")
    print("hops:", ch.hops)

    # --- gate plan -----------------------------------------------------------
    plan = pool_ops.gate_pool_plan(db, gp.id, gate=g1)
    key = f"t{tp.id}"
    check(relay.chain_group(ch) == key and relay.chain_group_name(ch) == "tr", "shared transit group")
    check(plan["groups"][key]["exits"] == ["10.1.0.1", "10.2.0.1"], "group members = transit servers")
    check(plan["groups"][key]["probe_port"] == cps["vless"], "probe through the transit port")
    d = {(x["proto"], x["port"]): x for x in plan["dnat"]}
    check(d[("tcp", cps["vless"])]["to_port"] == cps["vless"] and d[("tcp", cps["vless"])]["group"] == key, "gate dnat vless")
    check(d[("udp", cps["awg"])]["to_port"] == cps["awg"], "gate dnat awg")
    check(d[("tcp", 443)]["group"] == str(p1.id), "ordinary route unchanged")
    print("gate plan:", relay.plan_summary(plan))

    # --- transit plan: failover across the server pool -----------------------
    tplan = relay.build_transit_plan(chain.routes_via(db, e1), e1)
    td = {(x["proto"], x["port"]): x for x in tplan["dnat"]}
    xk = f"x{ch.pool_id}"
    check(td[("tcp", cps["vless"])]["to_port"] == 17771 and td[("tcp", cps["vless"])]["group"] == xk, "transit vless → pool")
    check(td[("udp", cps["awg"])]["to_port"] == 17772, "transit awg → pool")
    check(tplan["groups"][xk]["exits"] == ["10.3.0.1", "10.3.0.2"], "transit fails over across the exits")
    check(tplan["groups"][xk]["name"] == ch.pool.name, "group named after the server pool (monitor reads it)")
    check(tplan["table"] == "vespn_transit" and tplan["mark"] == relay.TRANSIT_MARK and tplan["haproxy"] is False,
          "transit flags")
    print("transit plan:", relay.plan_summary(tplan))
    db.get(Node, x2.id).sync_state = "synced"
    db.commit()
    db.expire_all()
    ch = db.get(Route, ch.id)
    tplan = relay.build_transit_plan(chain.routes_via(db, e1), e1)
    check(tplan["groups"][xk]["exits"] == ["10.3.0.1"], "a not-yet-ready exit stays out once one is ready")
    db.get(Node, x2b.id).sync_state = "synced"
    db.commit()
    db.expire_all()
    ch = db.get(Route, ch.id)

    # --- daemon rendering -------------------------------------------------
    ns: dict = {"__name__": "daemon"}
    exec(compile(relay.RELAY_DAEMON, "daemon", "exec"), ns)
    nft_t = ns["build_nft"](tplan, {xk: "10.3.0.1"})
    check("add table ip vespn_transit" in nft_t, "own table")
    check(f"tcp dport {cps['vless']} ct mark set 0x56e5 dnat to 10.3.0.1:17771" in nft_t, "marked dnat")
    check("post ct mark 0x56e5 masquerade" in nft_t, "masquerade only marked flows")
    check("vespn_relay" not in nft_t, "doesn't touch the gate table")
    nft_g = ns["build_nft"](plan, {key: "10.1.0.1", str(p1.id): "10.1.0.1"})
    check("add table ip vespn_relay" in nft_g and "ct mark" not in nft_g, "gate nft unchanged in shape")
    check(ns["group_ports"](plan, key) == sorted([("tcp", cps["vless"]), ("udp", cps["awg"])]), "precise conntrack ports")
    check(ns["build_haproxy"](tplan, {}) == "", "no haproxy on transit")

    # --- management paths -------------------------------------------------
    paths = [[h.name for h in p] for p in nodes._mgmt_paths(x2)]
    check(paths == [["g1", "e1"], ["g1", "t1"], ["g2", "e1"], ["g2", "t1"]], f"exit behind transit: paths {paths}")
    check([[h.name for h in p] for p in nodes._mgmt_paths(t1)] == [["g1"], ["g2"]], "transit server via gates")
    check(nodes._exit_needs_gate(t1) and nodes._exit_needs_gate(x2), "gate-only management")
    check([[h.name for h in p] for p in nodes._mgmt_paths(e1)] == [["g1"], ["g2"]], "pooled transit server unchanged")

    # --- order in the transit pool (▲▼) ------------------------------------
    calls.clear()
    c.post(f"/admin/nodes/{t1.id}/move", data={"dir": "up", "role": "transit"}, follow_redirects=False)
    db.expire_all()
    ch = db.get(Route, ch.id)
    check([t.name for t in ch.transits] == ["t1", "e1"], "▲ in the transit pool")
    check(db.get(Node, e1.id).priority == 100, "the exit-pool order is untouched")
    check(("g1", "relay") in calls and ("g2", "relay") in calls, f"gates get the new order {calls}")
    c.post(f"/admin/nodes/{t1.id}/move", data={"dir": "down", "role": "transit"}, follow_redirects=False)

    # --- pin --------------------------------------------------------------
    calls.clear()
    c.post(f"/admin/routes/{ch.id}/chain", data={
        "pinned": "1", "pin_gate_id": str(g2.id), "pin_transit_id": str(t1.id),
    }, follow_redirects=False)
    db.expire_all()
    ch = db.get(Route, ch.id)
    check(ch.chain_pinned and [g.name for g in ch.gates] == ["g2"], "pinned gate")
    check([t.name for t in ch.active_transits] == ["t1"], "pinned transit server")
    check(("g1", "relay") in calls and ("g2", "relay") in calls, f"relay rebuilt on both gates {calls}")
    pkey = f"c{ch.id}"
    check(relay.chain_group(ch) == pkey and relay.chain_group_name(ch) == "tr/ch", "pinned → own group")
    pg1 = pool_ops.gate_pool_plan(db, gp.id, gate=g1)
    pg2 = pool_ops.gate_pool_plan(db, gp.id, gate=g2)
    check(pkey not in pg1["groups"] and pkey in pg2["groups"], "pinned route only on its gate")
    check(pg2["groups"][pkey]["exits"] == ["10.2.0.1"], "pinned transit server only")
    check(nodes._mgmt_paths(x2)[0][0].name == "g2" and nodes._mgmt_paths(x2)[0][1].name == "t1", "pinned path first")
    check(pool_ops.gate_pool_problem(db, gp.id) == "", "no relay problem")
    tg = speed._gate_tcp_targets(db, g2)
    check((t1.id, "10.2.0.1", cps["vless"]) in tg, f"speed targets the transit port {tg}")
    check(all(x[0] != t1.id for x in speed._gate_tcp_targets(db, g1)), "not from the other gate")

    # --- park page renders -------------------------------------------------
    r = c.get("/admin/park")
    check(r.status_code == 200, f"park page {r.status_code}")
    html = r.text
    check("через транзит" in html and "Пулы транзита" in html and "транзит :" in html, "transit UI rendered")
    check("также выход" in html and "также транзит" in html, "two roles shown")
    import json as _json
    import re as _re
    sd = _json.loads(_re.search(r'id="scheme-data">(.*?)</script>', html, _re.S).group(1))
    check(len(sd["cols"]) == 3 and any(p["key"].startswith("t") for p in sd["cols"][1]["pools"])
          and any(len(r["path"]) == 3 for r in sd["routes"]), "scheme has the transit column and a route through it")
    steps = park.readiness(ch, {}, "")
    check(any(s["t"] == "Серверы в пуле транзита" and s["ok"] for s in steps), "readiness: transit step")

    # --- add naive: port + smart client port -------------------------------
    c.post(f"/admin/routes/{ch.id}/protos/add", data={"protocol": "naive"}, follow_redirects=False)
    db.expire_all()
    ch = db.get(Route, ch.id)
    nrp = ch.proto("naive")
    check(nrp is not None and nrp.chain_port and nrp.chain_port not in cps.values(), "naive transit port")
    check(nrp.client_port == nrp.chain_port, "naive without SNI can't share 443 → transit port")

    # --- a second route through the same transit pool, own gate pool --------
    gp2 = GatePool(name="ru2")
    db.add(gp2)
    db.flush()
    g3 = node("g3", "10.0.0.3", "gate", gate_pool_id=gp2.id)
    db.commit()
    c.post("/admin/park/route", data={
        "name": "ch2", "entry": f"gatepool:{gp2.id}", "protocols": ["vless", "awg"],
        "client_port": "443", "transit_pool_id": str(tp.id),
    }, follow_redirects=False)
    db.expire_all()
    ch2 = db.query(Route).filter_by(name="ch2").one()
    x3 = node("x3", "10.3.0.3", pool_id=ch2.pool_id, sync_state="synced")
    db.commit()
    db.expire_all()
    ch2 = db.get(Route, ch2.id)
    check({rp.protocol: rp.client_port for rp in ch2.protos} == {"vless": 443, "awg": 443}, "free gate pool → 443")
    tp2 = relay.build_transit_plan(chain.routes_via(db, e1), e1)
    check(len({(d["proto"], d["port"]) for d in tp2["dnat"]}) == len(tp2["dnat"]) == 5, "e1 carries both routes, no clash")
    check({f"x{ch.pool_id}", f"x{ch2.pool_id}"} == set(tp2["groups"]), "a group per server pool")
    check(relay.chain_group(ch2) == key, "ch2 shares the transit group")

    # a server of the route's own pool in its transit pool: skipped for that route
    c.post(f"/admin/nodes/{x3.id}/transit_pool", data={"transit_pool_id": str(tp.id)}, follow_redirects=False)
    db.expire_all()
    ch2 = db.get(Route, ch2.id)
    check([t.name for t in ch2.transits] == ["e1", "t1"] and relay.chain_group(ch2) == f"c{ch2.id}",
          "own exit isn't its transit → the route gets its own group")
    check(all(m != "10.3.0.3" for g in relay.build_transit_plan(chain.routes_via(db, x3), x3)["groups"].values()
              for m in g["exits"]), "a transit never sends to itself")
    c.post(f"/admin/nodes/{x3.id}/transit_pool", data={"transit_pool_id": ""}, follow_redirects=False)

    # --- validation ----------------------------------------------------------
    c.post("/admin/park/route", data={
        "name": "bad", "entry": "direct", "protocols": ["vless"], "transit_pool_id": str(tp.id),
    }, follow_redirects=False)
    db.expire_all()
    check(db.query(Route).filter_by(name="bad").first() is None, "direct + transit refused")
    c.post(f"/admin/routes/{ch.id}/entry", data={"entry": "direct"}, follow_redirects=False)
    db.expire_all()
    check(db.get(Route, ch.id).gate_pool_id == gp.id, "direct entry refused through a transit")

    # --- the pinned transit server leaves the pool --------------------------
    calls.clear()
    c.post(f"/admin/nodes/{t1.id}/transit_pool", data={"transit_pool_id": ""}, follow_redirects=False)
    db.expire_all()
    ch = db.get(Route, ch.id)
    check(not ch.chain_pinned and [t.name for t in ch.transits] == ["e1"], "member removed, unpinned")
    check(("t1", "transit") in calls and ("g1", "relay") in calls, f"its transit goes, gates rebuild {calls}")
    check(relay.build_transit_plan(chain.routes_via(db, t1), t1)["dnat"] == [], "t1 transit becomes empty")

    # --- a route stops going through the transit ------------------------------
    calls.clear()
    c.post(f"/admin/routes/{ch2.id}/transit", data={"transit_pool_id": ""}, follow_redirects=False)
    db.expire_all()
    ch2 = db.get(Route, ch2.id)
    check(not ch2.chain and ("e1", "transit") in calls and ("g3", "relay") in calls,
          f"ch2 straight to its pool; transit + gates refreshed {calls}")
    check(str(ch2.pool_id) in pool_ops.gate_pool_plan(db, gp2.id, gate=g3)["groups"], "gates now send to the pool")
    c.post(f"/admin/routes/{ch2.id}/transit", data={"transit_pool_id": str(tp.id)}, follow_redirects=False)
    db.expire_all()
    check(db.get(Route, ch2.id).chain, "and back through the transit")

    # --- monitor-ish read helpers + attention --------------------------------
    att = park.attention(db.query(Route).all(), db.query(GatePool).all(), [], {}, {})
    print("attention:", [a["text"] for a in att][:4])

    # --- delete a route: its transit servers get their job -------------------
    calls.clear()
    c.post(f"/admin/routes/{ch2.id}/delete", follow_redirects=False)
    check(("e1", "transit") in calls, f"transit job after delete {calls}")

    # --- deleting a pinned transit server (another left): unpinned, keeps running
    t3 = node("t3", "10.2.0.3", transit_pool_id=tp.id, transit_priority=50)
    db.commit()
    c.post(f"/admin/routes/{ch.id}/chain", data={
        "pinned": "1", "pin_gate_id": str(g1.id), "pin_transit_id": str(t3.id)}, follow_redirects=False)
    db.expire_all()
    check(db.get(Route, ch.id).chain_pinned, "ch pinned to g1 + t3")
    calls.clear()
    r = c.post(f"/admin/nodes/{t3.id}/delete", follow_redirects=False)
    check(r.status_code == 303, "delete the pinned transit server")
    db.expire_all()
    ch = db.get(Route, ch.id)
    check(not ch.chain_pinned and ch.pin_gate_id is None and ch.pin_transit_id is None, "whole pin dropped")
    check([t.name for t in ch.transits] == ["e1"] and ch.chain_problem == "", f"keeps running ({ch.chain_problem})")
    check(("g1", "relay") in calls and ("g2", "relay") in calls, f"its gates rebuild the relay {calls}")
    check(key in pool_ops.gate_pool_plan(db, gp.id, gate=g2)["groups"], "back on every gate, shared group")

    # --- deleting an exit behind the transit: the transit servers follow ------
    calls.clear()
    c.post(f"/admin/nodes/{x2.id}/delete", follow_redirects=False)
    db.expire_all()
    ch = db.get(Route, ch.id)
    check([n.name for n in ch.exits] == ["x2b"] and ch.chain_problem == "", "one exit left, still fine")
    check(("e1", "transit") in calls, f"transit refreshed {calls}")
    check(relay.build_transit_plan(chain.routes_via(db, e1), e1)["groups"][xk]["exits"] == ["10.3.0.2"],
          "transit sends to the remaining exit")

    # --- an empty transit pool: the route is skipped, not blocking ------------
    node("e5", "10.1.0.5", pool_id=p1.id, sync_state="synced")  # «eu» keeps a server
    db.delete(db.get(Node, e1.id))
    db.commit()
    db.expire_all()
    ch = db.get(Route, ch.id)
    check(ch.chain_problem == "в пуле транзита «tr» нет серверов", ch.chain_problem)
    plan = pool_ops.gate_pool_plan(db, gp.id, gate=g1)
    check(key not in plan["groups"] and any("ch" in x for x in plan["skipped"]), "broken route skipped, not blocking")

    # --- an unrelated server: no relay/transit jobs ---------------------------
    calls.clear()
    lone = node("lone", "10.9.0.1")
    db.commit()
    c.post(f"/admin/nodes/{lone.id}/delete", follow_redirects=False)
    check(calls == [], f"nothing rebuilt for a server outside transit routes {calls}")

    # --- a transit pool in use can't be deleted --------------------------------
    c.post(f"/admin/transitpools/{tp.id}/delete", follow_redirects=False)
    db.expire_all()
    check(db.get(TransitPool, tp.id) is not None, "in use → kept")
    db.close()

# --- migration: an old chain (exit1 list in route_transits) → a transit pool ------
dbf = os.path.join(tmp, "panel.db")
con = sqlite3.connect(dbf)
pid = con.execute("SELECT pool_id FROM routes WHERE name = 'ch'").fetchone()[0]
con.execute("UPDATE routes SET transit_pool_id = NULL, chain = 1 WHERE name = 'ch'")
rid = con.execute("SELECT id FROM routes WHERE name = 'ch'").fetchone()[0]
con.execute("DELETE FROM transit_pools")
con.execute("UPDATE nodes SET transit_pool_id = NULL")
n1 = con.execute("SELECT id FROM nodes WHERE name = 't1'").fetchone()[0]
n2 = con.execute("SELECT id FROM nodes WHERE name = 'g1'").fetchone()[0]  # any node will do for the link
con.execute("INSERT INTO route_transits (route_id, node_id, priority) VALUES (?, ?, 20), (?, ?, 10)",
            (rid, n1, rid, n2))
con.commit()
con.close()
from app.db import init_db  # noqa: E402

init_db()
con = sqlite3.connect(dbf)
tpid, tpname = con.execute("SELECT id, name FROM transit_pools").fetchone()
check(tpname == "transit-ch", f"a transit pool per old chain ({tpname})")
check(con.execute("SELECT transit_pool_id FROM routes WHERE id = ?", (rid,)).fetchone()[0] == tpid, "route points at it")
members = con.execute("SELECT name FROM nodes WHERE transit_pool_id = ? ORDER BY transit_priority", (tpid,)).fetchall()
check([m[0] for m in members] == ["g1", "t1"], f"old exit1 order kept {members}")
check(con.execute("SELECT pool_id FROM routes WHERE id = ?", (rid,)).fetchone()[0] == pid, "server pool unchanged")
con.close()
init_db()  # again: nothing new
con = sqlite3.connect(dbf)
check(con.execute("SELECT count(*) FROM transit_pools").fetchone()[0] == 1, "migration runs once")
con.close()
print(f"OK: {ok} checks")
