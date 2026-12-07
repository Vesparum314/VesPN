"""Gate journal: run_cycle with the network replaced, report maths, DNS hysteresis,
and the journal page with real samples."""
import os
import sys
import threading
import time

os.environ.setdefault("PANEL_SECRET_KEY", "x" * 48)
os.environ["DATABASE_URL"] = "sqlite:////tmp/journal.db"
import requests  # noqa: E402

from app import db as dbm, dns, journal, models as M, tgbot  # noqa: E402
from app.security import hash_password  # noqa: E402

dbm.init_db()
ok = True


def check(c, m):
    global ok
    print(("PASS " if c else "FAIL ") + m, flush=True)
    ok &= bool(c)


s = dbm.SessionLocal()
s.add(M.User(username="admin", password_hash=hash_password("Adm1nPass9"), role=M.ROLE_ADMIN))
gp = M.GatePool(name="ru")
s.add(gp)
s.commit()
g1 = M.Node(name="g1", public_host="198.51.100.1", ssh_host="198.51.100.1", role="gate", gate_pool_id=gp.id)
g2 = M.Node(name="g2", public_host="198.51.100.2", ssh_host="198.51.100.2", role="gate", gate_pool_id=gp.id)
s.add_all([g1, g2])
s.commit()

# scripted world: g2 goes dark from the Hub (still visible abroad) at cycle 3
cycle = {"n": 0}
counters = {"g1": [1000, 5000, 9000, 200, 700], "g2": [0, 100, 300, 300, 300]}
journal._tcp_from_hub = lambda host, port, timeout=4.0: not (host == "198.51.100.2" and cycle["n"] >= 2)
journal._gate_metrics = lambda g: {"rx": counters[g.name][cycle["n"]], "tx": 0, "clients": 3 + cycle["n"]}
journal._probe_from_abroad = lambda db, gates: ("exit-x", {g.id: True for g in gates})
calls = []
dns.sync_routes = lambda db, live: calls.append(sorted(live))
for i in range(5):
    cycle["n"] = i
    journal.run_cycle(s)
g1, g2 = s.get(M.Node, g1.id), s.get(M.Node, g2.id)
check(s.query(M.GateSample).count() == 10, "one sample per gate per cycle")
r1 = journal.gate_report(s, g1)
check(r1["traffic"] == "8.3 КБ", f"traffic sums positive deltas, skips the counter reset (got {r1['traffic']})")
check(r1["clients_max"] == 7 and r1["first_hub_down"] is None, "g1: clients max, never down")
r2 = journal.gate_report(s, g2)
check(r2["first_hub_down"] is not None and r2["first_abroad_down"] is None,
      "g2: first down from the Hub recorded; still reachable abroad")
flips = [(f.kind, f.up) for f in r2["flips"]]
check(("hub", False) in flips and ("hub", True) in flips, f"g2 flips recorded ({flips})")
check(calls[1] == sorted([g1.id, g2.id]) and calls[2] == sorted([g1.id, g2.id]) and calls[3] == [g1.id],
      f"DNS hysteresis: g2 leaves after 2 failed probes ({calls})")

tgbot.start_bot = lambda: None
from app.main import app  # noqa: E402
import uvicorn  # noqa: E402

srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8031, log_level="warning"))
threading.Thread(target=srv.run, daemon=True).start()
time.sleep(1.5)
b = requests.Session()
b.post("http://127.0.0.1:8031/login", data={"username": "admin", "password": "Adm1nPass9"})
p = b.get("http://127.0.0.1:8031/admin/journal")
check(p.status_code == 200 and "НЕДОСТУПЕН" in p.text and "8.3 КБ" in p.text and "exit-x" in p.text,
      "journal page shows state, traffic and vantage")
srv.should_exit = True
print("JOURNAL", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
