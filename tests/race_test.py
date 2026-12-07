"""Race test for pool.issue_for_device: two parallel issuers, node calls mocked."""
import os, threading, time, sys
os.environ.setdefault("PANEL_SECRET_KEY", "x" * 48)
os.environ["DATABASE_URL"] = "sqlite:////tmp/race.db"
if os.path.exists("/tmp/race.db"):
    os.remove("/tmp/race.db")

from app import db as dbm, models as M, pool
from app.db import SessionLocal
dbm.init_db()

calls = {"add": 0, "awg_push": 0}
def fake_add(node, email, cid, sub, flow=""):
    calls["add"] += 1
    time.sleep(0.5)  # widen the race window
    time.sleep(0.5)  # widen the race window
    return None

pool._vless_add = fake_add

s = SessionLocal()
u = M.User(username="t", password_hash="x", role=M.ROLE_ADMIN)
p = M.ExitPool(name="p")
s.add_all([u, p]); s.commit()
p.awg_public, p.awg_params_json = "A" * 43 + "=", "{}"
gate = M.Node(name="g", public_host="g.example", ssh_host="1.1.1.1", role=M.ROLE_GATE)
ex = M.Node(name="e", public_host="2.2.2.2", ssh_host="2.2.2.2", role=M.ROLE_EXIT,
            pool_id=p.id, xui_path="x", xui_token_enc=None)
s.add_all([gate, ex]); s.commit()
ex.xui_token = "tok" if hasattr(type(ex), "xui_token") else None
gp = M.GatePool(name="gp"); s.add(gp); s.commit(); gate.gate_pool_id = gp.id
r = M.Route(name="r", pool_id=p.id, gate_pool_id=gp.id)
s.add(r); s.commit()
s.add_all([M.RouteProto(route_id=r.id, protocol=x, enabled=True) for x in ("vless", "awg")]); s.commit()
dv = M.Device(user_id=u.id, name="phone", protocol=M.PROTO_VLESS, route_id=r.id)
da = M.Device(user_id=u.id, name="tab", protocol=M.PROTO_AWG, route_id=r.id)
s.add_all([dv, da]); s.commit()
ids = (dv.id, da.id)
s.close()

def run(dev_id, out):
    ss = SessionLocal()
    try:
        d = ss.get(M.Device, dev_id)
        c = pool.issue_for_device(ss, d)
        out.append(("ok", c.uuid or c.identifier))
    except Exception as e:
        out.append(("err", repr(e)))
    finally:
        ss.close()

# --- AWG: mock the peer push
class FakeMgr:
    def __init__(self, n): pass
    def discover_container(self): pass
    def upsert_peer(self, *a, **k):
        calls["awg_push"] += 1; time.sleep(0.5)
from contextlib import contextmanager
@contextmanager
def fake_connect(node, allow_direct=False):
    yield object()
pool.AWGManager = FakeMgr
pool.connect = fake_connect

ok = True
for label, dev_id in (("VLESS", ids[0]), ("AWG", ids[1])):
    out = []
    ts = [threading.Thread(target=run, args=(dev_id, out)) for _ in range(2)]
    [t.start() for t in ts]; [t.join() for t in ts]
    ss = SessionLocal()
    rows = ss.query(M.IssuedConfig).filter_by(device_id=dev_id).all()
    ids_seen = {v for st, v in out if st == "ok"}
    print(label, "results:", out)
    print(label, "rows:", len(rows), "distinct identities:", len(ids_seen), "payload set:", bool(rows and rows[0].payload))
    ok &= all(st == "ok" for st, _ in out) and len(rows) == 1 and len(ids_seen) == 1 and bool(rows[0].payload)
    ss.close()

# early return: third call must not touch nodes
before = dict(calls)
out = []; run(ids[0], out)
print("repeat VLESS:", out, "node calls delta:", calls["add"] - before["add"])
ok &= calls["add"] == before["add"]
print("calls:", calls)
print("PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
