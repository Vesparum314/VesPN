"""Speed monitoring (app/speed.py): parsing, judging, the on/off switch with the
service account, real probes through a VLESS Reality server (xray, TCP+Vision and
XHTTP) and a NaiveProxy-style HTTPS proxy, a full cycle that catches a slowdown,
and the «Скорость» page.

Run: tests/run.sh speed — on a docker network with a low MTU (run.sh sets it up),
through which Reality reaches its masquerade site."""
import base64
import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import requests

ok = True


def check(cond, msg):
    global ok
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    ok &= bool(cond)


from app import db as dbm, models as M  # noqa: E402

dbm.init_db()
from app import naive, pool as P, speed  # noqa: E402
from app.main import app  # noqa: E402

now = lambda: datetime.now(timezone.utc)  # noqa: E731

# ---------------------------------------------------------------- 1. parsing
SS = """0      0      10.0.0.5:443       198.51.100.7:51234
\t cubic wscale:7,7 rto:240 rtt:40.5/10 ato:40 mss:1400 cwnd:10 segs_out:1000 segs_in:900 retrans:0/50
0      0      10.0.0.5:443       198.51.100.8:51235
\t cubic rtt:60.1/5 segs_out:1000 retrans:0/10
0      0      10.0.0.5:40000     203.0.113.21:17771
\t cubic rtt:12.0/1 segs_out:500 retrans:0/1
0      0      10.0.0.5:22        192.0.2.1:60000
\t cubic rtt:5/1 segs_out:9999 retrans:0/999
0      0      10.0.0.5:41000     104.16.0.1:80
\t cubic rtt:3/1 segs_out:100
"""
peers = speed.parse_ss(SS.splitlines(), {443}, {"203.0.113.21": 7})
check(peers.get("cli", {}).get("n") == 2 and peers["cli"]["retr"] == 3.0, f"ss: clients grouped, retrans share 60/2000 = 3% ({peers.get('cli')})")
check(abs(peers["cli"]["rtt"] - 50.3) < 0.01, "ss: client RTT is the median")
check(peers.get("7", {}).get("n") == 1 and peers["7"]["retr"] == 0.2, "ss: a fleet server is its own group")
check("net" in peers and peers["net"]["retr"] == 0, "ss: own connections out → «net»")
check(all(g["n"] < 5 for g in peers.values()) and not any(g.get("retr") == 999 for g in peers.values()), "ss: management SSH ignored")

out1 = """cpu  1000 0 500 8000 100 0 0 100 0 0
0.50 0.40 0.30 1/100 1234
NCPU 2
NET 1000000 5000 0 0 0 0 0 0 2000000 6000 0 0 0 0 0 0
CT 100 1000
LISTEN
0.0.0.0:443
SS
ENDSS
"""
v1 = speed.parse_vitals(out1, None, {})
time.sleep(0.01)
out2 = out1.replace("cpu  1000 0 500 8000 100 0 0 100", "cpu  1400 0 600 8200 100 0 0 400") \
           .replace("NET 1000000 5000 0 0 0 0 0 0 2000000 6000 0 0", "NET 1000000 5000 3 7 0 0 0 0 2000000 6000 1 2")
prev = dict(v1["raw"])
prev["t"] -= 10
prev["net"] = [1000000 - 12_500_000, 2000000 - 2_500_000, 0, 0]
v2 = speed.parse_vitals(out2 + "TCP 7 35\nTCP 8 -\nDIRECT 25000000 0.2 2.2\n", prev, {})
check(v1.get("steal") is None and v1.get("load1") == 0.5 and v1.get("conntrack_pct") == 10.0, "vitals: first sample — load, conntrack, no deltas yet")
check(v2.get("steal") == 30.0 and v2.get("cpu") == 50.0, f"vitals: steal 300/1000 = 30%, busy 50% ({v2.get('steal')}, {v2.get('cpu')})")
check(abs(v2.get("rx_mbps", 0) - 10.0) < 0.2 and abs(v2.get("tx_mbps", 0) - 2.0) < 0.1, f"vitals: link usage from counters ({v2.get('rx_mbps')}, {v2.get('tx_mbps')})")
check(v2.get("errors") == 4 and v2.get("drops") == 9, "vitals: interface errors/drops since the last sample")
check(v2.get("extra", {}).get("tcp") == {"7": 35, "8": None}, "vitals: gate → exit TCP connect times, failure is null")
check(v2.get("extra", {}).get("direct") == 100.0, "vitals: exit's own download speed")

# ---------------------------------------------------------------- 2. the source
RATE = {"bps": 0}  # 0 = full speed


class Src(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        q = parse_qs(urlparse(self.path).query)
        n = int(q.get("bytes", ["0"])[0])
        self.send_response(200)
        self.send_header("Content-Length", str(n))
        self.end_headers()
        chunk = b"\0" * 65536
        sent, t0 = 0, time.monotonic()
        try:
            while sent < n:
                k = min(len(chunk), n - sent)
                self.wfile.write(chunk[:k])
                sent += k
                if RATE["bps"]:
                    ahead = sent / RATE["bps"] - (time.monotonic() - t0)
                    if ahead > 0:
                        time.sleep(ahead)
        except (BrokenPipeError, ConnectionResetError):
            pass


src = ThreadingHTTPServer(("127.0.0.1", 0), Src)
threading.Thread(target=src.serve_forever, daemon=True).start()
speed.SOURCE_HOST, speed.SOURCE_PORT = "127.0.0.1", src.server_address[1]
speed.HEAVY_CAP = 8_000_000
speed.HEAVY_SEC = 2.0
speed.HEAVY_RAMP = 0.3

r = speed._probe_direct()
check(r["ok"] and r["bytes"] > 0 and r["mbps"] > 50, f"direct heavy probe against the local source ({r['mbps']} Mbit/s)")
RATE["bps"] = 1_000_000
r = speed._probe_direct()
check(r["ok"] and 5 < r["mbps"] < 12, f"heavy probe sees a throttled source (~8 Mbit/s → {r['mbps']})")
check(r["bytes"] < 4_000_000, "heavy probe stops by time, not by size, on a slow link")
RATE["bps"] = 0

# ---------------------------------------------------------------- 3. fleet in the DB
db = dbm.SessionLocal()
pool = P.create_pool(db, "sp-pool")
pool.vless_transport = M.VLESS_TCP
gp = M.GatePool(name="sp-gates")
db.add(gp)
db.flush()
gate = M.Node(name="sp-gate", public_host="127.0.0.1", ssh_host="127.0.0.1", role=M.ROLE_GATE, gate_pool_id=gp.id)
exit_ = M.Node(name="sp-exit", public_host="127.0.0.2", ssh_host="127.0.0.2", role=M.ROLE_EXIT, pool_id=pool.id)
db.add_all([gate, exit_])
route = M.Route(name="sp-route", pool_id=pool.id, gate_pool_id=gp.id)
db.add(route)
db.flush()
VPORT, NPORT = 24443, 24444
db.add(M.RouteProto(route_id=route.id, protocol=M.PROTO_VLESS, client_port=VPORT))
db.add(M.RouteProto(route_id=route.id, protocol=M.PROTO_NAIVE, client_port=NPORT, client_host="n.test"))
db.commit()
M.Route.block_reason = property(lambda self: "")  # no real servers behind this route

check([(r.name, p, e.name) for r, p, e in speed.targets(db)] == [("sp-route", "vless", "sp-gate"), ("sp-route", "naive", "sp-gate")],
      "targets: route × protocol × entry point")

# ---------------------------------------------------------------- 4. the switch
reconciled = []
P.reconcile_pool = lambda d, p: reconciled.append(p.name) or []
check(speed.vless_probe_config(db, pool) is None and speed.naive_probe_user(db, pool) is None, "off: no service account")
check(speed.run_cycle(db, True) == {"skipped": "off"} and db.query(M.ProbeSample).count() == 0, "off: a cycle sends no traffic at all")

BASE = "http://127.0.0.1:8766"
import uvicorn  # noqa: E402

threading.Thread(target=uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8766, log_level="warning")).run,
                 daemon=True).start()
for _ in range(100):
    try:
        requests.get(BASE + "/healthz", timeout=1)
        break
    except Exception:
        time.sleep(0.1)
adm = requests.Session()
adm.post(BASE + "/login", data={"username": "admin", "password": os.environ["ADMIN_PASSWORD"]})
page = adm.get(BASE + "/admin/speed").text
check("Включить замеры" in page and "выключены" in page, "page: off by default, «Включить замеры»")
check('href="/admin/speed"' in page, "nav has «Скорость»")
r = adm.post(BASE + "/admin/speed/settings", data={"enabled": "1", "heavy_minutes": "120"})
check("Замеры включены" in r.text, "switched on from the page")
for _ in range(50):
    db.expire_all()
    if (speed.probe_account(db, pool) or {}).get("ready"):
        break
    time.sleep(0.1)
acct = speed.probe_account(db, pool)
check(reconciled == ["sp-pool"] and acct and acct["ready"], "on: account created, pool synced, ready")
check(speed.config(db) == {"enabled": True, "heavy_minutes": 120, "alerts": False}, "heavy period saved, alerts off by default")
pc = speed.vless_probe_config(db, pool)
check(pc is not None and pc.identifier == f"probe-{pool.id}" and pc.uuid == acct["uuid"], "on: VLESS service client for reconcile")
check((acct["user"], acct["password"]) in naive.pool_users(db, pool), "on: NaiveProxy service user is in the Caddyfile users")
cli = requests.Session()
adm.post(BASE + "/admin/users", data={"username": "spc", "role": "client"})
cli.post(BASE + "/login", data={"username": "spc", "password": "change-me-123"})
check(cli.get(BASE + "/admin/speed", allow_redirects=False).status_code == 303, "a client can't open the page")
check(cli.post(BASE + "/admin/speed/settings", data={"enabled": "0"}, allow_redirects=False).status_code == 303
      and speed.enabled(db), "…nor switch it")

# ---------------------------------------------------------------- 5. VLESS through a real Reality server
tmpd = tempfile.mkdtemp()


def xray_server(transport):
    user = {"id": acct["uuid"]}
    stream = {"network": "tcp", "security": "reality",
              "realitySettings": {"dest": pool.reality_dest, "serverNames": pool.reality_names,
                                  "privateKey": pool.reality_private, "shortIds": pool.short_ids}}
    if transport == "xhttp":
        stream["network"] = "xhttp"
        stream["xhttpSettings"] = {"path": pool.xhttp_path, "mode": "auto"}
    else:
        user["flow"] = "xtls-rprx-vision"
    conf = {"log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": VPORT, "protocol": "vless",
                          "settings": {"clients": [user], "decryption": "none"}, "streamSettings": stream}],
            "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]}  # the test source is on 127.0.0.1
    path = os.path.join(tmpd, f"srv-{transport}.json")
    json.dump(conf, open(path, "w"))
    pr = subprocess.Popen(["xray", "run", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", VPORT), timeout=0.2).close()
            return pr
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("xray server did not start: " + pr.stderr.read().decode()[-300:])


for transport in ("tcp", "xhttp"):
    pool.vless_transport = M.VLESS_TCP if transport == "tcp" else M.VLESS_XHTTP
    db.commit()
    srv = xray_server(transport)
    try:
        lr = speed._probe_route(db, route, M.PROTO_VLESS, gate, False)
        check(lr["ok"] and lr["bytes"] == speed.LIGHT_BYTES, f"VLESS {transport}: light probe through Reality ({lr.get('ttfb_ms')} ms TTFB)")
        hr = speed._probe_route(db, route, M.PROTO_VLESS, gate, True)
        check(hr["ok"] and hr["mbps"] > 20, f"VLESS {transport}: heavy probe ({hr['mbps']} Mbit/s)")
    except Exception as e:
        check(False, f"VLESS {transport}: probe raised {e}")
    finally:
        srv.terminate()
        srv.wait()

pool.vless_transport = M.VLESS_TCP
db.commit()
bad = dict(acct, uuid="00000000-0000-4000-8000-000000000000")
speed._save_account(db, pool, bad)
db.commit()
srv = xray_server("tcp")
row = speed._record(db, M.PROBE_LIGHT, lambda: speed._probe_route(db, route, M.PROTO_VLESS, gate, False), route, "vless", gate)
check(not row.ok and row.error, f"VLESS: an unknown client fails and is recorded as a failure ({row.error[:60]})")
speed._save_account(db, pool, acct)
db.commit()

# ---------------------------------------------------------------- 6. NaiveProxy-style proxy
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "n.test")])
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now() - timedelta(days=1)).not_valid_after(now() + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("n.test")]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256()))
cpem, kpem = os.path.join(tmpd, "n.crt"), os.path.join(tmpd, "n.key")
open(cpem, "wb").write(cert.public_bytes(serialization.Encoding.PEM))
open(kpem, "wb").write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
os.environ["SSL_CERT_FILE"] = cpem
seen_sni = []


def pump(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def naive_proxy():
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(cpem, kpem)
    sctx.sni_callback = lambda s, n, c: seen_sni.append(n)
    ls = socket.socket()
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", NPORT))
    ls.listen(8)
    want = "Basic " + base64.b64encode(f"{acct['user']}:{acct['password']}".encode()).decode()

    def handle(c):
        try:
            t = sctx.wrap_socket(c, server_side=True)
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += t.recv(4096)
            head = buf.decode().split("\r\n")
            target = head[0].split()[1]
            auth = next((h.split(":", 1)[1].strip() for h in head if h.lower().startswith("proxy-authorization:")), "")
            if auth != want:
                t.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                t.close()
                return
            h, p = target.rsplit(":", 1)
            up = socket.create_connection((h, int(p)))
            t.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
            threading.Thread(target=pump, args=(up, t), daemon=True).start()
            pump(t, up)
        except Exception:
            pass

    def loop():
        while True:
            c, _ = ls.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


naive_proxy()
lr = speed._probe_route(db, route, M.PROTO_NAIVE, gate, False)
check(lr["ok"] and lr["bytes"] == speed.LIGHT_BYTES, "Naive: light probe through the HTTPS proxy")
check(seen_sni and seen_sni[-1] == "n.test", "Naive: the route's name is the SNI (the gate routes by it)")
hr = speed._probe_route(db, route, M.PROTO_NAIVE, gate, True)
check(hr["ok"] and hr["mbps"] > 20, f"Naive: heavy probe ({hr['mbps']} Mbit/s)")
speed._save_account(db, pool, dict(acct, password="wrong"))
db.commit()
try:
    speed._probe_route(db, route, M.PROTO_NAIVE, gate, False)
    check(False, "Naive: a wrong password must fail")
except Exception as e:
    check("407" in str(e), f"Naive: a wrong password is a failure ({e})")
speed._save_account(db, pool, acct)
db.commit()

# ---------------------------------------------------------------- 7. full cycles: vitals, norm, a slowdown
ran = []


class LocalNode:
    """SSH stand-in: runs the vitals/snapshot scripts in this container."""

    def __init__(self, node):
        self.node = node

    def run(self, cmd, timeout=60):
        ran.append(self.node.name)
        p = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr


from contextlib import contextmanager  # noqa: E402
from app import nodes as NO  # noqa: E402


@contextmanager
def fake_connect(node, allow_direct=False):
    yield LocalNode(node)


NO.connect = fake_connect
speed.TRIGGER_GAP = 0
for i in range(6):
    res = speed.run_cycle(db, heavy_due=True)
check(res["light"] == 2 and res["heavy"] == 2 and res["incidents"] == 0, f"normal cycle: 2 light + 2 heavy, no incidents ({res})")
check(set(ran) == {"sp-gate", "sp-exit"}, "vitals taken on the gate and the exit")
last = db.query(M.NodeSample).filter_by(node_id=gate.id).order_by(M.NodeSample.id.desc()).first()
check(last.ok and last.cpu is not None and last.load1 is not None, f"vitals: real /proc parsed over the «SSH» (cpu {last.cpu}%)")
check(last.extra.get("tcp", {}).get(str(exit_.id), "?") is None, "gate: TCP to an unreachable exit recorded as failed")
ctl = db.query(M.ProbeSample).filter_by(kind=M.PROBE_CONTROL).count()
check(ctl == 6, "each heavy round has a Hub-direct control probe")
norm = speed.heavy_norm(db, route, M.PROTO_VLESS, gate)
check(norm and norm > 20, f"a norm forms after 5+ heavy probes ({norm:.0f} Mbit/s)")

res = speed.run_cycle(db, heavy_due=False)
check(res["heavy"] == 0 and res["incidents"] == 0, "between heavy rounds, a good light probe triggers nothing")

RATE["bps"] = 150_000  # ~1.2 Mbit/s: a slow route
before = db.query(M.ProbeSample).count()
res = speed.run_cycle(db, heavy_due=False)
check(res["heavy"] == 2, f"a slow light probe triggers a heavy one at once ({res})")
check(res["incidents"] == 2, "…which is far below the norm → incidents")
inc = db.query(M.ProbeIncident).order_by(M.ProbeIncident.id).all()
check(inc and "Мбит/с при обычных" in inc[0].reason, f"incident reason: {inc[0].reason if inc else ''}")
check(inc and "===== sp-gate" in inc[0].snapshot and "===== sp-exit" in inc[0].snapshot and "--- top" in inc[0].snapshot,
      "incident snapshot taken on the gate and the exit")
res = speed.run_cycle(db, heavy_due=False)
check(res["incidents"] == 2 and db.query(M.ProbeIncident).count() == 2, "no duplicate incident within the gap")
RATE["bps"] = 0

# hints from vitals
vit = {exit_.id: M.NodeSample(node_id=exit_.id, ok=True, steal=42.0, cpu=30.0,
                              peers_json=json.dumps({"net": {"n": 10, "rtt": 30, "retr": 6.5}}),
                              extra_json="{}"),
       gate.id: M.NodeSample(node_id=gate.id, ok=True, steal=1.0,
                             peers_json=json.dumps({str(exit_.id): {"n": 4, "rtt": 50, "retr": 9.0}}),
                             extra_json=json.dumps({"tcp": {str(exit_.id): 450}}))}
hs = speed.hints(db, route, M.PROTO_VLESS, gate, vit, None, ["NaiveProxy"])
txt = "\n".join(hs)
check("steal 42" in txt and "соседи" in txt, "hint: steal → neighbours at the hoster")
check("в интернет" in txt and "канале выхода" in txt, "hint: exit's own retransmits → its uplink")
check("sp-gate → sp-exit: 9" in txt, "hint: gate→exit retransmits → the link between them")
check("подключение 450 мс" in txt, "hint: slow gate→exit TCP connect")
check("фильтрацию протокола" in txt, "hint: other protocol fine on the same entry → protocol filtering")

# ---------------------------------------------------------------- 8. page, off again
page = adm.get(BASE + "/admin/speed").text
check("sp-route" in page and "<polyline" in page, "page: route rows with charts")
check("Провалы" in page and "при обычных" in page and "===== sp-gate" in page, "page: incidents with the snapshot")
check("sp-exit" in page and "Steal" in page, "page: servers with vitals")
check("Выключить замеры" in page and "ГБ" in page, "page: on, shows the daily test traffic")
reconciled.clear()
r = adm.post(BASE + "/admin/speed/settings", data={"enabled": "0", "heavy_minutes": "120"})
check("Замеры выключены" in r.text, "switched off from the page")
time.sleep(0.5)
db.expire_all()
check(reconciled == ["sp-pool"], "off: the pool is synced again (the account leaves the servers)")
check(speed.vless_probe_config(db, pool) is None and (acct["user"], acct["password"]) not in naive.pool_users(db, pool),
      "off: neither VLESS nor NaiveProxy keep the service account")
n0 = db.query(M.ProbeSample).count()
check(speed.run_cycle(db, True) == {"skipped": "off"} and db.query(M.ProbeSample).count() == n0, "off: no more probes")
check("Включить замеры" in adm.get(BASE + "/admin/speed").text, "page shows the data, switched off")

srv.terminate()
print("SPEED_TEST", "PASS" if ok else "FAIL")
raise SystemExit(0 if ok else 1)
