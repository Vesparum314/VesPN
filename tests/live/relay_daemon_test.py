"""Gate side (debian:12, NET_ADMIN): daemon v1 compat, nft rules, HAProxy config,
and REAL SNI routing through the HAProxy config the daemon generates."""
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time

src = json.load(open("/t/daemon_src.json"))["src"]
mod = type(sys)("d")
exec(compile(src, "daemon", "exec"), mod.__dict__)
ok = True


def check(c, m):
    global ok
    print(("PASS " if c else "FAIL ") + m)
    ok &= bool(c)


os.makedirs("/etc/vespn-relay", exist_ok=True)
json.dump({"exits": ["10.0.0.1"], "tcp_ports": [17771], "udp_ports": [17772], "probe_port": 17771},
          open(mod.CONF, "w"))
c = mod.load()
check(c["version"] == 2 and {(d["proto"], d["port"], d["to_port"]) for d in c["dnat"]}
      == {("tcp", 17771, 17771), ("udp", 17772, 17772)}, "v1 members.json still understood")

plan = json.load(open("/t/plan.json"))
active = {"1": "127.0.0.1", "2": "127.0.0.1", "3": "10.0.2.1"}
nft = mod.build_nft(plan, active)
open("/tmp/r.nft", "w").write(nft)
r = subprocess.run(["nft", "-c", "-f", "/tmp/r.nft"], capture_output=True, text=True)
check(r.returncode == 0 and "udp dport 443 dnat to 10.0.2.1:17772" in nft,
      f"nft rules valid ({r.stderr.strip()[:80]})")
check("dnat" not in mod.build_nft(plan, {}), "no live member -> no DNAT rule (drop, not a dead server)")

for name in ("reality", "naive"):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + name,
                    "-keyout", f"/tmp/{name}.key", "-out", f"/tmp/{name}.crt", "-days", "1"],
                   capture_output=True)


def serve(name, port):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(f"/tmp/{name}.crt", f"/tmp/{name}.key")
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(5)
    while True:
        conn, _ = s.accept()
        try:
            t = ctx.wrap_socket(conn, server_side=True)
            t.sendall(name.encode())
            t.close()
        except Exception:
            pass


# Gate listens on 9443; Reality pool backend 127.0.0.1:17771, Naive pool 127.0.0.1:8443.
plan["sni"][0]["port"] = 9443
for b in plan["sni"][0]["backends"]:
    if b["group"] == "2":
        b["to_port"] = 8443
threading.Thread(target=serve, args=("reality", 17771), daemon=True).start()
threading.Thread(target=serve, args=("naive", 8443), daemon=True).start()
cfg = mod.build_haproxy(plan, active)
open("/tmp/h.cfg", "w").write(cfg)
r = subprocess.run(["haproxy", "-c", "-f", "/tmp/h.cfg"], capture_output=True, text=True)
check(r.returncode == 0, f"haproxy config valid ({(r.stdout + r.stderr).strip()[-120:]})")
hp = subprocess.Popen(["haproxy", "-f", "/tmp/h.cfg"])
time.sleep(1.5)


def hello(sni):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", 9443), timeout=5) as s:
        with ctx.wrap_socket(s, server_hostname=sni) as t:
            return t.recv(64).decode()


got = {sni: hello(sni) for sni in ("www.sony.co.uk", "nv.example.org", "unknown.example")}
check(got["www.sony.co.uk"] == "reality", f"SNI of Reality -> VLESS pool ({got['www.sony.co.uk']})")
check(got["nv.example.org"] == "naive", f"SNI of the Naive domain -> Naive pool ({got['nv.example.org']})")
check(got["unknown.example"] == "reality", f"unknown SNI -> default (Reality) backend ({got['unknown.example']})")
hp.terminate()
print("DAEMON", "PASS" if ok else "FAIL")
