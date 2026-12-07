"""build_plan: shared relay of a gate pool from its routes."""
from types import SimpleNamespace as NS

from app import relay
from app.models import Route, RouteProto

ok = True


def check(cond, msg):
    global ok
    print(("PASS " if cond else "FAIL ") + msg)
    ok &= bool(cond)


def node(ip, prio=100, i=0):
    return NS(public_host=ip, priority=prio, id=i, sync_state="synced")


def pool(pid, name, ips, vless=17771, awg=17772):
    return NS(id=pid, name=name, vless_port=vless, awg_port=awg,
              members=[node(ip, 10 * (k + 1), k) for k, ip in enumerate(ips)])


def route(name, proto, p, port=None, host=""):
    """proto '' = a route migrated from before per-protocol routes: VLESS + AWG,
    no own port."""
    r = Route(name=name)
    r.protos = [RouteProto(protocol=x, enabled=True, client_port=(port if proto else None), client_host=host)
                for x in (["vless", "awg"] if not proto else [proto])]
    r.pool = p  # transient, never flushed
    return r


def conflict(routes):
    try:
        relay.build_plan(routes)
        return ""
    except relay.RelayConflict as e:
        return str(e)


A = pool(1, "eu", ["10.0.0.1", "10.0.0.2"])
B = pool(2, "nv", ["10.0.1.1"])
C = pool(3, "aw", ["10.0.2.1"])
SNI = relay.reality_server_names()
check(SNI and "www.sony.co.uk" in SNI, f"reality SNIs from template ({len(SNI)})")

p = relay.build_plan([route("v", "vless", A)])
check(p["dnat"] == [{"proto": "tcp", "port": 17771, "group": "1", "to_port": 17771}] and not p["sni"],
      "single VLESS -> DNAT 17771")
check(p["groups"]["1"]["exits"] == ["10.0.0.1", "10.0.0.2"] and p["groups"]["1"]["probe_port"] == 17771,
      "group: exits in priority order, probe on VLESS port")

p = relay.build_plan([route("legacy", "", A)])
check({(d["proto"], d["port"]) for d in p["dnat"]} == {("tcp", 17771), ("udp", 17772)},
      "legacy route -> TCP+UDP as before")

p = relay.build_plan([route("v", "vless", A), route("a", "awg", A)])
check(len(p["groups"]) == 1 and len(p["dnat"]) == 2, "two protocols, one server pool -> one group, two DNAT")

p = relay.build_plan([route("v", "vless", A, 443), route("n", "naive", B, host="Nv.Example.org")])
check(not p["dnat"] and len(p["sni"]) == 1 and p["sni"][0]["port"] == 443, "VLESS+Naive on 443 -> SNI split")
bk = {b["group"]: b for b in p["sni"][0]["backends"]}
check(bk["1"]["to_port"] == 17771 and bk["2"]["names"] == ["nv.example.org"] and bk["2"]["to_port"] == 443,
      "SNI backends: Reality names -> eu:17771, naive domain -> nv:443")

p = relay.build_plan([route("v", "vless", A, 443), route("n", "naive", B, host="nv.example.org"),
                      route("a", "awg", C, 443)])
check(p["dnat"] == [{"proto": "udp", "port": 443, "group": "3", "to_port": 17772}] and len(p["sni"]) == 1,
      "AWG on UDP 443 next to TCP 443 SNI split")
check(p["groups"]["3"]["probe_port"] == 22, "AWG-only pool probes SSH")

e = conflict([route("v", "vless", A, 443), route("n", "naive", B)])
check("нет SNI" in e and "«n»" in e, f"Naive without domain on a shared port -> conflict: {e[:70]}")
e = conflict([route("v1", "vless", A, 443), route("v2", "vless", B, 443)])
check("один SNI" in e, f"two Reality pools, same SNIs, same port -> conflict: {e[:70]}")
e = conflict([route("a1", "awg", A, 51820), route("a2", "awg", C, 51820)])
check("UDP-порт 51820" in e, f"two AWG routes on one UDP port -> conflict: {e[:60]}")
check(conflict([route("a1", "awg", A, 51820), route("a2", "awg", C, 51821)]) == "",
      "two AWG routes, different ports -> ok")
check(conflict([route("v1", "vless", A, 443), route("v1b", "vless", A, 443)]) == "",
      "same target twice (same pool+port) -> dedup, ok")
e = conflict([route("v", "vless", pool(9, "empty", []))])
check("нет серверов" in e, "empty server pool -> conflict")
print("PLAN", "PASS" if ok else "FAIL")
raise SystemExit(0 if ok else 1)
