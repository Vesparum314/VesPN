"""Export a 3-protocol plan + the daemon source for the gate-side test."""
import json
from types import SimpleNamespace as NS

from app import relay
from app.models import Route, RouteProto


def node(ip, i):
    return NS(public_host=ip, priority=i, id=i, sync_state="synced")


def pool(pid, name, ips):
    return NS(id=pid, name=name, vless_port=17771, awg_port=17772,
              members=[node(ip, k) for k, ip in enumerate(ips)])


def route(n, p, pl, port=None, host=""):
    r = Route(name=n)
    r.protos = [RouteProto(protocol=p, enabled=True, client_port=port, client_host=host)]
    r.pool = pl
    return r


plan = relay.build_plan([
    route("v", "vless", pool(1, "eu", ["10.0.0.1"]), 443),
    route("n", "naive", pool(2, "nv", ["10.0.1.1"]), host="nv.example.org"),
    route("a", "awg", pool(3, "aw", ["10.0.2.1"]), 443),
])
json.dump(plan, open("/t/plan.json", "w"))
json.dump({"src": relay.RELAY_DAEMON}, open("/t/daemon_src.json", "w"))
print("plan + daemon exported:", relay.plan_summary(plan))
