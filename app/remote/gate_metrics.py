"""Gate metrics for the journal (app/journal.py): interface counters of the default
route and the distinct client source IPs in conntrack towards the relay ports.
Piped to the gate's python3 each cycle; stdlib only. Prints one JSON line."""
import json, subprocess
out = {"rx": None, "tx": None, "clients": None}
try:
    r = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True).stdout.split()
    ifc = r[r.index("dev") + 1]
    out["rx"] = int(open("/sys/class/net/%s/statistics/rx_bytes" % ifc).read())
    out["tx"] = int(open("/sys/class/net/%s/statistics/tx_bytes" % ifc).read())
except Exception:
    pass
try:
    cfg = json.load(open("/etc/vespn-relay/members.json"))
    if cfg.get("version") == 2:
        ports = {int(d["port"]) for d in cfg.get("dnat", [])} | {int(s["port"]) for s in cfg.get("sni", [])}
    else:
        ports = {int(p) for p in cfg.get("tcp_ports", []) + cfg.get("udp_ports", [])}
    ct = subprocess.run(["conntrack", "-L"], capture_output=True, text=True)
    if ct.returncode == 0:
        srcs = set()
        for line in ct.stdout.splitlines():
            src = dport = None
            for f in line.split():
                if src is None and f.startswith("src="):
                    src = f[4:]
                elif dport is None and f.startswith("dport="):
                    dport = int(f[6:])
            if src and dport in ports:
                srcs.add(src)
        out["clients"] = len(srcs)
except Exception:
    pass
print(json.dumps(out))
