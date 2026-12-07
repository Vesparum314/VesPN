"""Generate a server awg0.conf (as provisioning does) and the client's config (as
the user gets it: vpn:// -> .conf) for AWG 3.1 and 2.0, for a live handshake test."""
import os
import re

from app import awg

for ver in ("3.1", "2"):
    out = f"/t/awg/v{ver.replace('.', '')}"
    os.makedirs(out, exist_ok=True)
    params = awg.gen_obfuscation_params(ver)
    spriv, spub = awg.gen_keypair()
    psk = awg.gen_psk()
    cpriv, cpub = awg.gen_keypair()
    server_conf = awg.render_server_conf(spriv, 51820, params)
    # the peer the panel would add live (AWGManager.upsert_peer); static here
    server_conf += f"\n[Peer]\nPublicKey = {cpub}\nPresharedKey = {psk}\nAllowedIPs = 10.8.1.2/32\n"
    server = awg.server_from_identity(spub, psk, 51820, params)
    doc = awg.build_amnezia_dict(server, cpriv, cpub, "10.8.1.2", "awgsrv", "test")
    client_conf = awg.client_conf_from_vpn(awg.encode_vpn(doc))
    # test-only tweaks: no DNS (resolvconf), tunnel only the AWG subnet
    client_conf = re.sub(r"^DNS = .*\n", "", client_conf, flags=re.M)
    client_conf = client_conf.replace("AllowedIPs = 0.0.0.0/0, ::/0", "AllowedIPs = 10.8.1.0/24")
    open(f"{out}/awg0.conf", "w").write(server_conf)
    open(f"{out}/awgc.conf", "w").write(client_conf)
    print(f"--- {ver}: server params:", ", ".join(k for k in awg.PARAM_ORDER if params.get(k)))
print("generated")
