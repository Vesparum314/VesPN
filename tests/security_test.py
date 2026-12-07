"""Security hardening checks (19.11): no API docs, bare error responses, session
revocation on password change, SSH host-key pinning (trust on first use).

Run: tests/run.sh security
Needs ADMIN_PASSWORD, DATABASE_URL and KNOWN_HOSTS_FILE in the environment."""
import os
import socket
import threading

import paramiko

ok = True


def check(cond, msg):
    global ok
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    ok &= bool(cond)


# ------------------------------------------------------------- HTTP side
import time  # noqa: E402

import requests  # noqa: E402
import uvicorn  # noqa: E402

from app.main import app  # noqa: E402

ADMIN_PW = os.environ["ADMIN_PASSWORD"]
BASE = "http://127.0.0.1:8765"
_server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8765, log_level="warning"))
threading.Thread(target=_server.run, daemon=True).start()
for _ in range(100):
    try:
        requests.get(BASE + "/healthz", timeout=1)
        break
    except Exception:
        time.sleep(0.1)


class Client(requests.Session):
    def __init__(self, cookies=None):
        super().__init__()
        if cookies:
            self.cookies.update(cookies)

    def request(self, method, url, follow_redirects=True, **kw):
        kw["allow_redirects"] = follow_redirects and kw.get("allow_redirects", True)
        return super().request(method, BASE + url, **kw)

    def __enter__(self):
        return self


a, b = Client(), Client()
if True:
    for path in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
        r = a.get(path)
        check(r.status_code == 404 and r.content == b"", f"{path} → bare 404")
    r = a.get("/no-such-page")
    check(r.status_code == 404 and r.content == b"", "unknown path → bare 404 (no JSON)")
    r = a.post("/login", data={"username": "x"})
    check(r.status_code == 400 and r.content == b"", "form with a missing field → bare 400, no field list")
    r = a.head("/login")
    check(r.status_code == 405 and b"detail" not in r.content, "wrong method → bare 405")

    def login(c, pw):
        return c.post("/login", data={"username": "admin", "password": pw}, follow_redirects=False)

    login(a, ADMIN_PW)
    login(b, ADMIN_PW)
    check(a.get("/", follow_redirects=False).status_code == 200, "session A signed in")
    check(b.get("/", follow_redirects=False).status_code == 200, "session B signed in")
    stolen = b.cookies.get_dict()  # what a cookie thief would hold

    new_pw = "Rotated9pass"
    r = a.post("/change-password", data={"new_password": new_pw, "confirm": new_pw}, follow_redirects=False)
    check(r.status_code == 303 and r.headers["location"] == "/", "password changed in session A")
    check(a.get("/", follow_redirects=False).status_code == 200, "session A stays signed in")
    r = b.get("/", follow_redirects=False)
    check(r.status_code == 303 and r.headers["location"] == "/login", "session B signed out by the change")
    r = b.get("/admin/park", follow_redirects=False)
    check(r.status_code == 303, "old cookie can't open the admin area")

    with Client(stolen) as c:
        check(c.get("/", follow_redirects=False).status_code == 303, "a copied old cookie is dead")
    check(login(b, ADMIN_PW).headers["location"] == "/login", "old password no longer works")
    login(b, new_pw)
    check(b.get("/", follow_redirects=False).status_code == 200, "new password signs in")
    page = a.get("/admin/park").text
    check("vespn." not in page and "vespn-theme" not in page, "no product-named storage keys in pages")


# ------------------------------------------------------------- SSH side
from app import node_ssh as NS  # noqa: E402

KH = os.environ["KNOWN_HOSTS_FILE"]


class _Srv(paramiko.ServerInterface):
    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if password == "pw" else paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, channel, command):
        def reply():  # after paramiko has acknowledged the exec request
            time.sleep(0.05)
            channel.send(b"ok\n")
            channel.send_exit_status(0)
            channel.close()
        threading.Thread(target=reply, daemon=True).start()
        return True


seen_passwords = []


class _Spy(_Srv):
    def check_auth_password(self, username, password):
        seen_passwords.append(password)
        return super().check_auth_password(username, password)


class FakeServer:
    """A tiny SSH server on 127.0.0.1 with the given host key."""

    def __init__(self, key, spy=False):
        self.key, self.spy = key, spy
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            t = paramiko.Transport(conn)  # key/spy read per connection: tests swap them
            t.add_server_key(self.key)
            try:
                t.start_server(server=_Spy() if self.spy else _Srv())
            except Exception:
                continue


def creds(port):
    return NS.NodeCredentials(host="127.0.0.1", port=port, password="pw")


def run_once(port):
    n = NS.SSHNode(creds(port)).connect(timeout=10)
    try:
        return n.run("echo ok")[1].strip()
    finally:
        n.close()


rsa_a = paramiko.RSAKey.generate(2048)
rsa_b = paramiko.RSAKey.generate(2048)
ecdsa = paramiko.ECDSAKey.generate()

srv = FakeServer(rsa_a)
port = srv.port
check(not os.path.exists(KH), "no known_hosts before the first connection")
check(run_once(port) == "ok", "first connection: accepted (trust on first use)")
check(os.path.exists(KH) and f"[127.0.0.1]:{port}" in open(KH).read(), "host key recorded in known_hosts")
check(run_once(port) == "ok", "same key: accepted")


def refused(port, jump=None):
    try:
        NS.SSHNode(creds(port), jump=creds(jump) if jump else None).connect(timeout=10)
        return None
    except NS.HostKeyChanged as e:
        return str(e)


# the same address now answers with another key (reinstalled OS, or someone in the middle)
srv.key, srv.spy = rsa_b, True
seen_passwords.clear()
err = refused(port)
check(err is not None and "Сбросить ключ SSH" in err, "another key of the same type: refused with a hint")
check(seen_passwords == [], "…and the password was never sent")

srv.key = ecdsa
check(refused(port) is not None, "a key of another type: refused too")
check(seen_passwords == [], "…password not sent")

check(NS.forget_host_key("127.0.0.1", port) is True, "forget: the record is dropped")
check(NS.forget_host_key("127.0.0.1", port) is False, "forget again: nothing to drop")
check(run_once(port) == "ok", "after the reset the new key is accepted and recorded")
check(run_once(port) == "ok", "…and kept")

# jump host with a changed key: refused before reaching the target
gate = FakeServer(rsa_a)
check(run_once(gate.port) == "ok", "gate recorded")
gate.key = rsa_b
check(refused(port, jump=gate.port) is not None, "a gate (jump host) with a changed key is refused")

# panel endpoint + delete clean the record
from app import db as dbm, models as M  # noqa: E402

s = dbm.SessionLocal()
node = M.Node(name="kh-node", public_host="127.0.0.1", ssh_host="127.0.0.1", ssh_port=port, role=M.ROLE_EXIT)
s.add(node)
s.commit()
nid = node.id
s.close()
with Client() as c:
    c.post("/login", data={"username": "admin", "password": "Rotated9pass"})
    check(f"/admin/nodes/{nid}/hostkey/forget" in c.get("/admin/park").text, "park: the server menu has «Сбросить ключ SSH»")
    r = c.post(f"/admin/nodes/{nid}/hostkey/forget")
    check(r.status_code == 200 and "сброшен" in r.text, "«Сбросить ключ SSH» in the panel drops the record")
    check(NS.forget_host_key("127.0.0.1", port) is False, "…confirmed")
    run_once(port)
    c.post(f"/admin/nodes/{nid}/delete")
    check(NS.forget_host_key("127.0.0.1", port) is False, "deleting the server drops its key")

# ------------------------------------------------- temporary password / reset
from app import appconfig  # noqa: E402

OLD_TEMP, NEW_TEMP = "change-me-123", "NewTemp42x"


def signin(name, pw):
    c = Client()
    r = c.post("/login", data={"username": name, "password": pw}, follow_redirects=False)
    return c, r


def flagged(name):
    s = dbm.SessionLocal()
    try:
        return s.query(M.User).filter_by(username=name).one().must_change_password
    finally:
        s.close()


def current_temp():
    s = dbm.SessionLocal()
    try:
        return appconfig.temp_password(s)
    finally:
        s.close()


adm, _ = signin("admin", "Rotated9pass")
adm.post("/admin/users", data={"username": "u1", "role": "client"})
adm.post("/admin/users", data={"username": "u3", "role": "client"})
adm.post("/admin/users", data={"username": "op1", "role": "operator"})
page = adm.get("/admin/users").text
check(OLD_TEMP in page and "/admin/users/temp-password" in page, "users page shows the temp password and its form (admin)")
import re  # noqa: E402

for name, html in (("users", page), ("park", adm.get("/admin/park").text)):
    bad = [m for m in re.findall(r'onsubmit="([^"]*)"', html) if "\n" in m]
    check(not bad, f"{name}: no raw line breaks inside onsubmit handlers")

# u3 and op1 set their own passwords
for name, pw in (("u3", "Own3pass99"), ("op1", "Oper4pass99")):
    c, _ = signin(name, OLD_TEMP)
    c.post("/change-password", data={"new_password": pw, "confirm": pw})
check(not flagged("u3") and flagged("u1"), "u3 set own password; u1 still on the temporary one")

r = adm.post("/admin/users/temp-password", data={"password": "short1"})
check("не изменён" in r.text and current_temp() == OLD_TEMP, "a weak temporary password is refused")
r = adm.post("/admin/users/temp-password", data={"password": NEW_TEMP})
check("Временный пароль изменён" in r.text and current_temp() == NEW_TEMP, "temporary password changed")
check(NEW_TEMP in adm.get("/admin/users").text, "users page shows the new one")

c, r = signin("u1", OLD_TEMP)
check(r.headers.get("location") == "/" and flagged("u1"), "u1 still signs in with the OLD temp password, still flagged")
check(c.get("/", follow_redirects=False).headers.get("location") == "/change-password", "…and is pinned to «change password»")
_, r = signin("u1", NEW_TEMP)
check(r.headers.get("location") == "/login", "u1's password was not replaced by the new temp one")

r = adm.post("/admin/users", data={"username": "u2", "role": "client"})
check(NEW_TEMP in r.text, "creating a user shows the new temp password")
_, r = signin("u2", NEW_TEMP)
check(r.headers.get("location") == "/" and flagged("u2"), "a new account gets the new temp password")
_, r = signin("u2", OLD_TEMP)
check(r.headers.get("location") == "/login", "…not the old one")
c2, _ = signin("u2", NEW_TEMP)
r = c2.post("/change-password", data={"new_password": NEW_TEMP, "confirm": NEW_TEMP})
check("отличный от временного" in r.text, "the current temp password can't become one's own")

# reset u3 (admin only)
u3, _ = signin("u3", "Own3pass99")
check(u3.get("/", follow_redirects=False).status_code == 200, "u3 signed in")
s = dbm.SessionLocal()
u3_id = s.query(M.User).filter_by(username="u3").one().id
admin_id = s.query(M.User).filter_by(username="admin").one().id
s.close()
op, _ = signin("op1", "Oper4pass99")
op.post(f"/admin/users/{u3_id}/reset-password")
_, r = signin("u3", "Own3pass99")
check(r.headers.get("location") == "/" and not flagged("u3"), "an operator can't reset passwords")
op.post("/admin/users/temp-password", data={"password": "Hijack77pass"})
check(current_temp() == NEW_TEMP, "an operator can't change the temp password")
opage = op.get("/admin/users").text
check("/admin/users/temp-password" not in opage and "reset-password" not in opage, "an operator sees neither form")
r = adm.post(f"/admin/users/{u3_id}/reset-password")
check("сброшен" in r.text and NEW_TEMP in r.text, "admin resets u3 to the temporary password")
check(u3.get("/", follow_redirects=False).headers.get("location") == "/login", "u3's open session ended")
_, r = signin("u3", "Own3pass99")
check(r.headers.get("location") == "/login", "u3's own password no longer works")
c3, r = signin("u3", NEW_TEMP)
check(r.headers.get("location") == "/" and flagged("u3"), "u3 signs in with the temp password, flagged")
check(c3.get("/", follow_redirects=False).headers.get("location") == "/change-password", "…and must set a new one")
c3.post("/change-password", data={"new_password": "Own3again99", "confirm": "Own3again99"})
check(not flagged("u3") and c3.get("/", follow_redirects=False).status_code == 200, "u3 set a new password and is in")
r = adm.post(f"/admin/users/{admin_id}/reset-password")
check("Свой пароль" in r.text, "admin can't reset their own password this way")
check(adm.get("/", follow_redirects=False).status_code == 200, "…and stays signed in")

print("SECURITY_TEST", "PASS" if ok else "FAIL")
raise SystemExit(0 if ok else 1)
