"""Talk to the naive Caddy like a client would: HTTPS proxy with basic auth over
TLS to n.test (HTTP/2-capable), plus what a prober sees."""
import socket
import ssl
import base64

ok = True


def check(c, m):
    global ok
    print(("PASS " if c else "FAIL ") + m, flush=True)
    ok &= bool(c)


ctx = ssl.create_default_context(cafile="/t/naive/n.test.crt")
ctx.set_alpn_protocols(["http/1.1"])


def raw(req: bytes) -> bytes:
    with socket.create_connection(("n.test", 443), timeout=10) as s:
        with ctx.wrap_socket(s, server_hostname="n.test") as t:
            t.sendall(req)
            data = b""
            while True:
                chunk = t.recv(65536)
                if not chunk:
                    break
                data += chunk
                if b"\r\n\r\n" in data and len(data) > 4096:
                    break
            return data


def connect(auth: str | None):
    """CONNECT through the proxy to target:8080, then a plain GET inside."""
    with socket.create_connection(("n.test", 443), timeout=10) as s:
        with ctx.wrap_socket(s, server_hostname="n.test") as t:
            hdr = "CONNECT target:8080 HTTP/1.1\r\nHost: target:8080\r\n"
            if auth:
                hdr += f"Proxy-Authorization: Basic {base64.b64encode(auth.encode()).decode()}\r\n"
            t.sendall((hdr + "\r\n").encode())
            resp = t.recv(4096)
            if not resp.startswith(b"HTTP/1.1 200"):
                return resp, b""
            t.sendall(b"GET / HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n")
            body = b""
            while True:
                c = t.recv(65536)
                if not c:
                    break
                body += c
            return resp, body


resp, body = connect("alice:S3cretPassw0rd")
check(resp.startswith(b"HTTP/1.1 200") and b"TARGET-OK" in body, f"authorized CONNECT tunnels to the target ({resp[:30]!r})")
resp, body = connect("alice:wrong")
check(b"TARGET-OK" not in body,
      f"wrong password: no tunnel ({resp[:40]!r})")
resp, body = connect(None)
check(b"TARGET-OK" not in body and b"407" not in resp[:20],
      f"no credentials: no tunnel, no 407 challenge — looks like the site (probe resistance) ({resp[:20]!r})")
site = raw(b"GET / HTTP/1.1\r\nHost: n.test\r\nConnection: close\r\n\r\n")
check(b"200" in site[:20] and b"under construction" in site, "plain visitor sees the placeholder site")
h2 = ssl.create_default_context(cafile="/t/naive/n.test.crt")
h2.set_alpn_protocols(["h2", "http/1.1"])
with socket.create_connection(("n.test", 443), timeout=10) as s:
    with h2.wrap_socket(s, server_hostname="n.test") as t:
        alpn = t.selected_alpn_protocol()
check(alpn == "h2", f"HTTP/2 negotiated (ALPN {alpn})")
print("NAIVE", "PASS" if ok else "FAIL")
