"""app/acme.py against Pebble (Let's Encrypt's test ACME server): DNS-01 with the
TXT published through challtestsrv instead of a real DNS provider API."""
import os
import sys

import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization

os.environ.setdefault("PANEL_SECRET_KEY", "x" * 48)
os.environ["DATABASE_URL"] = "sqlite:////tmp/acme.db"
os.environ["ACME_DIRECTORY"] = "https://pebble:14000/dir"
os.environ["REQUESTS_CA_BUNDLE"] = "/t/acme/minica.pem"

from app import acme, db as dbm, dns, models as M  # noqa: E402

dbm.init_db()
MGMT = "http://challtestsrv:8055"
published = []


def fake_set_txt(p, fqdn, value):
    published.append(fqdn)
    requests.post(f"{MGMT}/set-txt", json={"host": fqdn.rstrip(".") + ".", "value": value}, timeout=5).raise_for_status()


def fake_clear_txt(p, fqdn):
    requests.post(f"{MGMT}/clear-txt", json={"host": fqdn.rstrip(".") + "."}, timeout=5).raise_for_status()


dns.set_txt, dns.clear_txt = fake_set_txt, fake_clear_txt
ok = True


def check(c, m):
    global ok
    print(("PASS " if c else "FAIL ") + m, flush=True)
    ok &= bool(c)


s = dbm.SessionLocal()
prov = M.DnsProvider(name="z", kind="desec", zone="example.org")
prov.token = "t"
s.add(prov)
s.commit()
try:
    cert_pem, key_pem = acme.issue(s, prov, "n.example.org", propagation_wait=2)
except Exception as e:
    check(False, f"issue raised: {e}")
    sys.exit(1)
cert = x509.load_pem_x509_certificate(cert_pem.encode())
san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
check(san == ["n.example.org"], f"certificate for the domain (SAN {san})")
key = serialization.load_pem_private_key(key_pem.encode(), password=None)
check(key.public_key().public_numbers() == cert.public_key().public_numbers(), "private key matches the certificate")
check(published == ["_acme-challenge.n.example.org"], f"TXT published at the right name ({published})")
check(acme.not_after(cert_pem) > acme.not_after(cert_pem).__class__.now(acme.not_after(cert_pem).tzinfo),
      "not_after in the future")
acct = s.get(M.Setting, acme._ACCOUNT_KEY)
check(acct and "BEGIN" not in acct.value, "ACME account key stored encrypted")
# second issue reuses the account (kid lookup via newAccount on the same key)
cert2, _ = acme.issue(s, prov, "n.example.org", propagation_wait=2)
check(cert2 != cert_pem, "re-issue with the same account works (new certificate)")
print("ACME", "PASS" if ok else "FAIL")
sys.exit(0 if ok else 1)
