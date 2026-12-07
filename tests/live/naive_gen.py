"""Write the Dockerfile, Caddyfile, site and a cert exactly as app/naive.py does."""
import datetime
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import naive
from app.config import settings

D = "/t/naive"
for sub in ("build", "certs", "site"):
    os.makedirs(f"{D}/{sub}", exist_ok=True)
open(f"{D}/build/Dockerfile", "w").write(naive._DOCKERFILE.format(
    builder=settings.naive_builder_image, runtime=settings.naive_runtime_image,
    ref=settings.naive_forwardproxy_ref))
open(f"{D}/Caddyfile", "w").write(naive.render_caddyfile(["n.test"], [("alice", "S3cretPassw0rd")]))
open(f"{D}/Caddyfile.empty", "w").write(naive.render_caddyfile(["n.test"], []))
open(f"{D}/site/index.html", "w").write(naive._SITE)
key = ec.generate_private_key(ec.SECP256R1())
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "n.test")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=2))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("n.test")]), critical=False)
        .sign(key, hashes.SHA256()))
crt = cert.public_bytes(serialization.Encoding.PEM)
open(f"{D}/n.test.crt", "wb").write(crt)  # for the client to trust
open(f"{D}/certs/n.test.pem", "wb").write(crt + key.private_bytes(  # bundle, as app/naive.py writes it
    serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
print("naive files written; link example:", naive.link("alice", "S3cretPassw0rd", "n.test", 443, "r · авто"))
