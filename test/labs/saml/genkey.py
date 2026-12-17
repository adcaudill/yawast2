#!/usr/bin/env python3
"""Writes the lab IdP's signing key and certificate (idp.key, idp.crt) into
the directory given, once: the IdP signs with them, the service providers
trust the certificate."""
import datetime, os, sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

out = sys.argv[1] if len(sys.argv) > 1 else "."
if os.path.exists(os.path.join(out, "idp.crt")):
    raise SystemExit(0)
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "yawast lab IdP")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365)).sign(key, hashes.SHA256()))
with open(os.path.join(out, "idp.key"), "wb") as f:
    f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
with open(os.path.join(out, "idp.crt"), "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))
