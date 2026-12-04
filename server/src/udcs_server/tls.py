"""Private CA and server certificate for an installer-generated TLS setup.

Ported from tools/make_trial_tls.py (ECDSA P-256). The CA's private key exists only in
memory: once the server certificate is signed it is dropped, so the CA can sign nothing
else. That is what makes it acceptable to import the CA into this machine's Root store.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import socket
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

VALID_DAYS = 730


@dataclass(frozen=True)
class TlsResult:
    ca_pem: Path
    cert: Path
    key: Path
    ca_thumbprint_sha1: str  # uppercase hex, as certutil prints it


def local_names() -> tuple[set[str], set[str]]:
    host = socket.gethostname()
    names = {host.lower()}
    fqdn = socket.getfqdn()
    if fqdn and "." in fqdn:
        names.add(fqdn.lower())
    ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(host, None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("127."):
                ips.add(ip)
    except OSError:
        pass  # no resolvable addresses: names and loopback are still in the certificate
    return names, ips


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


def generate(
    out_dir: Path, *, server_name: str, now: datetime, days: int = VALID_DAYS
) -> TlsResult:
    host_names, host_ips = local_names()
    names = sorted({server_name.strip().lower(), "localhost"} | host_names - {""})
    ips = sorted(host_ips | {"127.0.0.1", "::1"})
    until = now + timedelta(days=days)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "UDCS server CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(until)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    key = ec.generate_private_key(ec.SECP256R1())
    first = server_name.strip().lower() or names[0]
    alt = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, first)]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(until)
        .add_extension(x509.SubjectAlternativeName(alt), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    del ca_key  # never serialised

    out_dir.mkdir(parents=True, exist_ok=True)
    ca_pem, cert_pem, key_pem = out_dir / "ca.pem", out_dir / "server.pem", out_dir / "server.key"
    ca_pem.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    _write_private(
        key_pem,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    thumb = (
        hashlib.sha1(ca_cert.public_bytes(serialization.Encoding.DER), usedforsecurity=False)
        .hexdigest()
        .upper()
    )
    return TlsResult(ca_pem=ca_pem, cert=cert_pem, key=key_pem, ca_thumbprint_sha1=thumb)


def thumbprint(ca_pem: Path) -> str:
    """SHA-1 thumbprint (uppercase hex) of a PEM certificate, as Windows names it."""
    cert = x509.load_pem_x509_certificate(ca_pem.read_bytes())
    der = cert.public_bytes(serialization.Encoding.DER)
    return hashlib.sha1(der, usedforsecurity=False).hexdigest().upper()
