"""Create a private CA and a TLS certificate for a TRIAL controller (one lab, no campus CA).

    uv run python tools/make_trial_tls.py var\\tls [--name HOST] [--ip ADDR ...] [--days 90]

Writes into the directory:
    ca.pem       give this to every lab PC (MSI property CA_BUNDLE=...\\ca.pem)
    server.pem   for `udcs-controller serve --ssl-certfile`
    server.key   for `udcs-controller serve --ssl-keyfile` (keep it on the controller only)

The certificate names this computer's host name, its fully qualified name and its current
IPv4 addresses (plus any --name/--ip you add). Lab PCs may change IP at every boot, so
enroll agents with the HOST NAME in CONTROLLER_URL, not the IP.

For production use a certificate from the campus CA instead; this CA's private key is
discarded after signing, so it can issue nothing else.
"""

from __future__ import annotations

import argparse
import ipaddress
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def local_names() -> tuple[list[str], list[str]]:
    host = socket.gethostname()
    names = {host, host.lower()}
    fqdn = socket.getfqdn()
    if fqdn and "." in fqdn:
        names.add(fqdn.lower())
    ips = set()
    for info in socket.getaddrinfo(host, None, socket.AF_INET):
        ip = info[4][0]
        if not ip.startswith("127."):
            ips.add(ip)
    return sorted(names), sorted(ips)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("out", type=Path)
    parser.add_argument("--name", action="append", default=[], help="extra DNS name")
    parser.add_argument("--ip", action="append", default=[], help="extra IP address")
    parser.add_argument("--days", type=int, default=90)
    args = parser.parse_args()

    names, ips = local_names()
    names = sorted(set(names) | {n.lower() for n in args.name} | {"localhost"})
    ips = sorted(set(ips) | {str(ipaddress.ip_address(i)) for i in args.ip} | {"127.0.0.1"})
    now = datetime.now(UTC)
    until = now + timedelta(days=args.days)

    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "UDCS trial CA")])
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
    alt = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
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

    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "ca.pem").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    (args.out / "server.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (args.out / "server.key").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    print(f"wrote {args.out / 'ca.pem'}, server.pem, server.key (valid until {until:%Y-%m-%d})")
    print("certificate names:", ", ".join(names + ips))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
