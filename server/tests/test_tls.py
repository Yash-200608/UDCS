from __future__ import annotations

from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from udcs_server.tls import generate

NOW = datetime(2026, 12, 4, 12, 0, tzinfo=UTC)


def _load(path):
    return x509.load_pem_x509_certificate(path.read_bytes())


def test_cert_sans_include_server_name_and_loopback(tmp_path):
    result = generate(tmp_path, server_name="UDCS-Server.Campus.Test", now=NOW)
    san = _load(result.cert).extensions.get_extension_for_class(x509.SubjectAlternativeName)
    dns = set(san.value.get_values_for_type(x509.DNSName))
    ips = {str(i) for i in san.value.get_values_for_type(x509.IPAddress)}
    assert {"udcs-server.campus.test", "localhost"} <= dns
    assert {"127.0.0.1", "::1"} <= ips


def test_cert_valid_730_days_and_chains_to_ca(tmp_path):
    result = generate(tmp_path, server_name="srv.test", now=NOW)
    cert, ca = _load(result.cert), _load(result.ca_pem)
    assert cert.not_valid_after_utc - NOW == timedelta(days=730)
    assert cert.issuer == ca.subject
    ca.public_key().verify(
        cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm)
    )
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True


def test_ca_key_not_written(tmp_path):
    result = generate(tmp_path, server_name="srv.test", now=NOW)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["ca.pem", "server.key", "server.pem"]
    assert b"PRIVATE KEY" not in result.ca_pem.read_bytes()


def test_thumbprint_is_sha1_of_ca_der(tmp_path):
    import hashlib

    from cryptography.hazmat.primitives.serialization import Encoding

    result = generate(tmp_path, server_name="srv.test", now=NOW)
    der = _load(result.ca_pem).public_bytes(Encoding.DER)
    assert result.ca_thumbprint_sha1 == hashlib.sha1(der, usedforsecurity=False).hexdigest().upper()
