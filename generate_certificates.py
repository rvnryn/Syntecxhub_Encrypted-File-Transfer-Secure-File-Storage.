"""Generate a local CA and TLS server certificate for Encrypted File Transfer.

Usage:
    python generate_certificates.py
    python generate_certificates.py --host 192.168.1.10 --output certificates

The client trusts certificates/ca.crt; only the server uses server.key.
Never share or commit private keys.
"""

from __future__ import annotations

import argparse
import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from security.fileops import atomic_write_bytes, restrict_file_permissions


def _write_key(path: Path, key: ec.EllipticCurvePrivateKey) -> None:
    data = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    atomic_write_bytes(path, data)


def _write_cert(path: Path, cert: x509.Certificate) -> None:
    atomic_write_bytes(path, cert.public_bytes(serialization.Encoding.PEM))


def generate_certificates(output_dir: Path, host: str, force: bool = False) -> None:
    """Create a local CA and a server certificate valid for ``host``."""
    output_dir.mkdir(parents=True, exist_ok=True)
    ca_cert_path = output_dir / "ca.crt"
    ca_key_path = output_dir / "ca.key"
    server_cert_path = output_dir / "server.crt"
    server_key_path = output_dir / "server.key"

    existing = [p for p in (ca_cert_path, ca_key_path, server_cert_path, server_key_path) if p.exists()]
    if existing and not force:
        raise SystemExit(
            "Certificate files already exist. Remove them or pass --force "
            "(clients will need the new ca.crt)."
        )

    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SFT Local Development CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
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
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    server_key = ec.generate_private_key(ec.SECP256R1())
    san_names: list[x509.GeneralName] = [x509.DNSName("localhost")]
    try:
        san_names.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
        san_names.append(x509.IPAddress(ipaddress.ip_address("::1")))
    except ValueError:
        pass
    try:
        san_names.append(x509.IPAddress(ipaddress.ip_address(host)))
    except ValueError:
        if host and host != "localhost":
            san_names.append(x509.DNSName(host))

    server_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host or "localhost")])
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(server_subject)
        .issuer_name(ca_subject)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_names), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(server_key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    _write_key(ca_key_path, ca_key)
    _write_cert(ca_cert_path, ca_cert)
    _write_key(server_key_path, server_key)
    _write_cert(server_cert_path, server_cert)
    for path in (ca_key_path, server_key_path):
        restrict_file_permissions(path)
    print(f"Generated CA and server certificate in {output_dir.resolve()}")
    print(f"Server certificate SANs: {', '.join(str(name.value) for name in san_names if hasattr(name, 'value'))}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate local development TLS certificates")
    parser.add_argument("--host", default="127.0.0.1", help="Additional hostname or IP for the server cert")
    parser.add_argument("--output", default="certificates", type=Path, help="Output directory")
    parser.add_argument("--force", action="store_true", help="Overwrite existing certificates")
    args = parser.parse_args()
    generate_certificates(args.output, args.host, args.force)


if __name__ == "__main__":
    main()
