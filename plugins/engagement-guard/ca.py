"""Recording-CA helper for the engagement-guard TLS capture proxy.

Generates a local CA on first use under ``<raphael home>/engagement-guard/ca/`` and mints per-host
leaf certificates signed by it (cached). Uses ``cryptography`` (already a Raphael dependency).
If the package is unavailable the proxy falls back to refusing CONNECT with 501.
"""

from __future__ import annotations

import datetime
import ipaddress
import re
import ssl
from pathlib import Path
from typing import Optional

from raphael_constants import get_raphael_home

try:  # pragma: no cover - import guard
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    AVAILABLE = True
except Exception:  # pragma: no cover
    AVAILABLE = False


_DNS_NAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


def _dir() -> Path:
    return get_raphael_home() / "engagement-guard" / "ca"


def ca_cert_path() -> Path:
    return _dir() / "ca.crt"


def ca_key_path() -> Path:
    return _dir() / "ca.key"


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _ca_has_subject_key_identifier(cert_path: Path) -> bool:
    """True when a cached CA cert carries the SKI strict-X.509 verification needs."""
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    except Exception:
        return False
    return True


def ensure_ca() -> tuple[Path, Path]:
    """Create (once) and return the CA cert/key paths.

    A cached CA without a Subject Key Identifier is regenerated: Python 3.13+ verifies with
    ``VERIFY_X509_STRICT`` and rejects leaves whose issuer lacks it.
    """
    if not AVAILABLE:
        raise RuntimeError("cryptography is not installed; TLS capture unavailable")
    cert_path, key_path = ca_cert_path(), ca_key_path()
    if (
        cert_path.exists()
        and key_path.exists()
        and _ca_has_subject_key_identifier(cert_path)
    ):
        return cert_path, key_path
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.UTC)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Raphael engagement-guard"),
            x509.NameAttribute(NameOID.COMMON_NAME, "engagement-guard local CA"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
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
        .sign(key, hashes.SHA256())
    )
    _write_private(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
    )
    _write_private(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def _host_label(host: str) -> str:
    """Filename-safe label for a CONNECT target: IP literal or DNS name only.

    The host arrives from the client's CONNECT line, so ``../`` must not escape ``ca/hosts/``.
    """
    name = (host or "").strip()
    if name.startswith("["):
        bracketed, _, rest = name.partition("]")
        name = bracketed[1:]
        port = rest.lstrip(":")
        if port and not port.isdigit():
            raise ValueError(f"invalid CONNECT target {host!r}")
    elif ":" in name:
        head, _, tail = name.rpartition(":")
        if tail.isdigit() and head:
            name = head
        else:
            # An IPv6 literal keeps its colons; any other colon here is malformed.
            try:
                ipaddress.ip_address(name)
            except ValueError:
                raise ValueError(f"invalid CONNECT target {host!r}") from None
    if not name:
        raise ValueError(f"invalid CONNECT target {host!r}")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        if not _DNS_NAME_RE.match(name):
            raise ValueError(f"invalid CONNECT target {host!r}") from None
    return name


def host_cert_paths(host: str) -> tuple[Path, Path]:
    """Mint (once) a leaf cert for *host* signed by the local CA; returns (cert, key) paths."""
    if not AVAILABLE:
        raise RuntimeError("cryptography is not installed; TLS capture unavailable")
    ca_crt, ca_key_file = ensure_ca()
    safe = _host_label(host).replace(":", "_")
    out_dir = _dir() / "hosts"
    cert_path, key_path = out_dir / f"{safe}.crt", out_dir / f"{safe}.key"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path
    ca_cert = x509.load_pem_x509_certificate(ca_crt.read_bytes())
    ca_key = serialization.load_pem_private_key(ca_key_file.read_bytes(), password=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.UTC)
    try:
        san = x509.IPAddress(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        san = x509.DNSName(host)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([san]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    _write_private(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
    )
    _write_private(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def server_ssl_context(host: str) -> Optional[ssl.SSLContext]:
    """Server-side TLS context presenting a CA-signed cert for *host*, or None when unavailable."""
    if not AVAILABLE:
        return None
    try:
        cert_path, key_path = host_cert_paths(host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(str(cert_path), str(key_path))
        return ctx
    except Exception:
        return None
