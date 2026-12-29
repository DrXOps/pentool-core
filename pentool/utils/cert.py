"""TLS certificate generation and management for HTTPS proxy interception."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import ssl
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.x509 import Certificate
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from pentool.utils.logging import get_logger
from pentool.utils.lru_cache import LRUCache

logger = get_logger(__name__)


def _generate_rsa_key(key_size: int = 2048) -> RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def _key_to_pem(key: RSAPrivateKey) -> bytes:
    """Serialize a private key to PEM without a password."""
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _cert_to_pem(cert: Certificate) -> bytes:
    """Serialize a certificate to PEM."""
    return cert.public_bytes(serialization.Encoding.PEM)


def generate_ca_cert(cert_dir: str) -> tuple[str, str]:
    dir_path = Path(cert_dir)
    dir_path.mkdir(parents=True, exist_ok=True)
    # Set permissions 700 for the certificate directory
    dir_path.chmod(0o700)

    cert_path = dir_path / "ca.crt"
    key_path = dir_path / "ca.key"

    if cert_path.exists() and key_path.exists():
        return str(cert_path), str(key_path)

    key = _generate_rsa_key(4096)
    now = datetime.now(timezone.utc)

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "Pentool CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Pentool"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Security Testing"),
        ]
    )

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=3650))  # 10 years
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
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )

    cert_path.write_bytes(_cert_to_pem(cert))
    cert_path.chmod(0o644)

    key_path.write_bytes(_key_to_pem(key))
    key_path.chmod(0o600)

    return str(cert_path), str(key_path)


def load_or_create_ca(cert_dir: str) -> tuple[str, str]:
    return generate_ca_cert(cert_dir)


def generate_domain_cert(
    domain: str,
    ca_cert_path: str,
    ca_key_path: str,
) -> tuple[bytes, bytes]:
    # Load CA
    ca_cert = x509.load_pem_x509_certificate(Path(ca_cert_path).read_bytes())
    ca_key_data = Path(ca_key_path).read_bytes()
    ca_key = serialization.load_pem_private_key(ca_key_data, password=None)

    key = _generate_rsa_key(2048)
    now = datetime.now(timezone.utc)

    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, domain),
        ]
    )

    # Determine SAN: IP or DNS
    san_list: list[x509.GeneralName] = []
    try:
        san_list.append(x509.IPAddress(ipaddress.ip_address(domain)))
    except ValueError:
        san_list.append(x509.DNSName(domain))
        # Add wildcard for subdomains
        if "." in domain and not domain.startswith("*."):
            san_list.append(x509.DNSName(f"*.{domain}"))

    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=825))  # ~2 years 3 months
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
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
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    return _cert_to_pem(cert), _key_to_pem(key)


def create_ssl_context_for_domain(
    domain: str,
    ca_cert_path: str,
    ca_key_path: str,
    cert_dir: str | None = None,
) -> ssl.SSLContext:
    # ── Level 1: in-memory LRU ────────────────────────────────────────────────
    cache_key = f"{domain}:{ca_cert_path}:{_ca_fingerprint(ca_cert_path)}"
    ctx = _ssl_ctx_cache.get(cache_key)
    if ctx is not None:
        return ctx

    # ── Level 2: disk-cache ───────────────────────────────────────────────────
    ctx = _load_ctx_from_disk(domain, ca_cert_path, cert_dir)
    if ctx is not None:
        _ssl_ctx_cache.put(cache_key, ctx)
        return ctx

    # ── Generate new certificate ──────────────────────────────────────────────
    cert_pem, key_pem = generate_domain_cert(domain, ca_cert_path, ca_key_path)

    # Save to disk (if cert_dir is set)
    _save_ctx_to_disk(domain, cert_pem, key_pem, cert_dir, ca_cert_path)

    ctx = _build_ssl_ctx(cert_pem, key_pem)
    _ssl_ctx_cache.put(cache_key, ctx)
    return ctx


# ── Helper functions for disk-cache ──────────────────────────────────────────


def _ca_fingerprint(ca_cert_path: str) -> str:
    """Short SHA256 fingerprint of the CA certificate file contents."""
    return hashlib.sha256(Path(ca_cert_path).read_bytes()).hexdigest()[:16]


def _domain_cache_path(domain: str, cert_dir: str, ca_cert_path: str) -> Path:
    """Path to cache file for a domain under the current CA:
    {cert_dir}/domains/{sha256(domain:ca_fingerprint)[:16]}.pem
    """
    key = hashlib.sha256(f"{domain}:{_ca_fingerprint(ca_cert_path)}".encode()).hexdigest()[:16]
    return Path(cert_dir) / "domains" / f"{key}.pem"


def _cert_matches_domain(domain: str, cert: Certificate) -> bool:
    """True if the certificate CN or SAN matches the requested domain."""
    cn_values = [attr.value for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if domain in cn_values:
        return True
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return False
    for name in san:
        if isinstance(name, x509.DNSName) and name.value == domain:
            return True
        if isinstance(name, x509.IPAddress) and str(name.value) == domain:
            return True
    return False


def _cert_signed_by_ca(cert: Certificate, ca_cert_path: str) -> bool:
    """True if the certificate issuer and signature match the current CA."""
    try:
        ca_cert = x509.load_pem_x509_certificate(Path(ca_cert_path).read_bytes())
        if cert.issuer != ca_cert.subject:
            return False
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
        return True
    except Exception:
        return False


def _load_ctx_from_disk(domain: str, ca_cert_path: str, cert_dir: str | None) -> ssl.SSLContext | None:
    """Try to load a certificate from disk-cache.

    Checks:
    - file exists
    - certificate CN/SAN matches the domain
    - certificate is signed by the current CA
    - certificate does not expire within the next 30 days
    """
    if not cert_dir:
        return None
    try:
        path = _domain_cache_path(domain, cert_dir, ca_cert_path)
    except OSError:
        return None
    if not path.exists():
        return None
    try:
        pem_data = path.read_bytes()
        # File contains cert_pem + key_pem separated by a marker
        sep = b"-----BEGIN RSA PRIVATE KEY-----"
        sep2 = b"-----BEGIN PRIVATE KEY-----"
        if sep in pem_data:
            cert_pem, key_pem = pem_data.split(sep, 1)
            key_pem = sep + key_pem
        elif sep2 in pem_data:
            cert_pem, key_pem = pem_data.split(sep2, 1)
            key_pem = sep2 + key_pem
        else:
            return None

        # Check expiry
        cert = x509.load_pem_x509_certificate(cert_pem)
        expires = cert.not_valid_after_utc
        margin = timedelta(days=30)
        if expires - datetime.now(timezone.utc) < margin:
            path.unlink(missing_ok=True)
            return None

        # Check the cached cert belongs to this domain and the current CA
        if not _cert_matches_domain(domain, cert) or not _cert_signed_by_ca(cert, ca_cert_path):
            path.unlink(missing_ok=True)
            return None

        return _build_ssl_ctx(cert_pem, key_pem)
    except Exception:
        # The cache is unreadable or corrupt — the certificate is recreated. That is
        # the expected recovery, but the cause must stay in the journal:
        # otherwise a corrupt file cannot be told apart from a parsing bug.
        logger.warning("cert: cached certificate unusable, regenerating", exc_info=True)
        # Corrupted cache — delete and regenerate
        try:
            path.unlink(missing_ok=True)
        except Exception:  # logging-ok: a leftover cache file is harmless — it gets overwritten
            logger.debug("cert: failed to delete corrupted cache file", exc_info=True)
        return None


def _save_ctx_to_disk(
    domain: str,
    cert_pem: bytes,
    key_pem: bytes,
    cert_dir: str | None,
    ca_cert_path: str,
) -> None:
    if not cert_dir:
        return
    try:
        path = _domain_cache_path(domain, cert_dir, ca_cert_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(cert_pem + key_pem)
        path.chmod(0o600)
    except Exception:  # logging-ok: the cache is optional — the certificate is recreated, no data is lost
        logger.debug("cert: disk cache save failed", exc_info=True)  # non-critical


def _build_ssl_ctx(cert_pem: bytes, key_pem: bytes) -> ssl.SSLContext:
    """Build an SSLContext from PEM bytes via temporary files."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.check_hostname = False
    ctx.set_alpn_protocols(["http/1.1"])

    with tempfile.NamedTemporaryFile(delete=False, suffix=".crt") as cf:
        cf.write(cert_pem)
        cert_tmp = cf.name

    with tempfile.NamedTemporaryFile(delete=False, suffix=".key") as kf:
        kf.write(key_pem)
        key_tmp = kf.name

    try:
        ctx.load_cert_chain(cert_tmp, key_tmp)
    finally:
        os.unlink(cert_tmp)
        os.unlink(key_tmp)

    return ctx


# ── In-memory LRU cache for SSL contexts (1000 domains) ──────────────────────
# Shares the generic LRUCache from utils/lru_cache.py (stage 7.4 consolidation);
# key is the string "{domain}:{ca_cert_path}:{ca_fingerprint}".
_ssl_ctx_cache: LRUCache = LRUCache(max_size=1000)
