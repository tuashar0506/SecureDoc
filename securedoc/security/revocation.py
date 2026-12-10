"""Signed, bounded local X.509 CRLs. Distribution is an administrator task."""

import hmac
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from securedoc.crypto.certificates import _require_issuing_ca, certificate_fingerprint
from securedoc.utils.exceptions import CertificateError

MAX_CRL_BYTES = 1024 * 1024
MAX_REVOKED = 10000


def validate_crl(
    pem: bytes,
    root: x509.Certificate,
    root_pin: str,
    *,
    allow_expired: bool = False,
) -> x509.CertificateRevocationList:
    """Authenticate a complete CRL; reject stale, future, forged or delta lists.

    allow_expired is only for CA-side refresh, never for document/peer checks.
    A still-valid older list can be replayed; distribute the latest CRL through
    a trusted channel. This local implementation has no online freshness oracle.
    """
    if not isinstance(root_pin, str) or not hmac.compare_digest(
        certificate_fingerprint(root), root_pin.upper()
    ):
        raise CertificateError("CRL root fingerprint does not match the trusted pin.")
    if not isinstance(pem, bytes) or not 0 < len(pem) <= MAX_CRL_BYTES:
        raise CertificateError("CRL is empty or too large.")
    pem = pem.replace(b"\r\n", b"\n")
    if (
        not pem.startswith(b"-----BEGIN X509 CRL-----\n")
        or not pem.rstrip(b"\n").endswith(b"-----END X509 CRL-----")
        or pem.count(b"-----BEGIN X509 CRL-----") != 1
        or pem.count(b"-----END X509 CRL-----") != 1
    ):
        raise CertificateError("Expected exactly one X.509 CRL PEM.")
    try:
        crl = x509.load_pem_x509_crl(pem)
        now = datetime.now(UTC)
        key = root.public_key()
        usage = root.extensions.get_extension_for_class(x509.KeyUsage).value
        constraints = root.extensions.get_extension_for_class(
            x509.BasicConstraints
        ).value
        ski = root.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        aki = crl.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
        allowed = {x509.AuthorityKeyIdentifier.oid, x509.CRLNumber.oid}
        if (
            not isinstance(key, rsa.RSAPublicKey)
            or key.key_size < 3072
            or root.subject != root.issuer
            or not root.not_valid_before_utc <= now < root.not_valid_after_utc
            or not constraints.ca
            or not usage.crl_sign
            or crl.issuer != root.subject
            or aki.key_identifier != ski.digest
            or number < 1
            or crl.last_update_utc > now
            or crl.next_update_utc is None
            or crl.next_update_utc <= crl.last_update_utc
            or crl.next_update_utc - crl.last_update_utc > timedelta(days=8)
            or (not allow_expired and crl.next_update_utc <= now)
            or len(crl) > MAX_REVOKED
            or any(ext.oid not in allowed for ext in crl.extensions)
        ):
            raise CertificateError(
                "CRL issuer, scope, freshness or extensions are invalid."
            )
        root.verify_directly_issued_by(root)
        if not crl.is_signature_valid(key):
            raise CertificateError("CRL signature is invalid.")
        serials = set()
        for entry in crl:
            if entry.serial_number in serials or any(
                ext.oid != x509.CRLReason.oid for ext in entry.extensions
            ):
                raise CertificateError("Duplicate or unsupported CRL entry.")
            serials.add(entry.serial_number)
        return crl
    except (
        ValueError,
        InvalidSignature,
        UnsupportedAlgorithm,
        x509.ExtensionNotFound,
    ) as exc:
        raise CertificateError("Invalid CRL or required extension.") from exc


def issue_crl(
    root: x509.Certificate,
    root_key: rsa.RSAPrivateKey,
    root_pin: str,
    *,
    revoked: tuple[x509.Certificate, ...] = (),
    previous: bytes | None = None,
    valid_days: int = 7,
) -> bytes:
    """Create/refresh a signed CRL, retaining every previous revoked serial."""
    _require_issuing_ca(root, root_key)
    if type(valid_days) is not int or not 1 <= valid_days <= 7:
        raise CertificateError("CRL validity must be between 1 and 7 days.")
    if not root.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign:
        raise CertificateError("CA is not allowed to sign CRLs.")
    entries = {}
    number = 1
    if previous is not None:
        old = validate_crl(previous, root, root_pin, allow_expired=True)
        entries = {e.serial_number: e for e in old}
        number = (
            old.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number + 1
        )
    now = datetime.now(UTC)
    for cert in revoked:
        try:
            cert.verify_directly_issued_by(root)
        except (ValueError, InvalidSignature, UnsupportedAlgorithm) as exc:
            raise CertificateError(
                "Cannot revoke a certificate from another issuer."
            ) from exc
        if cert.serial_number == root.serial_number:
            raise CertificateError("Remove trust in a compromised root out of band.")
        entries.setdefault(
            cert.serial_number,
            x509.RevokedCertificateBuilder()
            .serial_number(cert.serial_number)
            .revocation_date(now)
            .add_extension(
                x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False
            )
            .build(),
        )
    if len(entries) > MAX_REVOKED:
        raise CertificateError("CRL exceeds the supported entry limit.")
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(root.subject)
        .last_update(now - timedelta(seconds=1))
        .next_update(min(now + timedelta(days=valid_days), root.not_valid_after_utc))
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False,
        )
        .add_extension(x509.CRLNumber(number), critical=False)
    )
    for serial in sorted(entries):
        builder = builder.add_revoked_certificate(entries[serial])
    crl = builder.sign(
        root_key,
        hashes.SHA256(),
        rsa_padding=padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
    )
    pem = crl.public_bytes(serialization.Encoding.PEM)
    validate_crl(pem, root, root_pin)
    return pem
