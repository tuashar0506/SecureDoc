"""Signed local CRL issuance, freshness, parsing and policy enforcement."""

import pytest
from cryptography import x509

from securedoc.crypto.certificates import (
    certificate_fingerprint,
    create_root_ca,
    issue_user_certificate,
)
from securedoc.crypto.key_manager import generate_rsa_private_key
from securedoc.security.revocation import issue_crl, validate_crl
from securedoc.services.workflows import (
    initialize_ca,
    issue_identity,
    publish_crl,
    read_revocations,
)
from securedoc.utils.exceptions import CertificateError


def test_crl_is_signed_versioned_and_applied_to_documents(tmp_path) -> None:
    password = "test-only password long enough"
    root_key, root_cert, initial_crl = (
        tmp_path / "root.key",
        tmp_path / "root.pem",
        tmp_path / "root.crl",
    )
    pin = initialize_ca(root_key, root_cert, password, initial_crl)
    root = x509.load_pem_x509_certificate(root_cert.read_bytes())
    first = validate_crl(initial_crl.read_bytes(), root, pin)
    assert len(first) == 0
    assert (
        first.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 1
    )

    key, cert = tmp_path / "alice.key", tmp_path / "alice.pem"
    issue_identity(
        root_key,
        root_cert,
        pin,
        password,
        key,
        cert,
        password,
        name="Alice",
        organization="Test",
    )
    next_crl = tmp_path / "next.crl"
    publish_crl(
        root_key,
        root_cert,
        pin,
        password,
        next_crl,
        previous_path=initial_crl,
        revoke_paths=(cert,),
    )
    current = validate_crl(next_crl.read_bytes(), root, pin)
    assert len(current) == 1
    assert (
        current.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number == 2
    )
    assert read_revocations(next_crl, root, pin) == frozenset(
        {x509.load_pem_x509_certificate(cert.read_bytes()).serial_number}
    )


def test_crl_rejects_forgery_and_wrong_pin(tmp_path) -> None:
    password = "test-only password long enough"
    root_key, root_cert, crl_path = (
        tmp_path / "root.key",
        tmp_path / "root.pem",
        tmp_path / "root.crl",
    )
    pin = initialize_ca(root_key, root_cert, password, crl_path)
    root = x509.load_pem_x509_certificate(root_cert.read_bytes())
    pem = crl_path.read_bytes()
    with pytest.raises(CertificateError, match="fingerprint"):
        validate_crl(pem, root, "0" * 64)
    damaged = pem.replace(b"-----BEGIN X509 CRL-----", b"-----BEGIN X509 CRL----X")
    with pytest.raises(CertificateError):
        validate_crl(damaged, root, pin)


def test_crl_refuses_unrelated_issuer_certificate(tmp_path) -> None:
    key = generate_rsa_private_key()
    cert = create_root_ca(key)
    other_key = generate_rsa_private_key()
    other_root = create_root_ca(other_key)
    pin = certificate_fingerprint(cert)
    foreign_key = generate_rsa_private_key()
    foreign_cert = issue_user_certificate(
        other_root,
        other_key,
        foreign_key.public_key(),
        common_name="Foreign",
        organization="Test",
    )
    with pytest.raises(CertificateError, match="another issuer"):
        issue_crl(cert, key, pin, revoked=(foreign_cert,))
