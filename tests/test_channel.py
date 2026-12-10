"""Local end-to-end TLS 1.3 transfer and replay rejection."""

import socket
import threading
from pathlib import Path

import pytest
from cryptography import x509

from securedoc.crypto.certificates import certificate_fingerprint
from securedoc.crypto.documents import seal_document
from securedoc.crypto.key_manager import load_private_key
from securedoc.security.channel import receive_once, send_package
from securedoc.services.workflows import initialize_ca, issue_identity, read_revocations
from securedoc.utils.exceptions import CertificateError, DocumentError


def _identities(tmp_path: Path):
    password = "temporary-demo-password"
    root_key, root_cert, crl_path = (
        tmp_path / "root.key",
        tmp_path / "root.pem",
        tmp_path / "root.crl",
    )
    pin = initialize_ca(root_key, root_cert, password, crl_path)
    identities = {}
    for name in ("Alice", "Bob", "Charlie"):
        key, cert = tmp_path / f"{name.lower()}.key", tmp_path / f"{name.lower()}.pem"
        issue_identity(
            root_key,
            root_cert,
            pin,
            password,
            key,
            cert,
            password,
            name=name,
            organization="Test",
        )
        identities[name] = (key, cert)
    root = x509.load_pem_x509_certificate(root_cert.read_bytes())
    revoked = read_revocations(crl_path, root, pin)
    return password, root_cert, crl_path, pin, root, revoked, identities


def _receiver(listener, values, output_dir, result, errors, server_name="Bob"):
    password, _root_cert, _crl, pin, root, revoked, ids = values
    try:
        result.append(
            receive_once(
                listener,
                ids[server_name][1],
                ids[server_name][0],
                password,
                root,
                pin,
                revoked,
                certificate_fingerprint(
                    x509.load_pem_x509_certificate(ids["Alice"][1].read_bytes())
                ),
                output_dir,
                timeout=5,
            )
        )
    except Exception as exc:  # Captured for assertion in the test thread.
        errors.append(exc)
    finally:
        listener.close()


def _run_receiver(values, output_dir, server_name="Bob"):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    result, errors = [], []
    thread = threading.Thread(
        target=_receiver,
        args=(listener, values, output_dir, result, errors, server_name),
    )
    thread.start()
    return port, thread, result, errors


def test_tls13_transfer_checks_identities_and_rejects_replay(tmp_path: Path) -> None:
    password, root_cert, crl_path, pin, root, revoked, ids = _identities(tmp_path)
    alice_key, alice_cert = ids["Alice"]
    bob_key, bob_cert = ids["Bob"]
    package = seal_document(
        b"Simulated confidential record",
        "record.txt",
        load_private_key(alice_key, password),
        x509.load_pem_x509_certificate(alice_cert.read_bytes()),
        x509.load_pem_x509_certificate(bob_cert.read_bytes()),
        root,
        pin,
    )
    package_path = tmp_path / "record.sdoc"
    package_path.write_bytes(package)
    output_dir = tmp_path / "received"
    output_dir.mkdir()
    server_pin = certificate_fingerprint(
        x509.load_pem_x509_certificate(bob_cert.read_bytes())
    )
    client_pin = certificate_fingerprint(
        x509.load_pem_x509_certificate(alice_cert.read_bytes())
    )

    port, thread, result, errors = _run_receiver(
        (password, root_cert, crl_path, pin, root, revoked, ids), output_dir
    )
    assert (
        send_package(
            "127.0.0.1",
            port,
            package_path,
            alice_cert,
            alice_key,
            password,
            root,
            pin,
            revoked,
            server_pin,
            timeout=5,
        )
        == server_pin
    )
    thread.join(5)
    assert not thread.is_alive()
    assert not errors
    assert result[0][0].read_bytes() == package
    assert result[0][1] == client_pin

    # A fresh TLS session gets a different challenge, and storing an identical
    # package twice is rejected instead of silently replaying the same action.
    port, thread, _result, errors = _run_receiver(
        (password, root_cert, crl_path, pin, root, revoked, ids), output_dir
    )
    with pytest.raises(DocumentError):
        send_package(
            "127.0.0.1",
            port,
            package_path,
            alice_cert,
            alice_key,
            password,
            root,
            pin,
            revoked,
            server_pin,
            timeout=5,
        )
    thread.join(5)
    assert errors and "already received" in str(errors[0])

    # A CA-valid but differently pinned server certificate is rejected before
    # the application sends the package, which blocks a same-CA impersonator.
    port, thread, _result, _errors = _run_receiver(
        (password, root_cert, crl_path, pin, root, revoked, ids),
        output_dir,
        server_name="Charlie",
    )
    with pytest.raises(CertificateError, match="server certificate"):
        send_package(
            "127.0.0.1",
            port,
            package_path,
            alice_cert,
            alice_key,
            password,
            root,
            pin,
            revoked,
            server_pin,
            timeout=5,
        )
    thread.join(5)
    assert not thread.is_alive()
