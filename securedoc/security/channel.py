"""One-shot, mutually authenticated TLS 1.3 transfer for encrypted packages."""

import hashlib
import hmac
import os
import socket
import ssl
import struct
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from securedoc.crypto.certificates import (
    MAX_CERTIFICATE_BYTES,
    certificate_fingerprint,
    load_certificate,
)
from securedoc.crypto.documents import MAX_PACKAGE_BYTES, verify_document
from securedoc.security.trust import validate_certificate
from securedoc.utils.exceptions import CertificateError, DocumentError

_PROTOCOL = b"SDOC1"
_ACK = b"ACCEPTED1"
_CHALLENGE_SIZE = 32
_MAX_TIMEOUT = 30


def _read_certificate(path: Path) -> x509.Certificate:
    with Path(path).open("rb") as stream:
        pem = stream.read(MAX_CERTIFICATE_BYTES + 1)
    return load_certificate(pem)


def _pin(value: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(char not in "0123456789abcdefABCDEF" for char in value)
    ):
        raise CertificateError("Peer fingerprint must be 64 hexadecimal characters.")
    return value.upper()


def _context(
    *,
    server: bool,
    identity_cert: Path,
    identity_key: Path,
    password: str,
    root: x509.Certificate,
) -> ssl.SSLContext:
    context = ssl.SSLContext(
        ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    )
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = False
    context.load_verify_locations(
        cadata=root.public_bytes(serialization.Encoding.PEM).decode("ascii")
    )
    context.load_cert_chain(str(identity_cert), str(identity_key), password=password)
    # Disable TLS 1.3 session tickets and use no early data. Each transfer gets
    # a fresh authenticated ephemeral-key handshake and new traffic keys.
    context.options |= ssl.OP_NO_TICKET
    if server and hasattr(context, "num_tickets"):
        context.num_tickets = 0
    return context


def _receive_exact(stream: ssl.SSLSocket, size: int) -> bytes:
    output = bytearray()
    while len(output) < size:
        chunk = stream.recv(size - len(output))
        if not chunk:
            raise DocumentError("Peer closed the transfer before it completed.")
        output.extend(chunk)
    return bytes(output)


def _peer(
    stream: ssl.SSLSocket,
    root: x509.Certificate,
    root_pin: str,
    revoked_serials: frozenset[int],
) -> x509.Certificate:
    der = stream.getpeercert(binary_form=True)
    if not der:
        raise CertificateError("TLS peer did not present a certificate.")
    try:
        certificate = x509.load_der_x509_certificate(der)
        validate_certificate(
            certificate, root, root_pin, purpose="sign", revoked_serials=revoked_serials
        )
    except (ValueError, CertificateError) as exc:
        raise CertificateError("TLS peer certificate is not trusted.") from exc
    return certificate


def send_package(
    host: str,
    port: int,
    package_path: Path,
    identity_cert_path: Path,
    identity_key_path: Path,
    password: str,
    root: x509.Certificate,
    root_pin: str,
    revoked_serials: frozenset[int],
    expected_server: str,
    timeout: float = _MAX_TIMEOUT,
) -> str:
    """Send one signed .sdoc and require the receiver's pinned certificate."""
    expected_server = _pin(expected_server)
    validate_certificate(
        _read_certificate(identity_cert_path),
        root,
        root_pin,
        purpose="sign",
        revoked_serials=revoked_serials,
    )
    with Path(package_path).open("rb") as source:
        package = source.read(MAX_PACKAGE_BYTES + 1)
    if not 0 < len(package) <= MAX_PACKAGE_BYTES:
        raise DocumentError("Package is empty or exceeds the transfer limit.")
    context = _context(
        server=False,
        identity_cert=identity_cert_path,
        identity_key=identity_key_path,
        password=password,
        root=root,
    )
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname="securedoc-peer") as stream:
            stream.settimeout(timeout)
            if stream.version() != "TLSv1.3":
                raise DocumentError("Transfer requires TLS 1.3.")
            peer = _peer(stream, root, root_pin, revoked_serials)
            peer_pin = certificate_fingerprint(peer)
            if not hmac.compare_digest(peer_pin, expected_server):
                raise CertificateError(
                    "TLS server certificate does not match its trusted pin."
                )
            challenge = _receive_exact(stream, len(_PROTOCOL) + _CHALLENGE_SIZE)
            if not challenge.startswith(_PROTOCOL):
                raise DocumentError("Unsupported transfer protocol.")
            token = challenge[len(_PROTOCOL) :]
            stream.sendall(token + struct.pack("!I", len(package)) + package)
            if _receive_exact(stream, len(_ACK)) != _ACK:
                raise DocumentError("Receiver did not confirm package acceptance.")
            return peer_pin


def receive_once(
    listener: socket.socket,
    identity_cert_path: Path,
    identity_key_path: Path,
    password: str,
    root: x509.Certificate,
    root_pin: str,
    revoked_serials: frozenset[int],
    allowed_client: str,
    output_dir: Path,
    timeout: float = _MAX_TIMEOUT,
) -> tuple[Path, str]:
    """Accept one TLS 1.3 client, verify its signed package, save it exclusively."""
    allowed_client = _pin(allowed_client)
    context = _context(
        server=True,
        identity_cert=identity_cert_path,
        identity_key=identity_key_path,
        password=password,
        root=root,
    )
    validate_certificate(
        _read_certificate(identity_cert_path),
        root,
        root_pin,
        purpose="sign",
        revoked_serials=revoked_serials,
    )
    raw, _address = listener.accept()
    with raw:
        raw.settimeout(timeout)
        with context.wrap_socket(raw, server_side=True) as stream:
            stream.settimeout(timeout)
            if stream.version() != "TLSv1.3":
                raise DocumentError("Transfer requires TLS 1.3.")
            client = _peer(stream, root, root_pin, revoked_serials)
            client_pin = certificate_fingerprint(client)
            if not hmac.compare_digest(client_pin, allowed_client):
                raise CertificateError("TLS client certificate is not authorized.")
            challenge = _PROTOCOL + os.urandom(_CHALLENGE_SIZE)
            stream.sendall(challenge)
            received_token = _receive_exact(stream, _CHALLENGE_SIZE)
            if not hmac.compare_digest(received_token, challenge[len(_PROTOCOL) :]):
                raise DocumentError("Transfer challenge is stale or invalid.")
            size = struct.unpack("!I", _receive_exact(stream, 4))[0]
            if not 0 < size <= MAX_PACKAGE_BYTES:
                raise DocumentError("Package size is outside the transfer limit.")
            package = _receive_exact(stream, size)
            verify_document(
                package,
                root,
                root_pin,
                revoked_serials=revoked_serials,
                expected_signer=client_pin,
            )
            digest = hashlib.sha256(package).hexdigest()
            output = Path(output_dir) / f"received-{digest}.sdoc"
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            try:
                fd = os.open(output, flags, 0o600)
            except FileExistsError:
                # An identical package was already received. Do not overwrite it.
                raise DocumentError(
                    "This exact package was already received."
                ) from None
            with os.fdopen(fd, "wb") as target:
                target.write(package)
                target.flush()
                os.fsync(target.fileno())
            stream.sendall(_ACK)
            return output, client_pin
