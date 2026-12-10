"""Run a complete, temporary CLI demonstration without leaving key material."""

from __future__ import annotations

import contextlib
import io
import json
import secrets
import socket
import tempfile
import threading
from pathlib import Path

from cryptography import x509

import securedoc.cli as cli
from securedoc.crypto.certificates import certificate_fingerprint
from securedoc.security.channel import receive_once
from securedoc.services.workflows import read_revocations

PASSWORD = secrets.token_urlsafe(24) + "A0!"


def _command(label: str, arguments: list[str], expected: int = 0) -> str:
    print(f"\n## {label}")
    arguments = [str(item) for item in arguments]
    printable = " ".join(["python app.py", *arguments])
    print(f"$ {printable}")
    output, errors = io.StringIO(), io.StringIO()
    original_getpass = cli.getpass.getpass
    cli.getpass.getpass = lambda _prompt="": PASSWORD
    try:
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = cli.main(arguments)
    finally:
        cli.getpass.getpass = original_getpass
    combined = output.getvalue() + errors.getvalue()
    if combined.strip():
        print(combined.rstrip())
    if result != expected:
        raise RuntimeError(
            f"{label}: command returned {result}, expected {expected}: {combined}"
        )
    return combined


def _note(label: str, detail: str) -> None:
    print(f"\n## {label}\n{detail}")


def _certificate(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def _run_receiver(
    server_cert: Path,
    server_key: Path,
    client_fingerprint: str,
    output_dir: Path,
    root: x509.Certificate,
    root_pin: str,
    revoked: frozenset[int],
) -> tuple[int, threading.Thread, list[object]]:
    output_dir.mkdir(parents=True, exist_ok=True)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    failures: list[object] = []

    def run() -> None:
        try:
            receive_once(
                listener,
                server_cert,
                server_key,
                PASSWORD,
                root,
                root_pin,
                revoked,
                client_fingerprint,
                output_dir,
                timeout=5,
            )
        except Exception as exc:  # Report the expected rejection to the caller.
            failures.append(exc)
        finally:
            listener.close()

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return port, thread, failures


def main() -> None:
    print("SecureDoc coursework demonstration")
    print("Temporary identities and documents; no private keys are retained.")
    with tempfile.TemporaryDirectory(prefix="securedoc-coursework-") as raw:
        base = Path(raw)
        root_key, root_cert, crl = (
            base / "root.key",
            base / "root.pem",
            base / "root.crl",
        )
        _command(
            "1. Create a password-protected root CA",
            [
                "init-ca",
                "--key",
                str(root_key),
                "--cert",
                str(root_cert),
                "--crl",
                str(crl),
            ],
        )
        root_pin = _certificate(root_cert)
        pin = certificate_fingerprint(root_pin)
        identities: dict[str, tuple[Path, Path]] = {}
        for name in ("Alice", "Bob", "Charlie"):
            key, cert = base / f"{name.lower()}.key", base / f"{name.lower()}.pem"
            _command(
                f"Issue a certificate for {name}",
                [
                    "issue",
                    "--root-key",
                    str(root_key),
                    "--root-cert",
                    str(root_cert),
                    "--root-pin",
                    pin,
                    "--name",
                    name,
                    "--organization",
                    "Coursework demo",
                    "--key",
                    str(key),
                    "--cert",
                    str(cert),
                ],
            )
            identities[name] = key, cert

        alice_key, alice_cert = identities["Alice"]
        bob_key, bob_cert = identities["Bob"]
        charlie_key, charlie_cert = identities["Charlie"]
        alice_pin = certificate_fingerprint(_certificate(alice_cert))
        bob_pin = certificate_fingerprint(_certificate(bob_cert))
        source = base / "simulated-record.txt"
        package = base / "record.sdoc"
        source.write_text(
            "SIMULATED coursework record. Contains no real personal information.\n",
            encoding="utf-8",
        )
        _command(
            "2. Sign and hybrid-encrypt a document",
            [
                "seal",
                str(source),
                str(package),
                "--signer-key",
                str(alice_key),
                "--signer-cert",
                str(alice_cert),
                "--recipient-cert",
                str(bob_cert),
                "--root-cert",
                str(root_cert),
                "--root-pin",
                pin,
                "--crl",
                str(crl),
            ],
        )
        _command(
            "Verify the signature without decrypting",
            [
                "verify",
                str(package),
                "--root-cert",
                str(root_cert),
                "--root-pin",
                pin,
                "--crl",
                str(crl),
                "--signer-fingerprint",
                alice_pin,
            ],
        )
        recovered = base / "recovered.txt"
        _command(
            "3. Recipient verifies and opens the file",
            [
                "open",
                str(package),
                str(recovered),
                "--recipient-key",
                str(bob_key),
                "--recipient-cert",
                str(bob_cert),
                "--root-cert",
                str(root_cert),
                "--root-pin",
                pin,
                "--crl",
                str(crl),
            ],
        )
        assert recovered.read_bytes() == source.read_bytes()

        altered = base / "altered.sdoc"
        body = json.loads(package.read_bytes())
        body["filename"] = "changed-after-signing.txt"
        altered.write_text(json.dumps(body, separators=(",", ":")), encoding="utf-8")
        _command(
            "4. Attack check: altered signed metadata is rejected",
            [
                "verify",
                str(altered),
                "--root-cert",
                str(root_cert),
                "--root-pin",
                pin,
                "--crl",
                str(crl),
            ],
            expected=1,
        )

        external_key, external_cert, external_crl = (
            base / "external-root.key",
            base / "external-root.pem",
            base / "external.crl",
        )
        _command(
            "Create an unrelated root for the untrusted-signer check",
            [
                "init-ca",
                "--key",
                str(external_key),
                "--cert",
                str(external_cert),
                "--crl",
                str(external_crl),
            ],
        )
        external_pin = certificate_fingerprint(_certificate(external_cert))
        eve_key, eve_cert = base / "eve.key", base / "eve.pem"
        _command(
            "Issue an identity outside the trusted root",
            [
                "issue",
                "--root-key",
                str(external_key),
                "--root-cert",
                str(external_cert),
                "--root-pin",
                external_pin,
                "--name",
                "Eve",
                "--organization",
                "Untrusted",
                "--key",
                str(eve_key),
                "--cert",
                str(eve_cert),
            ],
        )
        _command(
            "Attack check: untrusted identity cannot create an accepted package",
            [
                "seal",
                str(source),
                str(base / "untrusted.sdoc"),
                "--signer-key",
                str(eve_key),
                "--signer-cert",
                str(eve_cert),
                "--recipient-cert",
                str(bob_cert),
                "--root-cert",
                str(root_cert),
                "--root-pin",
                pin,
                "--crl",
                str(crl),
            ],
            expected=1,
        )

        root = _certificate(root_cert)
        revoked = read_revocations(crl, root, pin)
        received_dir = base / "received"
        _note(
            "5. Mutual TLS 1.3 transfer with pinned peers",
            "Receiver starts locally; the sender authenticates Bob's "
            "generated certificate.",
        )
        port, receiver, receive_errors = _run_receiver(
            bob_cert, bob_key, alice_pin, received_dir, root, pin, revoked
        )
        try:
            _command(
                "TLS sender authenticates the expected Bob certificate",
                [
                    "send",
                    str(package),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(port),
                    "--cert",
                    str(alice_cert),
                    "--key",
                    str(alice_key),
                    "--root-cert",
                    str(root_cert),
                    "--root-pin",
                    pin,
                    "--crl",
                    str(crl),
                    "--expect-server",
                    bob_pin,
                ],
            )
        except RuntimeError:
            receiver.join(6)
            print(f"Receiver error: {receive_errors}")
            raise
        receiver.join(6)
        assert not receiver.is_alive() and not receive_errors
        assert len(list(received_dir.glob("*.sdoc"))) == 1

        port, receiver, _errors = _run_receiver(
            charlie_cert,
            charlie_key,
            alice_pin,
            base / "mitm-received",
            root,
            pin,
            revoked,
        )
        _command(
            "Attack check: same-CA server with the wrong pin is rejected",
            [
                "send",
                str(package),
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--cert",
                str(alice_cert),
                "--key",
                str(alice_key),
                "--root-cert",
                str(root_cert),
                "--root-pin",
                pin,
                "--crl",
                str(crl),
                "--expect-server",
                bob_pin,
            ],
            expected=1,
        )
        receiver.join(6)
        assert not receiver.is_alive()

        port, receiver, replay_errors = _run_receiver(
            bob_cert, bob_key, alice_pin, received_dir, root, pin, revoked
        )
        _command(
            "Attack check: replay of an already received package is rejected",
            [
                "send",
                str(package),
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--cert",
                str(alice_cert),
                "--key",
                str(alice_key),
                "--root-cert",
                str(root_cert),
                "--root-pin",
                pin,
                "--crl",
                str(crl),
                "--expect-server",
                bob_pin,
            ],
            expected=1,
        )
        receiver.join(6)
        assert not receiver.is_alive()
        assert replay_errors and "already received" in str(replay_errors[0])
        print(f"Receiver rejected duplicate package: {replay_errors[0]}")

        revised_crl = base / "root-2.crl"
        _command(
            "6. Revoke Alice with a signed, versioned CRL",
            [
                "publish-crl",
                "--root-key",
                str(root_key),
                "--root-cert",
                str(root_cert),
                "--root-pin",
                pin,
                "--previous",
                str(crl),
                "--revoke-cert",
                str(alice_cert),
                "--out",
                str(revised_crl),
            ],
        )
        _command(
            "Revoked signer is rejected under the new CRL",
            [
                "verify",
                str(package),
                "--root-cert",
                str(root_cert),
                "--root-pin",
                pin,
                "--crl",
                str(revised_crl),
            ],
            expected=1,
        )

        print("\n## Three simulated use cases")
        from examples.use_case_demo import main as use_case_main

        use_case_main()
        print("\nDemo finished. Temporary keys and files are now removed.")


if __name__ == "__main__":
    main()
