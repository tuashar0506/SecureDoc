"""Argument-based CLI; passwords are prompted, never accepted on argv."""

import argparse
import getpass
import socket
import sys
from pathlib import Path

from securedoc.security.channel import receive_once, send_package
from securedoc.services.workflows import (
    _pinned_root,
    initialize_ca,
    issue_identity,
    protect_file,
    publish_crl,
    read_revocations,
    recover_file,
    root_fingerprint,
    verify_file,
)
from securedoc.utils.exceptions import SecureDocError


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="securedoc",
        description=(
            "SecureDoc Nepal coursework: explicitly pinned local X.509 workflows."
        ),
    )
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init-ca", help="Create a local root CA")
    init.add_argument("--key", type=Path, required=True, help="New encrypted root key")
    init.add_argument("--cert", type=Path, required=True, help="New public root PEM")
    init.add_argument(
        "--crl", type=Path, required=True, help="New signed revocation list"
    )

    fingerprint = commands.add_parser(
        "fingerprint", help="Show a certificate SHA-256 pin"
    )
    fingerprint.add_argument("cert", type=Path)

    issue = commands.add_parser("issue", help="Issue an end-entity certificate")
    issue.add_argument("--root-key", type=Path, required=True)
    issue.add_argument("--root-cert", type=Path, required=True)
    issue.add_argument(
        "--root-pin", required=True, help="Trusted root SHA-256 fingerprint"
    )
    issue.add_argument("--name", required=True, help="Certificate common name")
    issue.add_argument("--organization", required=True)
    issue.add_argument("--key", type=Path, required=True, help="New encrypted user key")
    issue.add_argument("--cert", type=Path, required=True, help="New public user PEM")

    seal = commands.add_parser("seal", help="Encrypt and sign one file to .sdoc")
    seal.add_argument("source", type=Path)
    seal.add_argument("destination", type=Path)
    seal.add_argument("--signer-key", type=Path, required=True)
    seal.add_argument("--signer-cert", type=Path, required=True)
    seal.add_argument("--recipient-cert", type=Path, required=True)
    seal.add_argument("--root-cert", type=Path, required=True)
    seal.add_argument("--root-pin", required=True)
    seal.add_argument("--crl", type=Path, required=True, help="Current signed CRL")

    recover = commands.add_parser("open", help="Verify and decrypt one .sdoc")
    recover.add_argument("source", type=Path)
    recover.add_argument("destination", type=Path)
    recover.add_argument("--recipient-key", type=Path, required=True)
    recover.add_argument("--recipient-cert", type=Path, required=True)
    recover.add_argument("--root-cert", type=Path, required=True)
    recover.add_argument("--root-pin", required=True)
    recover.add_argument("--crl", type=Path, required=True, help="Current signed CRL")

    verify = commands.add_parser("verify", help="Verify signature without decrypting")
    verify.add_argument("package", type=Path)
    verify.add_argument("--root-cert", type=Path, required=True)
    verify.add_argument("--root-pin", required=True)
    verify.add_argument("--crl", type=Path, required=True)
    verify.add_argument("--signer-fingerprint")

    crl = commands.add_parser(
        "publish-crl", help="Create/update a signed CA revocation list"
    )
    crl.add_argument("--root-key", type=Path, required=True)
    crl.add_argument("--root-cert", type=Path, required=True)
    crl.add_argument("--root-pin", required=True)
    crl.add_argument("--out", type=Path, required=True)
    crl.add_argument("--previous", type=Path)
    crl.add_argument("--revoke-cert", type=Path, action="append", default=[])

    receive = commands.add_parser(
        "receive", help="Receive one package over mutual TLS 1.3"
    )
    receive.add_argument("--host", default="127.0.0.1")
    receive.add_argument("--port", type=int, default=8443)
    receive.add_argument("--cert", type=Path, required=True)
    receive.add_argument("--key", type=Path, required=True)
    receive.add_argument("--root-cert", type=Path, required=True)
    receive.add_argument("--root-pin", required=True)
    receive.add_argument("--crl", type=Path, required=True)
    receive.add_argument(
        "--allow-client",
        required=True,
        help="Expected sender certificate SHA-256 fingerprint",
    )
    receive.add_argument("--output-dir", type=Path, required=True)

    send = commands.add_parser("send", help="Send one package over mutual TLS 1.3")
    send.add_argument("package", type=Path)
    send.add_argument("--host", required=True)
    send.add_argument("--port", type=int, default=8443)
    send.add_argument("--cert", type=Path, required=True)
    send.add_argument("--key", type=Path, required=True)
    send.add_argument("--root-cert", type=Path, required=True)
    send.add_argument("--root-pin", required=True)
    send.add_argument("--crl", type=Path, required=True)
    send.add_argument(
        "--expect-server",
        required=True,
        help="Expected server certificate SHA-256 fingerprint",
    )
    gui = commands.add_parser("gui", help="Open the graphical interface")
    gui.add_argument("--smoke", action="store_true", help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Return 0 for success, 1 for rejected inputs; argparse handles usage."""
    args = _parser().parse_args(argv)
    try:
        if args.command == "gui":
            from securedoc.gui.desktop import launch

            launch(smoke=args.smoke)
        elif args.command == "fingerprint":
            print(root_fingerprint(args.cert))
            print("Parsing is NOT trust. Confirm this pin via an independent channel.")
        elif args.command == "init-ca":
            password = getpass.getpass("New CA key password (12+ characters): ")
            print(
                "Root fingerprint:",
                initialize_ca(args.key, args.cert, password, args.crl),
            )
            print("Record and verify this fingerprint via an independent channel.")
        elif args.command == "issue":
            root_password = getpass.getpass("CA key password: ")
            password = getpass.getpass("New identity key password (12+ characters): ")
            issue_identity(
                args.root_key,
                args.root_cert,
                args.root_pin,
                root_password,
                args.key,
                args.cert,
                password,
                name=args.name,
                organization=args.organization,
            )
            print(
                "Certificate issued; issuance alone does not establish identity trust."
            )
        elif args.command == "seal":
            password = getpass.getpass("Signer key password: ")
            protect_file(
                args.source,
                args.destination,
                args.signer_key,
                args.signer_cert,
                args.recipient_cert,
                args.root_cert,
                args.root_pin,
                password,
                crl_path=args.crl,
            )
            print("Signed and encrypted package saved.")
        elif args.command == "open":
            password = getpass.getpass("Recipient key password: ")
            name = recover_file(
                args.source,
                args.destination,
                args.recipient_key,
                args.recipient_cert,
                args.root_cert,
                args.root_pin,
                password,
                crl_path=args.crl,
            )
            print(f"Verified and decrypted. Package document name: {name!r}")
        elif args.command == "verify":
            result = verify_file(
                args.package,
                args.root_cert,
                args.root_pin,
                crl_path=args.crl,
                expected_signer=args.signer_fingerprint,
            )
            print("Signature and current certificate trust verified.")
            print("Signer:", result.signer_subject)
            print("Signer fingerprint:", result.signer_fingerprint)
            print("Package filename:", result.filename)
            print("Recipient fingerprint:", result.recipient_fingerprint)
            print("The encrypted payload was not decrypted or GCM-checked.")
        elif args.command == "publish-crl":
            password = getpass.getpass("CA key password: ")
            publish_crl(
                args.root_key,
                args.root_cert,
                args.root_pin,
                password,
                args.out,
                previous_path=args.previous,
                revoke_paths=tuple(args.revoke_cert),
            )
            print("Signed CRL saved. Distribute it through a trusted channel.")
        elif args.command == "receive":
            password = getpass.getpass("Server identity key password: ")
            args.output_dir.mkdir(parents=True, exist_ok=True)
            root = _pinned_root(args.root_cert, args.root_pin)
            revoked = read_revocations(args.crl, root, args.root_pin)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind((args.host, args.port))
                listener.listen(1)
                print(f"Waiting for one TLS 1.3 package on {args.host}:{args.port}...")
                path, fingerprint = receive_once(
                    listener,
                    args.cert,
                    args.key,
                    password,
                    root,
                    args.root_pin,
                    revoked,
                    args.allow_client,
                    args.output_dir,
                )
            print("Verified sender and package; received:", path)
            print("Sender fingerprint:", fingerprint)
        elif args.command == "send":
            password = getpass.getpass("Sender identity key password: ")
            root = _pinned_root(args.root_cert, args.root_pin)
            revoked = read_revocations(args.crl, root, args.root_pin)
            fingerprint = send_package(
                args.host,
                args.port,
                args.package,
                args.cert,
                args.key,
                password,
                root,
                args.root_pin,
                revoked,
                args.expect_server,
            )
            print("Package delivered over TLS 1.3 to pinned server:", fingerprint)
    except (SecureDocError, OSError, ImportError) as exc:
        print(f"SecureDoc error: {exc}", file=sys.stderr)
        return 1
    return 0
