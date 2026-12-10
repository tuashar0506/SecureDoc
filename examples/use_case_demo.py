"""Run three simulated SecureDoc workflows and two safe rejection checks.

All test identities and documents stay in memory. No keys or real records are
written by this demonstration.
"""

import json

from cryptography.hazmat.primitives.asymmetric import rsa

from securedoc.crypto.certificates import (
    certificate_fingerprint,
    create_root_ca,
    issue_user_certificate,
)
from securedoc.crypto.documents import open_document, seal_document, verify_document
from securedoc.security.revocation import issue_crl, validate_crl
from securedoc.utils.exceptions import DocumentError


def main() -> None:
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    root = create_root_ca(root_key)
    root_pin = certificate_fingerprint(root)
    initial_crl = issue_crl(root, root_key, root_pin)
    revoked = frozenset(
        entry.serial_number for entry in validate_crl(initial_crl, root, root_pin)
    )

    roles = {
        "Registrar": "Student",
        "Small Business": "Contractor",
        "Laboratory": "Patient",
    }
    identities = {}
    for name in {person for pair in roles.items() for person in pair}:
        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cert = issue_user_certificate(
            root, root_key, key.public_key(), common_name=name, organization="Demo"
        )
        identities[name] = key, cert

    scenarios = (
        (
            "Student record",
            "Registrar",
            "Student",
            "SIMULATED: grades and enrolment details",
        ),
        (
            "Small business agreement",
            "Small Business",
            "Contractor",
            "SIMULATED: agreed scope, price and delivery date",
        ),
        (
            "Laboratory result",
            "Laboratory",
            "Patient",
            "SIMULATED: sample ID, test name and result",
        ),
    )
    packages = []
    for filename, sender, recipient, text in scenarios:
        sender_key, sender_cert = identities[sender]
        recipient_key, recipient_cert = identities[recipient]
        package = seal_document(
            text.encode(),
            filename + ".txt",
            sender_key,
            sender_cert,
            recipient_cert,
            root,
            root_pin,
            revoked_serials=revoked,
        )
        verify_document(
            package,
            root,
            root_pin,
            revoked_serials=revoked,
            expected_signer=certificate_fingerprint(sender_cert),
        )
        recovered_name, recovered = open_document(
            package,
            recipient_key,
            recipient_cert,
            root,
            root_pin,
            revoked_serials=revoked,
        )
        assert recovered_name == filename + ".txt" and recovered.decode() == text
        print(f"PASS {filename}: signed, encrypted and opened by {recipient}.")
        packages.append((package, sender_cert))

    original, sender_cert = packages[0]
    body = json.loads(original)
    body["filename"] = "changed.txt"
    try:
        verify_document(
            json.dumps(body).encode(), root, root_pin, revoked_serials=revoked
        )
    except DocumentError:
        print("PASS altered package: signature rejected.")
    else:
        raise AssertionError("Modified package unexpectedly verified.")

    revoked_crl = issue_crl(root, root_key, root_pin, revoked=(sender_cert,))
    current_revoked = frozenset(
        entry.serial_number for entry in validate_crl(revoked_crl, root, root_pin)
    )
    try:
        verify_document(original, root, root_pin, revoked_serials=current_revoked)
    except DocumentError:
        print("PASS revoked signer: package rejected under the updated CRL.")
    else:
        raise AssertionError("Revoked signer unexpectedly verified.")


if __name__ == "__main__":
    main()
