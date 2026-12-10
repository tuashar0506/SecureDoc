# SecureDoc security model

## Purpose and trust assumptions

SecureDoc demonstrates local document signing, encryption and one-shot file
transfer. It assumes users obtain the root certificate fingerprint and each
peer fingerprint through an independent trusted channel. An administrator
issues identity certificates and distributes the latest signed certificate
revocation list (CRL). Certificate names are labels supplied to the local CA;
issuance does not prove a person's legal identity.

The project is a coursework prototype, not an audited product. It does not
make a legal non-repudiation claim. A compromised endpoint, CA private key,
weak key password, or dishonest fingerprint distribution can defeat the
protections described here.

## Cryptographic design

Private RSA-3072 or stronger keys are generated with the maintained
`cryptography` package and stored as password-encrypted PKCS#8 PEM. A local
RSA CA issues X.509 user certificates. Trust checks require a manually pinned
SHA-256 root fingerprint, direct issuer signature, validity dates, RSA key
strength, certificate constraints and the required key usage.

For each `.sdoc` file, SecureDoc generates a fresh AES-256 key and 96-bit
nonce. AES-GCM encrypts the document and authenticates package metadata as
additional authenticated data. RSA-OAEP with SHA-256 wraps the AES key to one
recipient. The sender signs the canonical package fields and ciphertext with
RSA-PSS and SHA-256. A recipient verifies trust and signature before
decryption; a failed GCM tag prevents plaintext output. The verify-only action
checks the package signature and current signer trust without a recipient
private key. It does not decrypt or validate the AES-GCM tag.

The CA publishes a signed X.509 CRL with an incrementing CRL number and at
most seven days of validity. Signing, verify-only checks, opening and TLS
transfer reject a certificate whose serial appears in the current CRL.
Distribution is manual. Since there is no online responder or shared stored
CRL-number state, a still-valid older CRL can be replayed before expiry.

## Communication and attack controls

The CLI's one-shot transfer mode requires TLS 1.3 and client certificate
authentication. Both peers load the pinned local CA, validate the peer
certificate against the current CRL, and compare the certificate's SHA-256
fingerprint with an independently supplied expected value. An untrusted
certificate substitution or wrong peer pin fails before package delivery.

Each connection uses a fresh TLS context, TLS 1.3 only, no session tickets
and no early data. TLS 1.3's ephemeral key agreement protects that live
connection's past traffic if a long-term certificate key is later exposed.
This property applies to network transfer only. Stored `.sdoc` files use
static RSA key wrapping, so a later compromise of the recipient's RSA private
key could expose previously captured files.

The receiver issues a fresh 256-bit challenge after TLS authentication. The
client must return it in its single package frame. TLS record sequence numbers
and authentication tags reject replayed or altered records; the per-connection
challenge rejects stale application frames. The receiver also refuses to
write the same package digest twice in its output directory. It accepts one
package per process run. This is not a general message queue or a network
service hardened for public exposure.

## Use cases

1. **Student records:** a simulated registrar signs and encrypts an enrolment
   or grade record for a student. The signature detects modification and the
   recipient key controls access to the contents.
2. **Small-business agreements:** a simulated business owner signs a service
   agreement and encrypts it for a contractor. The recipient can verify the
   sender certificate and detect changes before relying on the file.
3. **Laboratory results:** a simulated laboratory signs a sample report and
   encrypts it for a patient. The sample workflow limits exposure during
   transfer and detects changes. It must not be used for actual health data.

`examples/use_case_demo.py` creates synthetic identities and content in memory
to exercise these flows, modified-package rejection and revoked-certificate
rejection. It writes no private keys or records.

## Known limits

- The local CA does not independently verify names or organizations.
- CRL distribution and rollback detection remain manual; root compromise needs
  an out-of-band trust change.
- `.sdoc` metadata includes the original filename, sender certificate and
  recipient fingerprint. These fields are signed, not hidden.
- Static RSA encryption for stored documents does not provide forward secrecy.
- The network receiver is one-shot, has no interactive GUI and should be run
  on a trusted network with a deliberate bind address and firewall policy.
- Multi-recipient files, OS trust-store integration, online identity checks,
  CA key rotation and independent identity proof are outside this prototype.
