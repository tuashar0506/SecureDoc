# SecureDoc Nepal

**Educational document signing and encryption with a CLI and Qt desktop GUI.**

ST6051CEM Practical Cryptography coursework, **not audited or suitable for real
secrets**. Windows/macOS compatibility and packaged GUI launches must be checked
on native hardware before relying on them; a workflow file is not a test result.

## Feature status

| Status | Capability |
| --- | --- |
| Implemented and locally tested | Password-encrypted RSA-3072 keys; X.509 local root and user issuance; SHA-256 root fingerprint pinning; signed, expiring X.509 CRLs enforced during signing, verification and opening; RSA-PSS/SHA-256 package signatures with a verify-only workflow; fresh AES-256-GCM document encryption and RSA-OAEP/SHA-256 recipient key wrapping; bounded `.sdoc` parser; exclusive file writes; mutual TLS 1.3 package transfer with certificate pins, fresh challenges and duplicate-package rejection |
| Implemented, native display unverified on this host | PySide6/Qt Widgets desktop interface with native System mode, explicit light/dark modes, bundled Lucide/Tabler/Heroicons SVGs, and the same shared workflows; Wayland is preferred in detected Wayland sessions |
| Locally checked offscreen, native display unverified | Linux PyInstaller GUI and CLI bundles built and smoke-tested with temporary host libraries outside the repository; Windows/macOS builds and full native GUI workflows still need verification; tag-triggered **draft prereleases only** |
| Not implemented | Online identity verification or online CRL freshness, true forward secrecy for documents stored in `.sdoc`, multi-recipient encryption, CA key rotation, native code signing/notarization, and an interactive transfer page in the GUI |

Certificate issuance, a valid document signature, and a selected root fingerprint
**do not prove** who actually used a key, that a root was honestly distributed,
or that a certificate has not been revoked. No legal non-repudiation is claimed.
TLS 1.3 transfer uses a fresh ephemeral handshake and no session tickets or
early data, providing forward secrecy for that connection. Static RSA file
encryption does **not** provide forward secrecy for saved `.sdoc` files. The format is
one signed and encrypted document for one recipient; metadata (original filename,
sender certificate and recipient fingerprint) is **visible** in the package,
though signed and authenticated. Do not commit generated keys, certificates,
documents, `.sdoc` files or audit data.

## Video demonstration

The [SecureDoc coursework demo](docs/SecureDoc_Demo.mp4) shows certificate
issuance, signing and encryption, verification, transfer over TLS 1.3, and
rejected tampering, untrusted certificates, replay, and revocation. It uses
synthetic identities and documents. To reproduce the command-line workflow,
run `python -m examples.coursework_cli_demo` from the repository root.

## Quick start for beginners

The desktop app opens a polished dashboard with Protect, Open/Verify, Certificates, and Session Activity pages. It includes Dark/Light themes, drag-and-drop file selection, a public-certificate viewer, optional expected-signer checks, and quick access to the demo folder and fingerprints. Use the [beginner quick-start guide](docs/QUICK_START.md) for setup steps. Click **Run the complete sample** to create practice identities, protect a sample, check its signature, and open it. For detailed controls, click **Open advanced tools**.

## Installation

Use Python 3.11+; `requirements.txt` installs PySide6-Essentials (Qt Widgets)
for the GUI. Linux needs working Qt display libraries and an X11 or Wayland
desktop session. The CLI itself does not need a display. In Fish:

```fish
cd ~/securedoc-nepal
source .venv/bin/activate.fish  # if the environment already exists
python -m pip install -r requirements.txt
python app.py --help
python app.py gui
```

If there is no `.venv`, create one with `python3 -m venv .venv` first. For Bash,
use `source .venv/bin/activate`; for Windows PowerShell, use
`.\.venv\Scripts\Activate.ps1`. `python app.py` also launches the GUI.
On Linux Wayland sessions, the GUI prefers Qt's Wayland plugin (with XCB as a
fallback if the plugin is unavailable). It respects an existing
`QT_QPA_PLATFORM` setting. `QT_QPA_PLATFORM=xcb python app.py gui` explicitly
uses XWayland if needed. Qt display/library errors mean the host needs native
Qt runtime libraries and a working display. There is no configured application data
directory or auto-saved password: file paths are explicitly chosen by users.

## CLI quick start

Every key password is entered interactively with `getpass`; **never** put it in
shell arguments or scripts. Save files outside the repository, for example in
your home directory. The commands below assume the shell is in a directory for
**new, unused** output paths. Replace `PIN` with a 64-character hex SHA-256
root fingerprint confirmed through a trusted *independent* channel.

```sh
python app.py init-ca --key root.key --cert root.pem --crl root.crl
python app.py fingerprint root.pem
python app.py issue --root-key root.key --root-cert root.pem --root-pin PIN --name Alice --organization Demo --key alice.key --cert alice.pem
python app.py issue --root-key root.key --root-cert root.pem --root-pin PIN --name Bob --organization Demo --key bob.key --cert bob.pem
python app.py seal report.txt report.sdoc --signer-key alice.key --signer-cert alice.pem --recipient-cert bob.pem --root-cert root.pem --root-pin PIN --crl root.crl
python app.py verify report.sdoc --root-cert root.pem --root-pin PIN --crl root.crl
python app.py open report.sdoc restored.txt --recipient-key bob.key --recipient-cert bob.pem --root-cert root.pem --root-pin PIN --crl root.crl
```

`verify` checks the signature and current signer trust without decrypting. It
does not test the encrypted payload's AES-GCM tag. To revoke an identity, keep
the current CRL and publish a new versioned file:

```sh
python app.py publish-crl --root-key root.key --root-cert root.pem --root-pin PIN --previous root.crl --revoke-cert alice.pem --out root-2.crl
```

Pass the new CRL to each `seal`, `verify` and `open` command. Distribute the
latest CRL through a trusted channel; a valid older list can be replayed before
it expires. CRL validity is at most seven days.

`send` and `receive` transfer one `.sdoc` package over mutually authenticated
TLS 1.3. The receiver binds to `127.0.0.1` by default and accepts one transfer.
Share peer certificate fingerprints through an independent trusted channel.
Use the sender's fingerprint for `--allow-client` and the server's fingerprint
for `--expect-server`:

```sh
python app.py receive --cert bob.pem --key bob.key --root-cert root.pem --root-pin PIN --crl root.crl --allow-client ALICE_CERT_FINGERPRINT --output-dir received
python app.py send report.sdoc --host 127.0.0.1 --cert alice.pem --key alice.key --root-cert root.pem --root-pin PIN --crl root.crl --expect-server BOB_CERT_FINGERPRINT
```

The receiver requires the package signer to match the authenticated TLS client
and stores the package under a content-derived filename. A fresh challenge is
used for each connection. This is a one-shot demo, not a public file service.

Use `python app.py <command> --help` for individual options. The default
desktop screen is Easy mode: run the complete example with one demo password,
then use the buttons to protect, open, or check your own package. Click
**Advanced tools** to use the detailed five-page interface. That interface uses
a signed CRL for signing, opening, and verify-only checks. Its "Show file
fingerprint" button does not establish trust; independently confirm the pin
before entering it. All saved outputs refuse to overwrite existing
files, including decrypted documents. A package is limited to a 16 MiB
plaintext and a 24 MiB `.sdoc` file; both CLI and GUI use the same bounds.
The Appearance selector defaults to System: Qt keeps the desktop's native
controls, palette and font while the custom navigation follows its colors.
Light and Dark override the palette for the current session only. File
operations run off the UI thread; close waits for an active operation to
finish. Icons are bundled Lucide (ISC), Tabler and Heroicons (MIT) SVGs (see
`securedoc/gui/icons/LICENSE*`), never fetched at runtime. PySide6-Essentials
is LGPLv3-licensed; the project code remains MIT-licensed. The layout follows
[Qt's accessibility guidance](https://doc.qt.io/qt-6/accessible.html) on
keyboard navigation, labels, and contrast; native assistive-technology and
platform appearance still need testing.
See [desktop UI decisions and verification](docs/GUI.md) for design sources
and native testing limits.

**Protect your environment:** Use strong, unique key passwords, separate
storage/backups for the CA key, and secure file permissions. On POSIX, encrypted
keys and recovered plaintext are created mode `0600`. Windows permissions
depend on the account and filesystem ACLs. A wrong password, wrong identity,
untrusted pin, invalid signature, malformed package or failed AES-GCM tag
rejects the open operation before any decrypted output is written.

## Security design and limitations

The `.sdoc` JSON has a strict field set, version, bounded lengths and duplicate
key rejection. Sender certificate, recipient fingerprint, nonce, encrypted AES
key and filename are signed with RSA-PSS/SHA-256 along with the AES-GCM
ciphertext. Metadata is also AES-GCM additional authenticated data. The random
AES-256 key is wrapped to the recipient with RSA-OAEP/SHA-256. Opening checks
the caller-supplied root fingerprint and the root's self-signature, certificate
dates/usage, issuer signature and signing certificate, then checks the package
signature and decrypts. This is **local cryptographic validation**, not a
complete PKI trust service: the CA's real-world vetting and online CRL freshness
are out of scope. For the issuance model see [docs/PKI.md](docs/PKI.md); for build limits see
[docs/CI.md](docs/CI.md) and [SECURITY.md](SECURITY.md).

The one-shot `send` and `receive` commands use mutual TLS 1.3 and a one-use
server challenge. TLS record sequence numbers reject record replay; the
challenge rejects stale application frames; a content hash rejects receiving
the exact same package twice in one output directory. The receiver accepts one
package and exits. It binds to loopback by default. Static RSA wrapping still
means a compromised recipient key can decrypt previously captured `.sdoc`
files. There is no online CRL freshness, multi-recipient support, CA key
rotation, OS trust-store integration, keychain, or legal identity guarantee.
File metadata may reveal who is communicating. An already-compromised device,
weak password, compromised CA or dishonest trusted pin defeats protections.

## Tests and development

```sh
python -m pytest -v
python -m pytest --cov=securedoc --cov-report=term-missing
python -m ruff check .
python -m black --check .
```

Tests generate temporary keys and files; no real private keys or fixtures are
tracked. Offscreen widget tests are skipped when Qt host libraries are absent.
A Linux development Dockerfile supports **headless CLI/core tests only**.
`docker build -t securedoc-nepal:dev .` then
`docker run --rm --network none securedoc-nepal:dev python -m pytest -v`
runs those tests; the default container command prints CLI help, not a GUI.
GitHub CI defines a native OS/Python matrix. Native packaging is defined in
`.github/workflows/native-build.yml` (Python 3.13), using `scripts/build.py`;
it builds a GUI and a separate console CLI. Tag builds create **unpublished
draft prereleases**, never an automatic public release. See
[docs/CI.md](docs/CI.md) for evidence requirements and platform limitations.
Do not claim Windows/macOS execution merely because workflows exist.

## Project structure

`securedoc/crypto/` implements certificates and package cryptography;
`security/` validates an explicitly pinned direct-issuer chain; `services/`
owns file workflows, shared by `cli.py` and `gui/desktop.py`. `tests/` contains
positive and adversarial tests, including CRL and local TLS transfer checks.
`examples/use_case_demo.py` exercises three simulated workflows and rejection
cases. `app.py` starts the GUI or CLI, `cli_entry.py`
is the native console bundle entry point, and `scripts/build.py` prepares
isolated native archives. No mutable data is saved next to an executable.

Run `python -m examples.coursework_cli_demo` for a complete temporary CLI
walkthrough. It creates synthetic identities and documents in a temporary
directory, demonstrates rejected signature, trust, peer-pin, replay and
revocation cases, and removes the temporary key material when it exits.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). This
project uses the [MIT License](LICENSE). Do not upload keys or documents to
issues, CI artifacts or releases.
