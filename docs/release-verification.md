# Release verification specification (normative)

This document is the single source of truth for how `agy-unlock-analog`
release artifacts are authenticated. Two independent implementations enforce
it and are kept equivalent by tests, not by hope:

- `tools/verify_release.py` — the canonical verifier. It is embedded
  **verbatim** into `install.ps1` and `install.sh` (enforced byte-for-byte by
  `tests/test_installer_scripts.py`).
- the release-integrity section of `patcher.py` — used by the patcher's
  self-update. `tests/test_manifest.py` runs **identical fixtures** through
  both parsers and requires identical verdicts.

## 1. Trust boundaries

Two different questions must not be conflated:

1. **Bootstrapper integrity** — is the installer script (`install.ps1`,
   `install.sh`, `install.cmd`) the file the user intended to run? The
   bootstrap scripts are fetched over HTTPS from GitHub by the user (or run
   from a local checkout). Their integrity is guaranteed by TLS plus the
   user reviewing the one-liner. **A signed manifest does NOT authenticate
   the installer that carries it** — the manifest is verified *by* the
   installer, which must itself be obtained over a trusted channel. No claim
   is made here beyond that.
2. **Release artifact integrity** — is the downloaded `patcher.py` /
   `agy-unlock-analog.exe` the artifact the maintainer released? This is
   what the Ed25519-signed manifest provides: an attacker who controls the
   download source (but not the signing key) cannot produce an artifact the
   installers or the self-updater will accept.

A checksum fetched from the same source as the artifact (e.g. the GitHub
API `digest` field) is **not** a substitute for a signature and is not used
as a basis for trust anywhere in this project.

## 2. Version format

Two forms exist, both strict:

- **Release tag**: `vMAJOR.MINOR.PATCH` — e.g. `v2.4.6`. This is the only
  tag format produced by this project. `MAJOR`, `MINOR`, `PATCH` are
  decimal digits, no leading zeros, each at most `2^31-1` (portable int32
  bound).
- **Patcher `VERSION`**: `MAJOR.MINOR.PATCH-analog` (the `-analog` literal
  suffix is part of the project identity).

Anything else is **rejected with an error**, never silently coerced to
zero: `v1.2`, `1.2`, `v1.2.3-beta`, `v1.2.3+build`, `v1..3`, `v1.x.3`,
`01.2.3`, the empty string, strings with surrounding whitespace, and
components exceeding `2^31-1`.

Downgrade prevention: an update is accepted only if
`(MAJOR, MINOR, PATCH)` of the release tag is strictly greater than the
running version. Equal or older ⇒ refusal.

## 3. Manifest format v1

A manifest is a UTF-8 text file `manifest.txt`, accompanied by
`manifest.sig` (raw 64-byte Ed25519 signature over the **exact bytes** of
`manifest.txt`).

```
AGY-UNLOCK-MANIFEST v1
version: vX.Y.Z
file: patcher.py sha256:<64 lowercase hex>
file: agy-unlock-analog.exe sha256:<64 lowercase hex>
```

Rules — all of them mandatory, violations mean rejection:

- strict UTF-8 decoding; no BOM (`EF BB BF`), no NUL bytes, no CR bytes;
  LF line endings only; the final byte must be LF;
- line 1 must be exactly `AGY-UNLOCK-MANIFEST v1`;
- exactly one `version: vX.Y.Z` line; the value must be a valid release
  tag and must equal the release tag being installed **byte-for-byte**;
- one or more `file: <name> sha256:<digest>` lines;
- `<name>`: 1–8 path segments joined by `/`, each segment 1–64 chars
  matching `[A-Za-z0-9][A-Za-z0-9._-]*`, no trailing dot or space, no
  Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..9`,
  `LPT1..9`, case-insensitively, also with extensions), total length ≤ 255;
  names are unique **case-insensitively** (Windows target); `\` is
  forbidden; `.`/`..` segments are impossible by the grammar;
- `<digest>`: `sha256:` followed by exactly 64 lowercase hex characters;
- no blank lines, no lines with leading/trailing whitespace, no unknown
  lines — there is no permissive parsing;
- maximum manifest size: **64 KiB**; signature file: exactly 64 bytes.

## 4. Ed25519 verification rules

Verification uses the audited `cryptography` library (OpenSSL) exclusively.
There is **no custom curve implementation and no fallback**: if the library
is missing, verification fails closed with an explicit message.

The wrapper additionally enforces up front (cheap integer checks; the
library is also strict — verified by `tests/test_ed25519.py`, which
constructs real forgeries for the small-order cases):

- public key and signature are exactly 32 / 64 bytes;
- public key is not a small-order or neutral point (all 8 canonical
  torsion encodings plus the non-canonical sign-bit variants of the y=1
  and y=p−1 points are rejected — forgery under such keys is trivial);
- public key and `R` encodings are canonical (`y < p`);
- `S < L`.

Accepted: RFC 8032 §7.1 test vectors (see `tests/test_ed25519.py`).

## 5. Public key provisioning

All four copies carry the same constant:

| File | constant |
|---|---|
| `patcher.py` | `_RELEASE_PUBKEY_HEX` |
| `tools/verify_release.py` | `KEY_HEX` |
| `install.ps1` | embedded verifier `KEY_HEX` |
| `install.sh` | embedded verifier `KEY_HEX` |

Until provisioned they contain the **placeholder** — 64 zero hex chars.
This is a **reserved invalid production value**, *not* an Ed25519
neutral-point encoding (the neutral point of Ed25519 has a different
encoding; the placeholder is simply a value that was agreed never to be a
valid production key). Fail-closed behavior does not rely on the key being
cryptographically unusable: `verify()` performs an **explicit placeholder
check BEFORE any signature verification** and refuses immediately while the
embedded key equals the placeholder. Consequently no unsigned or dev
fallback exists, and no artifact can be installed until the key is
provisioned. `tests/test_installer_scripts.py` asserts all four copies are
identical.

### Provisioning procedure (maintainer, offline)

1. Generate the signing key **offline** (this project deliberately ships
   no key-generation code):
   ```sh
   python -c "import secrets,sys; sys.stdout.buffer.write(secrets.token_bytes(32))" > signing-key.seed
   ```
   `signing-key.seed` holds the 32-byte Ed25519 seed. Store it securely
   (password manager / offline medium). **Never commit it.**
2. Derive the public key:
   ```sh
   python -c "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as K; \
   print(K.from_private_bytes(open('signing-key.seed','rb').read()).public_key().public_bytes_raw().hex())"
   ```
3. Replace the placeholder (64 `00`s) with the printed 64 hex chars in
   **all four files at once** (see table above). `tools/sign_release.py`
   refuses to produce artifacts if the four copies disagree.
4. Sign a release:
   ```sh
   python tools/sign_release.py --tag vX.Y.Z --key-file signing-key.seed \
       --file patcher.py=patcher.py \
       --file agy-unlock-analog.exe=dist/agy-unlock-analog.exe --out .
   ```
5. Commit `manifest.txt` and `manifest.sig` at the release tag **and**
   upload them as release assets. Installers and the self-updater fetch
   them from either source; the patcher's self-update uses the git tree at
   the tag (`raw.githubusercontent.com/<repo>/<tag>/manifest.txt`), so the
   manifest must be in the tree even when the GitHub API is unreachable.
6. Sanity-check on a clean machine: `python tools/verify_release.py
   --manifest manifest.txt --signature manifest.sig --tag vX.Y.Z
   --file patcher.py=patcher.py`.

The placeholder is *invalid for production verification by design*: until
step 3 is done, every install and every self-update refuses with an
explicit error. That is the intended state of this repository until the
maintainer provisions a real key.

The production verifier CLI (`tools/verify_release.py`, and the copies
embedded in the installers) has **no flag to override the trust anchor**:
it always verifies with the key embedded in the file. A different key may
only be supplied programmatically, via the internal Python API
(`verify(..., key_hex=...)` / `ed25519_verify(...)`), which unit tests use.

## 6. Download limits

| what | limit |
|---|---|
| manifest.txt | 64 KiB, plus a 180 s total read deadline |
| manifest.sig | 1 KiB, same deadline |
| patcher.py artifact | 8 MiB, same deadline |
| agy-unlock-analog.exe artifact | 256 MiB, same deadline |
| empty responses | always rejected |

HTTP errors, invalid UTF-8, missing files, oversized bodies and timeouts
are all hard installation failures.

## 7. Installer behavior

Both `install.ps1` (Windows) and `install.sh` (Linux/macOS):

1. refuse immediately while the public key is the placeholder;
2. require Python 3 and the `cryptography` module (no silent fallback);
3. fetch manifest.txt + manifest.sig (local directory or network, bounded);
4. verify signature → strict manifest parse → version/tag equality →
   sha256 of each artifact against the manifest;
5. install only after verification passes; print where the file went and
   that signature+hash verification succeeded;
6. **never run the patcher automatically** and **never kill Antigravity or
   language_server processes** — patching is a separate explicit step the
   user performs (`agy-unlock-analog` interactive menu or
   `agy-unlock-analog unlock ...`).

`install.cmd` is a thin shim that only delegates to `install.ps1`; it
contains no parallel trust logic and no auto-run behavior.
