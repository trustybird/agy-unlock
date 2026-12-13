#!/bin/sh
# agy-unlock-analog installer (Linux/macOS)
#
# Installs ONLY a cryptographically verified patcher.py:
#   - manifest.txt is signed with Ed25519; the public key is embedded in the
#     verifier below and is IDENTICAL in all copies (patcher.py,
#     tools/verify_release.py, install.ps1, install.sh) - the sameness is
#     enforced by tests/test_installer_scripts.py;
#   - strict manifest format; manifest version must equal the release tag;
#     patcher.py must be listed with a matching SHA256; downgrades refused;
#   - the same trust model for LOCAL (files next to the script) and REMOTE
#     (downloaded) sources: no unsigned fallback, no checksums from the
#     download source as a substitute for signature.
# Specification: docs/release-verification.md.
#
# This installer NEVER runs the patcher and NEVER kills Antigravity or
# language_server processes. Patching is a separate, explicit step.
#
# One-line install:
#   curl -fsSL https://raw.githubusercontent.com/Ivan-Mor/agy-unlock/main/install.sh | sh
# Local (offline release dir next to this script):
#   patcher.py + manifest.txt + manifest.sig next to install.sh AND
#   AGY_ANALOG_RELEASE_TAG=vX.Y.Z  (the manifest version must equal it)
# Overrides:
#   AGY_ANALOG_REPO='owner/name'        repo to install from
#   AGY_ANALOG_RELEASE_TAG=vX.Y.Z       skip the GitHub API
#   AGY_ANALOG_BASE_URL=https://host    artifact base instead of raw.githubusercontent
set -eu

DEFAULT_REPO="Ivan-Mor/agy-unlock"
REPO="${AGY_ANALOG_REPO:-$DEFAULT_REPO}"
BIN_NAME="agy-unlock-analog"
BINDIR="$HOME/.local/bin"
SRC_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || pwd)"

err() { printf 'error: %s\n' "$*" >&2; exit 1; }

os=$(uname -s 2>/dev/null || echo unknown)
case "$os" in
  Linux|Darwin) ;;
  *) err "unsupported OS: $os (on Windows use install.ps1 / install.cmd)" ;;
esac

# ---------------------------------------------------------------------------
# The release verifier: tools/verify_release.py embedded VERBATIM between the
# marker lines. Regenerate with:  python tools/embed_verifier.py
# The block is the single source of both the parsing rules and the public key.
# ---------------------------------------------------------------------------
WORK="$(mktemp -d 2>/dev/null || err 'mktemp failed')"
trap 'rm -rf "$WORK"' EXIT
VF="$WORK/verify_release.py"
cat > "$VF" <<'__AGY_VERIFIER_EOF__'
# >>> agy-release-verifier v1 (keep byte-identical to tools/verify_release.py)
#!/usr/bin/env python3
"""Release artifact verifier for agy-unlock-analog (canonical implementation).

This exact file is embedded VERBATIM into install.ps1 and install.sh (verified
byte-for-byte by tests/test_installer_scripts.py). Do not edit one copy without
the others. The same rules exist inside patcher.py for its self-update path;
equivalence of the two parsers is enforced by tests/test_manifest.py running
identical fixtures through both.

CLI:
  verify_release.py --manifest PATH --signature PATH --tag vX.Y.Z
                     [--file NAME=PATH ...] [--require-newer-than VERSION]

The CLI ALWAYS verifies with the public key embedded in this file (KEY_HEX);
there is deliberately NO CLI flag to override the trust anchor. A test key
may only be supplied through the internal Python API:
verify(..., key_hex=...) / ed25519_verify(...).

Exit codes: 0 = verified, 1 = refused. Fail-closed everywhere:
  - the embedded public key is a placeholder (64 zero hex chars) until
    provisioned -> every verification FAILS (see docs/release-verification.md);
  - no `cryptography` library -> FAIL (no custom crypto fallback, ever);
  - any structural defect, hash mismatch, tag mismatch or downgrade -> FAIL.

Manifest format v1 (normative spec: docs/release-verification.md):
  - strict UTF-8, no BOM, no NUL, no CR, LF line endings, final byte is LF;
  - first line exactly "AGY-UNLOCK-MANIFEST v1";
  - exactly one "version: vX.Y.Z" line, byte-identical to the release tag;
  - one or more "file: <name> sha256:<64 lowercase hex>" lines, unique names
    (case-insensitively), no traversal, no Windows-reserved segments;
  - nothing else. No permissive parsing.
"""
import argparse
import hashlib
import re
import sys

# PLACEHOLDER public key for release signing: 64 zero hex chars. This is a
# RESERVED INVALID PRODUCTION value (NOT an Ed25519 neutral-point encoding).
# Refusal is guaranteed by the EXPLICIT placeholder check in verify(), which
# runs BEFORE any signature verification, so until the real key is
# provisioned (see docs/release-verification.md) every artifact
# install/update must fail closed. There is intentionally NO dev fallback.
# When provisioning, replace this string in ALL copies at once:
# patcher.py, tools/verify_release.py, install.ps1, install.sh.
# The value must be a LITERAL 64-hex string: tools/sign_release.py and
# tests/test_installer_scripts.py match it textually to compare all copies.
KEY_HEX = "0000000000000000000000000000000000000000000000000000000000000000"
PLACEHOLDER_HEX = "00" * 32

MANIFEST_HEADER = "AGY-UNLOCK-MANIFEST v1"
MANIFEST_MAX_BYTES = 64 * 1024
MANIFEST_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MANIFEST_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_MAX_PATH_SEGS = 8
WIN_RESERVED = frozenset(
    ["CON", "PRN", "AUX", "NUL"]
    + ["COM%d" % i for i in range(1, 10)]
    + ["LPT%d" % i for i in range(1, 10)])

VER_COMPONENT_MAX = 2 ** 31 - 1
VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-analog)?$")
TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")

ED25519_L = 2 ** 252 + 27742317777372353535851937790883648493
ED25519_P = 2 ** 255 - 19

# Every small-order point encoding (order dividing 8), canonical ones plus the
# non-canonical sign-bit variants of the y=1/y=p-1 points. Forgery under such
# keys is trivial, so they are rejected outright. Derived from the curve
# definition; the derivation is re-run by tests/test_ed25519.py.
ED25519_SMALL_ORDER_HEX = frozenset((
    "01" + "00" * 31,
    "01" + "00" * 30 + "80",
    "00" * 32,
    "00" * 31 + "80",
    "ec" + "ff" * 30 + "7f",
    "ec" + "ff" * 30 + "ff",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
))


class VerifyError(Exception):
    pass


def ver_core(v):
    """Strict (major, minor, patch) parse of a version/VERSION string.
    'v' optional, only literal '-analog' suffix allowed, no leading zeros,
    each component <= 2^31-1. Raises VerifyError otherwise."""
    s = str(v or "")
    if not s or s != s.strip():
        raise VerifyError("invalid version: %r" % (v,))
    m = VERSION_RE.match(s)
    if not m:
        raise VerifyError("invalid version: %r" % (v,))
    parts = []
    for g in m.groups()[:3]:
        if len(g) > 1 and g[0] == "0":
            raise VerifyError("invalid version (leading zero): %r" % (v,))
        n = int(g)
        if n > VER_COMPONENT_MAX:
            raise VerifyError("invalid version (component too large): %r" % (v,))
        parts.append(n)
    return tuple(parts)


def tag_core(tag):
    """Strict release tag parse: only 'vMAJOR.MINOR.PATCH'."""
    s = str(tag or "")
    if not TAG_RE.match(s):
        raise VerifyError("invalid release tag: %r" % (tag,))
    return ver_core(s)


def is_newer(latest, current):
    return ver_core(latest) > ver_core(current)


def ed25519_verify(pub_hex, sig, msg):
    """Strict RFC 8032 Ed25519 verification via the audited `cryptography`
    library only. No custom-crypto fallback: missing library is a hard FAIL."""
    if not isinstance(pub_hex, str):
        raise VerifyError("public key must be a hex string")
    try:
        key = bytes.fromhex(pub_hex)
    except ValueError:
        raise VerifyError("public key is not valid hex")
    if len(key) != 32:
        raise VerifyError("public key length %d != 32" % len(key))
    if len(sig) != 64:
        raise VerifyError("signature length %d != 64" % len(sig))

    def point_strict(enc, what):
        if len(enc) != 32:
            raise VerifyError("%s: bad length %d" % (what, len(enc)))
        if enc.hex() in ED25519_SMALL_ORDER_HEX:
            raise VerifyError("%s: small-order/neutral point" % what)
        y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
        if y >= ED25519_P:
            raise VerifyError("%s: non-canonical encoding" % what)

    point_strict(key, "public key")
    point_strict(sig[:32], "R")
    s = int.from_bytes(sig[32:], "little")
    if s >= ED25519_L:
        raise VerifyError("S >= L")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
    except ImportError:
        raise VerifyError(
            "the `cryptography` library is required (pip install cryptography); "
            "no fallback is permitted")
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(sig, msg)
    except Exception as e:
        raise VerifyError("signature invalid: %s" % type(e).__name__)


def manifest_check_name(name):
    if len(name) > 255:
        raise VerifyError("manifest: name too long: %r" % name)
    if "\\" in name:
        raise VerifyError("manifest: backslash in name %r" % name)
    segs = name.split("/")
    if len(segs) > MANIFEST_MAX_PATH_SEGS:
        raise VerifyError("manifest: path too deep: %r" % name)
    for seg in segs:
        if not MANIFEST_NAME_RE.match(seg):
            raise VerifyError("manifest: bad path segment %r" % seg)
        if seg.endswith(".") or seg.endswith(" "):
            raise VerifyError("manifest: bad path segment %r" % seg)
        if seg.split(".")[0].upper() in WIN_RESERVED:
            raise VerifyError("manifest: reserved device name %r" % seg)


def manifest_parse(data, expected_tag=None):
    """Strict manifest v1 parse. Raises VerifyError on any violation."""
    if len(data) > MANIFEST_MAX_BYTES:
        raise VerifyError("manifest: too large")
    if b"\x00" in data:
        raise VerifyError("manifest: NUL byte")
    if data.startswith(b"\xef\xbb\xbf"):
        raise VerifyError("manifest: UTF-8 BOM")
    if b"\r" in data:
        raise VerifyError("manifest: CR byte")
    if not data.endswith(b"\n"):
        raise VerifyError("manifest: missing final LF")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise VerifyError("manifest: invalid UTF-8: %s" % e)
    lines = text.split("\n")[:-1]
    if not lines:
        raise VerifyError("manifest: empty")
    if lines[0] != MANIFEST_HEADER:
        raise VerifyError("manifest: bad header line")
    version = None
    files = {}
    seen_lower = set()
    for line in lines[1:]:
        if not line:
            raise VerifyError("manifest: empty line")
        if line != line.strip():
            raise VerifyError("manifest: whitespace padding on line")
        if line.startswith("version: "):
            if version is not None:
                raise VerifyError("manifest: duplicate version line")
            version = line[len("version: "):]
            tag_core(version)
        elif line.startswith("file: "):
            rest = line[len("file: "):]
            parts = rest.split(" ")
            if len(parts) != 2:
                raise VerifyError("manifest: malformed file line: %r" % rest)
            name, digest = parts
            manifest_check_name(name)
            if name in files:
                raise VerifyError("manifest: duplicate file %r" % name)
            if name.lower() in seen_lower:
                raise VerifyError(
                    "manifest: case-insensitive conflict %r" % name)
            seen_lower.add(name.lower())
            if not digest.startswith("sha256:"):
                raise VerifyError("manifest: bad digest prefix: %r"
                                  % digest[:12])
            if not MANIFEST_SHA_RE.match(digest[len("sha256:"):]):
                raise VerifyError("manifest: bad sha256 for %r" % name)
            files[name] = digest[len("sha256:"):]
        else:
            raise VerifyError("manifest: unknown line: %r" % line[:40])
    if version is None:
        raise VerifyError("manifest: missing version line")
    if not files:
        raise VerifyError("manifest: no file lines")
    if expected_tag is not None and version != expected_tag:
        raise VerifyError("manifest: version %r != release tag %r"
                          % (version, expected_tag))
    return {"version": version, "files": files}


def verify(manifest_path, sig_path, tag, file_paths, require_newer_than,
           key_hex):
    """Full verification. Returns None on success, raises VerifyError."""
    try:
        manifest_bytes = open(manifest_path, "rb").read()
    except OSError as e:
        raise VerifyError("cannot read manifest: %s" % e)
    try:
        sig_bytes = open(sig_path, "rb").read()
    except OSError as e:
        raise VerifyError("cannot read signature: %s" % e)
    if key_hex == PLACEHOLDER_HEX:
        raise VerifyError(
            "release signing public key is not provisioned; refusing to "
            "install unsigned/unverifiable artifacts (docs/release-verification.md)")
    tag_core(tag)
    if require_newer_than and not is_newer(tag, require_newer_than):
        raise VerifyError("refusing downgrade: %s <= %s"
                          % (tag, require_newer_than))
    if len(sig_bytes) != 64:
        raise VerifyError("signature file: bad length %d" % len(sig_bytes))
    ed25519_verify(key_hex, sig_bytes, manifest_bytes)
    manifest = manifest_parse(manifest_bytes, expected_tag=tag)
    for spec in file_paths:
        name, _, path = spec.partition("=")
        if not name or not _:
            raise VerifyError("bad --file spec: %r (need NAME=PATH)" % spec)
        if name not in manifest["files"]:
            raise VerifyError("manifest: unexpected entry %r" % name)
        try:
            data = open(path, "rb").read()
        except OSError as e:
            raise VerifyError("cannot read %s: %s" % (name, e))
        digest = hashlib.sha256(data).hexdigest()
        if digest != manifest["files"][name]:
            raise VerifyError("%s: sha256 mismatch" % name)
    return manifest


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="verify_release.py",
        description="Verify a signed agy-unlock-analog release manifest "
                    "and its artifacts (fail-closed).")
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--signature", required=True)
    ap.add_argument("--tag", required=True, help="release tag, e.g. v2.4.6")
    ap.add_argument("--file", action="append", default=[],
                    metavar="NAME=PATH",
                    help="artifact to hash-check against the manifest "
                         "(repeatable)")
    ap.add_argument("--require-newer-than", default=None, metavar="VERSION",
                    help="refuse downgrades: tag must be strictly newer")
    args = ap.parse_args(argv)
    try:
        # the CLI trust anchor is ALWAYS the key embedded in this file;
        # there is no CLI override (test keys go through the Python API)
        verify(args.manifest, args.signature, args.tag, args.file,
               args.require_newer_than, KEY_HEX)
    except VerifyError as e:
        print("FAIL: %s" % e)
        return 1
    except Exception as e:
        print("FAIL: unexpected error: %r" % e)
        return 1
    print("OK: tag=%s" % args.tag)
    return 0


if __name__ == "__main__":
    sys.exit(main())
# <<< end agy-release-verifier
__AGY_VERIFIER_EOF__

# 1) refuse while the release key is not provisioned (fail-closed by design)
KEY_HEX="$(sed -n 's/^KEY_HEX = "\(.*\)"$/\1/p' "$VF" | head -n 1)"
[ -n "$KEY_HEX" ] || err "verifier block is broken: KEY_HEX not found"
[ -n "$(printf '%s' "$KEY_HEX" | tr -d '0')" ] || \
  err "release signing public key is not provisioned; nothing can be installed (docs/release-verification.md)"

# 2) python3 + the cryptography library are MANDATORY: verification is
#    impossible without them and there is no fallback.
command -v python3 >/dev/null 2>&1 || \
  err "need python3: macOS - https://www.python.org/downloads/ ; Linux - apt install python3"
python3 -c 'import cryptography' 2>/dev/null || \
  err 'the cryptography library is required to verify the release: python3 -m pip install cryptography'

# 3) bounded download: https only, hard size caps, timeouts, empty rejected
fetch() {
  # fetch <url> <dest> <max-bytes>
  _url="$1"; _dest="$2"; _max="$3"
  case "$_url" in
    https://*) ;;
    *) err "refusing non-https URL: $_url" ;;
  esac
  rm -f "$_dest.tmp"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --max-time 120 --max-filesize "$_max" -o "$_dest.tmp" "$_url" || {
      rm -f "$_dest.tmp"; err "download failed: $_url"; }
    # --max-filesize не ограничивает ответы БЕЗ известного Content-Length:
    # как и в ветке wget, проверяем фактический размер скачанного файла
    _sz=$(wc -c < "$_dest.tmp" 2>/dev/null || echo 0)
    [ "$_sz" -le "$_max" ] || { rm -f "$_dest.tmp"; err "download exceeds size limit: $_url"; }
  elif command -v wget >/dev/null 2>&1; then
    wget -q --timeout=120 -O "$_dest.tmp" "$_url" || {
      rm -f "$_dest.tmp"; err "download failed: $_url"; }
    _sz=$(wc -c < "$_dest.tmp" 2>/dev/null || echo 0)
    [ "$_sz" -le "$_max" ] || { rm -f "$_dest.tmp"; err "download exceeds size limit: $_url"; }
  else
    err "need curl or wget"
  fi
  [ -s "$_dest.tmp" ] || { rm -f "$_dest.tmp"; err "empty response: $_url"; }
  mv "$_dest.tmp" "$_dest"
}

# 4) resolve the source: local release dir (same trust rules) or download
TAG="${AGY_ANALOG_RELEASE_TAG:-}"
USE_LOCAL=0
if [ -f "$SRC_DIR/patcher.py" ] && [ -f "$SRC_DIR/manifest.txt" ] \
   && [ -f "$SRC_DIR/manifest.sig" ]; then
  USE_LOCAL=1
fi
if [ -z "$TAG" ]; then
  if [ "$USE_LOCAL" = "1" ]; then
    err "local install requires AGY_ANALOG_RELEASE_TAG=vX.Y.Z (the manifest version must equal the tag)"
  fi
  fetch "https://api.github.com/repos/$REPO/releases/latest" "$WORK/api.json" 1048576
  TAG="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$WORK/api.json" | head -n 1)"
  [ -n "$TAG" ] || err "GitHub API response has no tag_name"
fi
case "$TAG" in
  v[0-9]*.[0-9]*.[0-9]*) ;;
  *) err "invalid release tag: '$TAG' (expected vX.Y.Z)" ;;
esac

if [ "$USE_LOCAL" = "1" ]; then
  printf 'Verifying local release files in %s ...\n' "$SRC_DIR"
  SRC_PY="$SRC_DIR/patcher.py"
  MANIFEST="$SRC_DIR/manifest.txt"
  SIGFILE="$SRC_DIR/manifest.sig"
else
  BASE="${AGY_ANALOG_BASE_URL:-https://raw.githubusercontent.com/$REPO/$TAG}"
  BASE="${BASE%/}"
  printf 'Downloading verified release %s from %s ...\n' "$TAG" "$BASE"
  SRC_PY="$WORK/patcher.py"
  MANIFEST="$WORK/manifest.txt"
  SIGFILE="$WORK/manifest.sig"
  fetch "$BASE/manifest.txt" "$MANIFEST" 65536
  fetch "$BASE/manifest.sig" "$SIGFILE" 1024
  fetch "$BASE/patcher.py" "$SRC_PY" 8388608
fi

# 5) refuse downgrades: the installed version must be readable and older
DEST="$BINDIR/$BIN_NAME"
INSTALLED=""
if [ -f "$DEST" ]; then
  INSTALLED="$(sed -n 's/^VERSION = "\([^"]*\)".*/\1/p' "$DEST" | head -n 1)"
  [ -n "$INSTALLED" ] || err "cannot determine the installed version of $DEST - refusing to update blindly"
fi

# 6) full verification: signature, strict format, tag equality, SHA256
set -- python3 "$VF" --manifest "$MANIFEST" --signature "$SIGFILE" \
       --tag "$TAG" --file "patcher.py=$SRC_PY"
if [ -n "$INSTALLED" ]; then
  set -- "$@" --require-newer-than "$INSTALLED"
fi
if ! "$@"; then
  err "release verification FAILED - installation refused (tag $TAG)"
fi

# 7) install the VERIFIED file; nothing else is ever installed
mkdir -p "$BINDIR"
STAGED="$BINDIR/$BIN_NAME.new.$$"
rm -f "$STAGED"
if ! install -m 755 "$SRC_PY" "$STAGED" 2>/dev/null \
   && ! cp "$SRC_PY" "$STAGED" 2>/dev/null; then
  rm -f "$STAGED"
  err "failed to stage the verified file in $BINDIR"
fi
if ! mv -f "$STAGED" "$DEST" 2>/dev/null; then
  rm -f "$STAGED"
  err "failed to move the verified file into place: $DEST"
fi
chmod 755 "$DEST" 2>/dev/null || true

printf '\nInstalled: %s\n' "$DEST"
case ":$PATH:" in
  *":$BINDIR:"*) ;;
  *) printf 'Add to PATH:  export PATH="%s:$PATH"\n' "$BINDIR" ;;
esac

printf '\nRelease %s verified: Ed25519 signature of the manifest, strict\n' "$TAG"
printf 'manifest format, version==tag and SHA256 of patcher.py all PASSED.\n\n'
printf 'The patcher was NOT run: Antigravity was NOT modified in any way.\n'
printf 'Patching is a separate, explicit step. To proceed manually:\n'
printf '  %s            interactive menu\n' "$BIN_NAME"
printf '  %s status     see the current state\n' "$BIN_NAME"
printf '  %s unlock all patch everything found (run it yourself)\n' "$BIN_NAME"
printf '  %s update      update the patcher itself (signature-verified)\n' "$BIN_NAME"
