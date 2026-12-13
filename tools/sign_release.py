#!/usr/bin/env python3
"""Release signing tool for agy-unlock-analog (maintainer, OFFLINE use only).

Builds a v1 release manifest, signs it with Ed25519 and writes
manifest.txt + manifest.sig. The private seed is NEVER generated, stored or
embedded by this tool - the maintainer supplies it via --key-file (32 raw
bytes) or --key-hex (64 hex chars). Key generation procedure is documented
in docs/release-verification.md ("Provisioning").

Usage:
  python tools/sign_release.py --tag v2.4.6 \\
      --key-file signing-key.seed \\
      --file patcher.py=patcher.py \\
      --file agy-unlock-analog.exe=dist/agy-unlock-analog.exe \\
      --out .

The tool:
  1. strictly validates the tag and file names with the SAME rules used at
     verification time (imports tools/verify_release.py - single rule set);
  2. emits a canonical manifest (deterministic order: version, then files
     sorted by name);
  3. signs the exact manifest bytes;
  4. re-parses and re-checks its own output with verify_release rules;
  5. checks that the public key provisioned in patcher.py,
     tools/verify_release.py, install.ps1 and install.sh is consistent and
     warns if it does not match the signing key (an artifact signed with an
     unprovisioned key will not verify anywhere - intentionally).

Upload manifest.txt and manifest.sig BOTH as release assets AND commit them
at the release tag (patcher self-update fetches them from the git tree at
the tag; installers may use either source).
"""
import argparse
import hashlib
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import verify_release as vr  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[1]
KEY_SITES = (
    "patcher.py",
    "tools/verify_release.py",
    "install.ps1",
    "install.sh",
)


def provisioned_keys():
    """Map of file -> 64-hex public key found in the file's KEY_HEX
    assignment (or None if not found)."""
    found = {}
    import re
    pat = re.compile(
        r'^(?:_RELEASE_PUBKEY_HEX|KEY_HEX)\s*=\s*"([0-9a-fA-F]{64})"',
        re.M)
    for site in KEY_SITES:
        f = REPO / site
        try:
            text = f.read_text(encoding="utf-8")
        except OSError:
            found[site] = None
            continue
        m = pat.search(text)
        found[site] = m.group(1).lower() if m else None
    return found


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="sign_release.py",
        description="Build and sign the release manifest (offline tool).")
    ap.add_argument("--tag", required=True, help="release tag, e.g. v2.4.6")
    ap.add_argument("--key-file", help="file with the 32-byte Ed25519 seed")
    ap.add_argument("--key-hex", help="Ed25519 seed as 64 hex chars")
    ap.add_argument("--file", action="append", required=True,
                    metavar="NAME=PATH",
                    help="artifact to include (repeatable; NAME as listed "
                         "in the manifest, PATH to the local file)")
    ap.add_argument("--out", default=".", help="output directory")
    args = ap.parse_args(argv)

    if bool(args.key_file) == bool(args.key_hex):
        print("FAIL: provide exactly one of --key-file / --key-hex")
        return 1
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
        )
    except ImportError:
        print("FAIL: the `cryptography` library is required "
              "(pip install cryptography)")
        return 1

    try:
        vr.tag_core(args.tag)
    except vr.VerifyError as e:
        print("FAIL: %s" % e)
        return 1

    if args.key_file:
        try:
            seed = pathlib.Path(args.key_file).read_bytes()
        except OSError as e:
            print("FAIL: cannot read key file: %s" % e)
            return 1
    else:
        try:
            seed = bytes.fromhex(args.key_hex)
        except ValueError:
            print("FAIL: --key-hex is not valid hex")
            return 1
    if len(seed) != 32:
        print("FAIL: Ed25519 seed must be exactly 32 bytes")
        return 1

    entries = {}
    for spec in args.file:
        name, sep, path = spec.partition("=")
        if not name or not sep:
            print("FAIL: bad --file spec %r (need NAME=PATH)" % spec)
            return 1
        try:
            entries[name] = vr.manifest_check_name(name) or True
        except vr.VerifyError as e:
            print("FAIL: %s" % e)
            return 1
        p = pathlib.Path(path)
        if not p.is_file():
            print("FAIL: %s: no such file (%s)" % (name, path))
            return 1
        entries[name] = p

    # canonical manifest bytes
    lines = [vr.MANIFEST_HEADER, "version: %s" % args.tag]
    for name in sorted(entries):
        data = entries[name].read_bytes()
        lines.append("file: %s sha256:%s" % (name, hashlib.sha256(data).hexdigest()))
    manifest = ("\n".join(lines) + "\n").encode("utf-8")

    # self-check with the very same rules the verifiers use
    try:
        parsed = vr.manifest_parse(manifest, expected_tag=args.tag)
        assert parsed["version"] == args.tag
    except vr.VerifyError as e:
        print("FAIL: produced manifest rejected by own rules: %s" % e)
        return 1

    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub_hex = priv.public_key().public_bytes_raw().hex()
    sig = priv.sign(manifest)

    # provisioning consistency
    prov = provisioned_keys()
    mismatch = [k for k, v in prov.items() if v != pub_hex]
    if mismatch:
        print("WARNING: signing key does not match the public key "
              "provisioned in:")
        for k in mismatch:
            print("  - %s (provisioned: %s)" % (k, prov[k] or "not found"))
        print("Artifacts signed with this key WILL NOT VERIFY until the "
              "public key is provisioned there (docs/release-verification.md).")
    if len(set(prov.values())) > 1:
        print("FAIL: provisioned public keys differ between files; "
              "provision ALL copies with the SAME key first:")
        for k, v in prov.items():
            print("  - %s: %s" % (k, v or "not found"))
        return 1

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "manifest.txt").write_bytes(manifest)
    (out / "manifest.sig").write_bytes(sig)
    print("wrote %s" % (out / "manifest.txt"))
    print("wrote %s" % (out / "manifest.sig"))
    print("public key: %s" % pub_hex)
    return 0


if __name__ == "__main__":
    sys.exit(main())
