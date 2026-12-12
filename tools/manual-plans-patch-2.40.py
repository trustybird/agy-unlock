#!/usr/bin/env python3
"""EXPERIMENTAL patch for Antigravity 2.40.0 plans refusal (unified sign-in).

Candidate found by RE of language_server.exe 2.40.0:
  RVA 0x23b4078: cmp dword [rdx+0x60], 1   (83 7a 60 01)
  RVA 0x23b407c: nop                        (0f 1f 40 00)
  RVA 0x23b4080: jne 0x23b44b5              (0f 85 2f 04 00 00)  <- patch to 90*6
File offset (0x600 raw / 0x1000 VA delta): cmp at 0x23b3678, jne at 0x23b3680.

Confidence: LOW-MEDIUM. Unified sign-in has a chain of gates; this may only
move the refusal to the next check or crash LS on null fields. Backup is
made before writing (.preplansbak = standard-patched state, restore = copy
it back over language_server.exe). Clean original stays in .agybak (patcher).

Prerequisites: Antigravity 2.40.0, standard patch already applied
(rename + AUTH v2 via agy-unlock-analog >= 2.4.0), app fully closed.

Usage: python manual-plans-patch-2.40.py [--check] [--path PATH] [--force]
"""
import hashlib
import os
import shutil
import subprocess
import sys

CMP_OFF = 0x23B3678
EXPECT = bytes.fromhex("837a60010f1f40000f852f040000")
PATCHED = bytes.fromhex("837a60010f1f4000909090909090")


def default_path():
    return os.path.expandvars(
        r"%LOCALAPPDATA%\Programs\Antigravity\resources\bin\language_server.exe"
    )


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def main():
    args = sys.argv[1:]
    check_only = "--check" in args
    force = "--force" in args
    path = default_path()
    if "--path" in args:
        path = args[args.index("--path") + 1]
    if not os.path.exists(path):
        print(f"[-] not found: {path}")
        return 1

    with open(path, "r+b") as f:
        f.seek(CMP_OFF)
        cur = f.read(len(EXPECT))

    if cur == PATCHED:
        print(f"[ok] already patched at {hex(CMP_OFF)}")
        return 0
    if cur != EXPECT:
        print(f"[-] byte mismatch at {hex(CMP_OFF)}: got {cur.hex(' ')}")
        print("    expected cmp [rdx+0x60],1 / nop / jne context — wrong build. ABORT, no writes.")
        return 2

    print(f"[*] candidate bytes OK. file SHA256={sha256(path)}")
    if check_only:
        print("[ok] --check: patchable, nothing written")
        return 0

    if not force:
        out = subprocess.run(
            ["tasklist", "/FI", "IMAGENAME eq language_server.exe"],
            capture_output=True, text=True,
        ).stdout
        if "language_server.exe" in out:
            print("[-] language_server.exe is running — close Antigravity first. ABORT.")
            return 4

    bak = path + ".preplansbak"
    if not os.path.exists(bak):
        shutil.copy2(path, bak)
        print(f"[+] backup: {bak}")

    with open(path, "r+b") as f:
        f.seek(CMP_OFF)
        f.write(PATCHED)
        f.flush()
    print(f"[+] jne -> nop*6 at {hex(CMP_OFF + 8)}")
    print(f"[+] new SHA256={sha256(path)}")
    print("[!] restore: copy .preplansbak back over language_server.exe")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
