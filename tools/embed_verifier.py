#!/usr/bin/env python3
"""Re-embed tools/verify_release.py into install.ps1 and install.sh.

The installers must carry the canonical verifier VERBATIM (byte-identical)
between the marker lines; tests/test_installer_scripts.py enforces this.
Whenever tools/verify_release.py changes, run:

    python tools/embed_verifier.py

Idempotent. Refuses to embed a verifier that would break the host files
(a line starting with '@ would terminate the PowerShell here-string; the
sh heredoc delimiter must not appear in the verifier).
"""
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[1]
VERIFIER = REPO / "tools" / "verify_release.py"
BEGIN = "# >>> agy-release-verifier v1 (keep byte-identical to tools/verify_release.py)"
END = "# <<< end agy-release-verifier"
SH_DELIM = "__AGY_VERIFIER_EOF__"


def embed(target: pathlib.Path) -> None:
    text = target.read_text(encoding="utf-8")
    lines = text.split("\n")
    try:
        i = lines.index(BEGIN)
        j = lines.index(END)
    except ValueError:
        sys.exit(f"{target.name}: verifier markers not found")
    if j < i:
        sys.exit(f"{target.name}: END marker before BEGIN marker")
    verifier = VERIFIER.read_text(encoding="utf-8")
    for ln in verifier.split("\n"):
        if ln.startswith("'@"):
            sys.exit(f"{target.name}: verifier line {ln!r} would close the "
                     "PowerShell here-string")
        if SH_DELIM in ln:
            sys.exit(f"{target.name}: verifier contains the sh heredoc "
                     f"delimiter {SH_DELIM!r}")
    new = lines[:i + 1] + verifier.split("\n")[:-1] + lines[j:]
    target.write_text("\n".join(new), encoding="utf-8")
    print(f"embedded {len(verifier)} bytes into {target.name}")


def main() -> int:
    VERIFIER.read_text(encoding="utf-8").encode("ascii")  # ASCII-only guard
    embed(REPO / "install.ps1")
    embed(REPO / "install.sh")
    return 0


if __name__ == "__main__":
    sys.exit(main())
