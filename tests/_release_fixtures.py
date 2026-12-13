"""Shared release-verification fixtures (NOT a test module).

Один и тот же корпус манифестов прогоняется через ОБЕ реализации парсера:
каноническую в patcher.py и tools/verify_release.py (встроен в install.ps1
и install.sh) — см. tests/test_manifest.py. Это и есть механизм
эквивалентности парсеров из docs/release-verification.md.
"""
import hashlib
import pathlib

REPO = pathlib.Path(__file__).resolve().parents[1]

TAG = "v1.2.3"

VALID_LINE = "file: patcher.py sha256:%s" % ("ab" * 32)


def _m(*lines):
    return ("\n".join(lines) + "\n").encode("utf-8")


# (имя, байты манифеста, парсер обязан принять?)
# Все валидные используют version: v1.2.3 (TAG).
MANIFEST_FIXTURES = [
    ("valid_basic", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                       VALID_LINE), True),
    ("valid_multi_file", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                            VALID_LINE,
                            "file: agy-unlock-analog.exe sha256:%s"
                            % ("cd" * 32)), True),
    ("valid_nested_path", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                             "file: dist/app/main.js sha256:%s" % ("ab" * 32)),
     True),
    ("bad_header", _m("AGY-UNLOCK-MANIFEST v2", "version: " + TAG,
                      VALID_LINE), False),
    ("no_header", _m("version: " + TAG, VALID_LINE), False),
    ("empty", b"", False),
    ("only_header", _m("AGY-UNLOCK-MANIFEST v1"), False),
    ("missing_final_lf", ("AGY-UNLOCK-MANIFEST v1\nversion: " + TAG + "\n"
                          + VALID_LINE).encode("utf-8"), False),
    ("crlf", ("AGY-UNLOCK-MANIFEST v1\r\nversion: " + TAG + "\r\n"
              + VALID_LINE).encode("utf-8"), False),
    ("trailing_blank_line", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                               VALID_LINE, ""), False),
    ("blank_line_middle", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                             "", VALID_LINE), False),
    ("bom", b"\xef\xbb\xbf" + _m("AGY-UNLOCK-MANIFEST v1",
                                 "version: " + TAG, VALID_LINE), False),
    ("nul_byte", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                    VALID_LINE + "\x00"), False),
    ("invalid_utf8", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                        VALID_LINE)[:-1] + b"\xff\n", False),
    ("missing_version", _m("AGY-UNLOCK-MANIFEST v1", VALID_LINE), False),
    ("duplicate_version", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                            "version: " + TAG, VALID_LINE), False),
    ("version_no_v", _m("AGY-UNLOCK-MANIFEST v1", "version: 1.2.3",
                        VALID_LINE), False),
    ("version_two_parts", _m("AGY-UNLOCK-MANIFEST v1", "version: v1.2",
                             VALID_LINE), False),
    ("version_prerelease", _m("AGY-UNLOCK-MANIFEST v1",
                              "version: v1.2.3-beta", VALID_LINE), False),
    ("version_build_meta", _m("AGY-UNLOCK-MANIFEST v1",
                              "version: v1.2.3+build", VALID_LINE), False),
    ("version_leading_zero", _m("AGY-UNLOCK-MANIFEST v1",
                                "version: v01.2.3", VALID_LINE), False),
    ("version_huge_component",
     _m("AGY-UNLOCK-MANIFEST v1", "version: v9999999999.0.0", VALID_LINE),
     False),
    ("no_files", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG), False),
    ("duplicate_file", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                          VALID_LINE, VALID_LINE), False),
    ("case_conflict", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                         VALID_LINE,
                         "file: Patcher.py sha256:%s" % ("ab" * 32)), False),
    ("traversal_dotdot", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                            "file: ../evil.py sha256:%s" % ("ab" * 32)),
     False),
    ("absolute_path", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                         "file: /etc/passwd sha256:%s" % ("ab" * 32)), False),
    ("backslash_path", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                          "file: a\\b.py sha256:%s" % ("ab" * 32)), False),
    ("dot_segment", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                       "file: ./x.py sha256:%s" % ("ab" * 32)), False),
    ("trailing_dot_segment", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                                "file: x./y.py sha256:%s" % ("ab" * 32)),
     False),
    ("windows_reserved_con", _m("AGY-UNLOCK-MANIFEST v1",
                               "version: " + TAG,
                               "file: con sha256:%s" % ("ab" * 32)), False),
    ("windows_reserved_aux_ext", _m("AGY-UNLOCK-MANIFEST v1",
                                    "version: " + TAG,
                                    "file: aux.js sha256:%s" % ("ab" * 32)),
     False),
    ("path_too_deep", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                         "file: a/b/c/d/e/f/g/h/i.py sha256:%s"
                         % ("ab" * 32)), False),
    ("digest_uppercase", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                            "file: x.py sha256:%s" % ("AB" * 32)), False),
    ("digest_short", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                        "file: x.py sha256:%s" % ("ab" * 31)), False),
    ("digest_no_prefix", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                            "file: x.py %s" % ("ab" * 32)), False),
    ("digest_prefix_only", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                              "file: x.py sha256:"), False),
    ("file_line_three_parts", _m("AGY-UNLOCK-MANIFEST v1",
                                 "version: " + TAG,
                                 "file: x.py extra sha256:%s" % ("ab" * 32)),
     False),
    ("unknown_line", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                        VALID_LINE, "extra: stuff"), False),
    ("whitespace_padding", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                             VALID_LINE + " "), False),
    ("leading_space_line", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                              " " + VALID_LINE), False),
    ("tab_in_line", _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
                       "file: x.py\tsha256:%s" % ("ab" * 32)), False),
    ("version_value_spacing", _m("AGY-UNLOCK-MANIFEST v1",
                                 "version:  " + TAG, VALID_LINE), False),
    ("manifest_too_large",
     _m("AGY-UNLOCK-MANIFEST v1", "version: " + TAG,
        VALID_LINE) + b"#" * (64 * 1024), False),
]

# валидный манифест, но версия не совпадает с ожидаемым тегом релиза
TAG_MISMATCH_FIXTURE = (
    _m("AGY-UNLOCK-MANIFEST v1", "version: v1.2.3", VALID_LINE),
    "v1.2.4")


def make_manifest(tag, files):
    """Канонические байты манифеста (как строит tools/sign_release.py)."""
    lines = ["AGY-UNLOCK-MANIFEST v1", "version: %s" % tag]
    for name in sorted(files):
        lines.append("file: %s sha256:%s"
                      % (name, hashlib.sha256(files[name]).hexdigest()))
    return ("\n".join(lines) + "\n").encode("utf-8")


def make_key_and_sig(manifest_bytes):
    """Тестовый (НЕ production) ключ: генерируется внутри теста.
    Возвращает (pub_hex, sig)."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )
    import os
    seed = os.urandom(32)
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub_hex = priv.public_key().public_bytes_raw().hex()
    sig = priv.sign(manifest_bytes)
    return pub_hex, sig
