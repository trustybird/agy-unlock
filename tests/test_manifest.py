"""Манифест релиза: эквивалентность ДВУХ реализаций парсера (задача §3).

Канонический парсер patcher.py и tools/verify_release.py (встроен в
install.ps1 и install.sh) прогоняются через ОДИН И ТОТ ЖЕ корпус fixtures
(tests/_release_fixtures.py) — вердикты обязаны совпадать.
Плюс: подпись, точное совпадание version/tag, SHA256 артефактов, отказ
даунгрейда, fail-closed заглушка ключа.

Запуск: python -m unittest discover -s tests -v
"""
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import _release_fixtures as fx

# cryptography — жёсткая зависимость (это и есть верифицируемая библиотека)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

_PATCHER = pathlib.Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)

_VERIFIER = fx.REPO / "tools" / "verify_release.py"


class CanonicalParserTests(unittest.TestCase):
    """patcher._manifest_parse против корпуса fixtures."""

    def test_fixture_corpus(self):
        bad = []
        for name, data, ok in fx.MANIFEST_FIXTURES:
            try:
                p._manifest_parse(data)
                verdict = True
            except ValueError:
                verdict = False
            if verdict != ok:
                bad.append((name, ok, verdict))
        self.assertEqual(bad, [], f"verdict mismatches: {bad}")

    def test_tag_mismatch_rejected(self):
        data, expected = fx.TAG_MISMATCH_FIXTURE
        with self.assertRaises(ValueError):
            p._manifest_parse(data, expected_tag=expected)

    def test_tag_match_accepted(self):
        parsed = p._manifest_parse(fx.TAG_MISMATCH_FIXTURE[0],
                                   expected_tag=fx.TAG)
        self.assertEqual(parsed["version"], fx.TAG)
        self.assertIn("patcher.py", parsed["files"])

    def test_valid_structure(self):
        parsed = p._manifest_parse(fx.MANIFEST_FIXTURES[0][1])
        self.assertEqual(parsed["version"], fx.TAG)
        self.assertEqual(parsed["files"]["patcher.py"], "ab" * 32)


class _KeyedTest(unittest.TestCase):
    """База: тестовый ключ + прошивка его как «provisioned» в patcher."""

    def setUp(self):
        self.priv = Ed25519PrivateKey.from_private_bytes(os.urandom(32))
        self.pub_hex = self.priv.public_key().public_bytes_raw().hex()
        patcher_pub = p._RELEASE_PUBKEY_HEX
        self._ctx = mock.patch.object(p, "_RELEASE_PUBKEY_HEX", self.pub_hex)
        self._ctx.__enter__()
        self.addCleanup(self._ctx.__exit__, None, None, None)
        self.addCleanup(setattr, p, "_RELEASE_PUBKEY_HEX", patcher_pub)

    def _release(self, tag, files):
        manifest = fx.make_manifest(tag, files)
        return manifest, self.priv.sign(manifest)

    def _run_cli(self, manifest_bytes, sig_bytes, tag, extra=(), key="auto"):
        """CLI-верификатор против fixtures. --key-hex в production CLI
        больше НЕ существует, поэтому тестовый ключ подставляется
        provisioning-заменой KEY_HEX в КОПИИ верификатора (key=None ->
        прошитая заглушка -> fail-closed)."""
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            (td / "manifest.txt").write_bytes(manifest_bytes)
            (td / "manifest.sig").write_bytes(sig_bytes)
            if key is None:
                verifier = _VERIFIER
            else:
                verifier = td / "verify_release.py"
                vtext = _VERIFIER.read_text(encoding="utf-8")
                key_hex = self.pub_hex if key == "auto" else key
                replaced = vtext.replace(
                    'KEY_HEX = "%s"' % ("00" * 32),
                    'KEY_HEX = "%s"' % key_hex)
                assert replaced != vtext, "KEY_HEX replacement failed"
                verifier.write_text(replaced, encoding="utf-8")
            cmd = [sys.executable, str(verifier),
                   "--manifest", str(td / "manifest.txt"),
                   "--signature", str(td / "manifest.sig"),
                   "--tag", tag]
            cmd += list(extra)
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=120)
            return r.returncode, (r.stdout + r.stderr).strip()


class PatcherReleaseVerifyTests(_KeyedTest):
    """Высокоуровневая _release_verify: подпись+формат+tag+SHA256."""

    def test_ok(self):
        files = {"patcher.py": b"payload", "other.bin": b"x" * 10}
        manifest, sig = self._release("v9.9.9", files)
        p._release_verify(manifest, sig, "v9.9.9",
                          provided={"patcher.py": b"payload"},
                          required=["patcher.py"])

    def test_bad_signature(self):
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        with self.assertRaises(ValueError):
            p._release_verify(manifest, bytes(sig[:63]) + b"Z", "v9.9.9",
                              provided={"patcher.py": b"payload"},
                              required=["patcher.py"])

    def test_tampered_manifest(self):
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        tampered = manifest.replace(b"payload", b"attacker") \
            if b"payload" in manifest else manifest[:-1] + b" "
        with self.assertRaises(ValueError):
            p._release_verify(tampered, sig, "v9.9.9",
                              provided={"patcher.py": b"payload"},
                              required=["patcher.py"])

    def test_tag_mismatch(self):
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        with self.assertRaises(ValueError):
            p._release_verify(manifest, sig, "v8.8.8",
                              provided={"patcher.py": b"payload"},
                              required=["patcher.py"])

    def test_hash_mismatch(self):
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        with self.assertRaises(ValueError):
            p._release_verify(manifest, sig, "v9.9.9",
                              provided={"patcher.py": b"evil"},
                              required=["patcher.py"])

    def test_required_entry_missing(self):
        files = {"other.bin": b"x"}
        manifest, sig = self._release("v9.9.9", files)
        with self.assertRaises(ValueError):
            p._release_verify(manifest, sig, "v9.9.9", provided={},
                              required=["patcher.py"])

    def test_unexpected_file_rejected(self):
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        with self.assertRaises(ValueError):
            p._release_verify(manifest, sig, "v9.9.9",
                              provided={"other.bin": b"x"},
                              required=["patcher.py"])

    def test_placeholder_key_fails_closed_unconditionally(self):
        """Заглушка (64 нуля) — fail-closed ВСЕГДА, что бы ни подписали."""
        with mock.patch.object(p, "_RELEASE_PUBKEY_HEX",
                               p._RELEASE_PUBKEY_PLACEHOLDER_HEX):
            files = {"patcher.py": b"payload"}
            manifest, sig = self._release("v9.9.9", files)
            with self.assertRaises(RuntimeError) as cm:
                p._release_verify(manifest, sig, "v9.9.9",
                                  provided={"patcher.py": b"payload"},
                                  required=["patcher.py"])
            self.assertIn("not provisioned", str(cm.exception))

    def test_sig_wrong_length(self):
        files = {"patcher.py": b"payload"}
        manifest, _ = self._release("v9.9.9", files)
        with self.assertRaises(ValueError):
            p._release_verify(manifest, b"\x00" * 63, "v9.9.9",
                              provided={}, required=["patcher.py"])


class VerifierCliEquivalenceTests(_KeyedTest):
    """tools/verify_release.py (CLI, как его вызывают установщики) против
    ТОГО ЖЕ корпуса fixtures: вердикты должны совпадать с ожиданием и с
    вердиктом patcher._manifest_parse (задача §3: один manifest — обе
    реализации — одинаковый результат)."""

    def test_fixture_corpus_equivalence(self):
        mismatches = []
        for name, data, ok in fx.MANIFEST_FIXTURES:
            sig = self.priv.sign(data)  # подписываем КАК ЕСТЬ
            rc, out = self._run_cli(data, sig, fx.TAG)
            cli_ok = (rc == 0)
            try:
                p._manifest_parse(data)
                py_ok = True
            except ValueError:
                py_ok = False
            if not (cli_ok == ok == py_ok):
                mismatches.append(
                    (name, f"expected={ok} cli={cli_ok} patcher={py_ok} "
                           f"({out})"))
        self.assertEqual(mismatches, [])

    def test_cli_tag_mismatch_rejected(self):
        data, expected = fx.TAG_MISMATCH_FIXTURE
        sig = self.priv.sign(data)
        rc, out = self._run_cli(data, sig, expected)
        self.assertNotEqual(rc, 0)
        self.assertIn("!= release tag", out)

    def test_cli_file_hash_mismatch(self):
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "artifact.py"
            f.write_bytes(b"evil")
            rc, out = self._run_cli(
                manifest, sig, "v9.9.9",
                ["--file", f"patcher.py={f}"])
            self.assertNotEqual(rc, 0)
            self.assertIn("sha256 mismatch", out)

    def test_cli_file_hash_match(self):
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "artifact.py"
            f.write_bytes(b"payload")
            rc, out = self._run_cli(
                manifest, sig, "v9.9.9", ["--file", f"patcher.py={f}"])
            self.assertEqual(rc, 0, out)

    def test_cli_unlisted_file_rejected(self):
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "artifact.py"
            f.write_bytes(b"payload")
            rc, out = self._run_cli(
                manifest, sig, "v9.9.9", ["--file", f"ghost.py={f}"])
            self.assertNotEqual(rc, 0)
            self.assertIn("unexpected entry", out)

    def test_cli_downgrade_refused(self):
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v1.0.0", files)
        rc, out = self._run_cli(manifest, sig, "v1.0.0",
                                ["--require-newer-than", "2.4.5-analog"])
        self.assertNotEqual(rc, 0)
        self.assertIn("downgrade", out)

    def test_cli_upgrade_allowed(self):
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        rc, out = self._run_cli(manifest, sig, "v9.9.9",
                                ["--require-newer-than", "2.4.5-analog"])
        self.assertEqual(rc, 0, out)

    def test_cli_default_key_is_placeholder_and_fails_closed(self):
        """CLI всегда использует прошитый в файле ключ; пока там заглушка,
        даже идеально подписанный манифест обязан отказывать (fail-closed)."""
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        rc, out = self._run_cli(manifest, sig, "v9.9.9", key=None)
        self.assertNotEqual(rc, 0)
        self.assertIn("not provisioned", out)

    def test_cli_rejects_key_hex_override(self):
        """Production CLI НЕ принимает --key-hex: подмена trust anchor
        через командную строку невозможна (argparse отказ)."""
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            (td / "manifest.txt").write_bytes(manifest)
            (td / "manifest.sig").write_bytes(sig)
            cmd = [sys.executable, str(_VERIFIER),
                   "--manifest", str(td / "manifest.txt"),
                   "--signature", str(td / "manifest.sig"),
                   "--tag", "v9.9.9",
                   "--key-hex", self.pub_hex]
            r = subprocess.run(cmd, capture_output=True, text=True,
                               timeout=120)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("unrecognized arguments", r.stdout + r.stderr)

    def test_python_api_accepts_test_key(self):
        """Внутренний Python API верификатора принимает тестовый ключ
        (единственный способ проверки не-прошитым ключом)."""
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "verify_release_api_test", _VERIFIER)
        vr = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(vr)
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            (td / "manifest.txt").write_bytes(manifest)
            (td / "manifest.sig").write_bytes(sig)
            parsed = vr.verify(str(td / "manifest.txt"),
                               str(td / "manifest.sig"), "v9.9.9",
                               [], None, self.pub_hex)
            self.assertEqual(parsed["version"], "v9.9.9")

    def test_cli_bad_tag_argument(self):
        files = {"patcher.py": b"payload"}
        manifest, sig = self._release("v9.9.9", files)
        rc, out = self._run_cli(manifest, sig, "9.9.9")
        self.assertNotEqual(rc, 0)
        self.assertIn("release tag", out)

    def test_cli_missing_manifest_file(self):
        rc, out = self._run_cli(b"", b"", fx.TAG)
        self.assertNotEqual(rc, 0)
        self.assertIn("FAIL", out)


class SignToolTests(_KeyedTest):
    """tools/sign_release.py: строит манифест, который проходит ОБЕ
    реализации, и сверяет прошитые ключи между копиями."""

    def test_sign_tool_output_verifies_everywhere(self):
        with tempfile.TemporaryDirectory() as td:
            td = pathlib.Path(td)
            artifact = td / "patcher.py"
            artifact.write_bytes(b"payload-xyz")
            seed_file = td / "seed.bin"
            seed_file.write_bytes(os.urandom(32))
            r = subprocess.run(
                [sys.executable, str(fx.REPO / "tools" / "sign_release.py"),
                 "--tag", "v9.9.9", "--key-file", str(seed_file),
                 "--file", f"patcher.py={artifact}", "--out", str(td)],
                capture_output=True, text=True, timeout=120)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            manifest = (td / "manifest.txt").read_bytes()
            sig = (td / "manifest.sig").read_bytes()
            self.assertEqual(len(sig), 64)

            # канонический парсер patcher.py — с ключом sign-инструмента
            priv2 = Ed25519PrivateKey.from_private_bytes(
                seed_file.read_bytes())
            tool_pub = priv2.public_key().public_bytes_raw().hex()
            with mock.patch.object(p, "_RELEASE_PUBKEY_HEX", tool_pub):
                p._release_verify(manifest, sig, "v9.9.9",
                                  provided={"patcher.py": b"payload-xyz"},
                                  required=["patcher.py"])
            # канонический CLI-верификатор с публичным ключом этого seed
            rc, out = self._run_cli(
                manifest, sig, "v9.9.9", key=tool_pub)
            self.assertEqual(rc, 0, out)


if __name__ == "__main__":
    unittest.main()

