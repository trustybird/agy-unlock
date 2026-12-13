"""Установщики: одинаковая модель доверия, отсутствие авто-запуска патчера
и убийства процессов, побайтовая идентичность встроенного верификатора
(задачи §1, §2, §3).

Установщики НЕ запускаются: проверяется их СТАТИЧЕСКОЕ содержимое и
ПОВЕДЕНЧЕСКИЙ запуск извлечённых верификаторов (тот же python-файл, который
запускает установщик) на общих fixtures.

Запуск: python -m unittest discover -s tests -v
"""
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import _release_fixtures as fx

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

REPO = fx.REPO
PLACEHOLDER = "00" * 32
BEGIN = ("# >>> agy-release-verifier v1 "
         "(keep byte-identical to tools/verify_release.py)")
END = "# <<< end agy-release-verifier"


def extract_embedded(installer: pathlib.Path) -> bytes:
    """Байты верификатора между маркерами: точная копия
    tools/verify_release.py, которую установщик передаёт в python."""
    lines = installer.read_text(encoding="utf-8").split("\n")
    i = lines.index(BEGIN)
    j = lines.index(END)
    assert i < j, "markers out of order"
    return ("\n".join(lines[i + 1:j]) + "\n").encode("utf-8")


def key_hex_in(text: str, pattern: str) -> str:
    m = re.search(pattern, text, re.M)
    if not m:
        raise AssertionError(f"KEY_HEX pattern {pattern!r} not found")
    return m.group(1).lower()


class EmbeddedVerifierTests(unittest.TestCase):
    """tools/verify_release.py встроен ПОБАЙТОВО в оба установщика:
    никакого дрейфа правил между каналами установки."""

    def setUp(self):
        self.verifier_bytes = (REPO / "tools" / "verify_release.py") \
            .read_bytes()
        self.ps1_embedded = extract_embedded(REPO / "install.ps1")
        self.sh_embedded = extract_embedded(REPO / "install.sh")

    def test_ps1_embed_is_verbatim(self):
        self.assertEqual(self.ps1_embedded, self.verifier_bytes)

    def test_sh_embed_is_verbatim(self):
        self.assertEqual(self.sh_embedded, self.verifier_bytes)

    def test_ps1_file_is_ascii(self):
        # PS 5.1 читает файлы без BOM как ANSI: только ASCII допустим
        (REPO / "install.ps1").read_text(encoding="utf-8").encode("ascii")


class KeyProvisioningTests(unittest.TestCase):
    """Ключ прошит в ЧЕТЫРЁХ местах и обязан совпадать; заглушка
    (64 нуля) означает fail-closed для всей установки."""

    def _keys(self):
        patcher_txt = (REPO / "patcher.py").read_text(encoding="utf-8")
        verifier_txt = (REPO / "tools" / "verify_release.py") \
            .read_text(encoding="utf-8")
        ps1_txt = (REPO / "install.ps1").read_text(encoding="utf-8")
        sh_txt = (REPO / "install.sh").read_text(encoding="utf-8")
        return [
            key_hex_in(patcher_txt,
                       r'^_RELEASE_PUBKEY_HEX = "([0-9a-f]{64})"'),
            key_hex_in(verifier_txt, r'^KEY_HEX = "([0-9a-f]{64})"'),
            key_hex_in(ps1_txt, r'(?m)^KEY_HEX = "([0-9a-f]{64})"$'),
            key_hex_in(sh_txt, r'(?m)^KEY_HEX = "([0-9a-f]{64})"$'),
        ]

    def test_all_four_copies_identical(self):
        keys = self._keys()
        self.assertEqual(len(set(keys)), 1, f"key copies differ: {keys}")

    def test_placeholder_is_current_state(self):
        """Пока ключ не provisioned, все копии — заглушка из 64 нулей
        (ОЖИДАЕМО: fail-closed до поставки ключа)."""
        keys = self._keys()
        for k in keys:
            self.assertEqual(k, PLACEHOLDER)

    def test_installers_refuse_placeholder_static(self):
        ps1 = (REPO / "install.ps1").read_text(encoding="utf-8")
        sh = (REPO / "install.sh").read_text(encoding="utf-8")
        # оба установщика обязаны отказаться ДО скачивания
        self.assertIn("not provisioned", ps1)
        self.assertIn("not provisioned", sh)


class InstallerBehaviorTests(unittest.TestCase):
    """§2: установка не запускает патчер и не глушит процессы; §1:
    ограниченные скачивания, https, отказ при ошибках."""

    def test_ps1_never_runs_patcher(self):
        ps1 = (REPO / "install.ps1").read_text(encoding="utf-8")
        self.assertIsNone(
            re.search(r"(?m)^\s*(cmd /c )?&?\s*python\s+[^\n]*"
                      r"(unlock|agy-unlock-analog)",
                      ps1),
            "install.ps1 must not invoke the patcher")
        # ни одного вызова python кроме верификатора и проверки cryptography
        for m in re.finditer(r"(?m)^\s*(cmd /c )?&?\s*python(.*)$", ps1):
            line = m.group(0)
            self.assertTrue(
                "verify_release" in line or "import cryptography" in line
                or "$vf" in line,
                f"unexpected python call in install.ps1: {line.strip()!r}")

    def test_ps1_never_kills_processes(self):
        ps1 = (REPO / "install.ps1").read_text(encoding="utf-8")
        for banned in ("Stop-Process", "taskkill", "Get-Process",
                       "Stop-AntigravityProcesses"):
            self.assertNotIn(banned, ps1)

    def test_sh_never_runs_patcher(self):
        sh = (REPO / "install.sh").read_text(encoding="utf-8")
        # unlock упоминается только в справке (printf/#), не в командах
        for line in sh.split("\n"):
            if "unlock all" in line:
                stripped = line.strip()
                self.assertTrue(
                    stripped.startswith("#") or "printf" in stripped,
                    f"unexpected execution: {line!r}")
        self.assertIsNone(re.search(r"(?m)^\s*\"\$DEST\"", sh),
                          "install.sh must not execute the installed file")
        self.assertIsNone(re.search(r"\bpkill\b|\bkillall\b|stop_backend",
                                    sh))

    def test_cmd_is_only_a_delegate(self):
        cmd = (REPO / "install.cmd").read_text(encoding="utf-8")
        self.assertIn("install.ps1", cmd)
        self.assertIn("-File", cmd)
        # имя проекта содержит 'unlock', поэтому запрещаем команду целиком:
        # запуск патчера, убийство процессов, параллельную установку
        for banned in ("unlock all", "unlock app", "unlock manager",
                       "taskkill", "copy /Y"):
            self.assertNotIn(banned, cmd,
                             f"install.cmd must not contain {banned!r}")

    def test_ps1_bounded_https_downloads(self):
        ps1 = (REPO / "install.ps1").read_text(encoding="utf-8")
        self.assertIn("Get-BoundedFile", ps1)
        self.assertIn("MaxBytes", ps1)
        self.assertIn("empty response", ps1)
        self.assertIn("refusing non-https URL", ps1)
        # жёсткие капы на все скачивания
        self.assertIn("-MaxBytes (64KB)", ps1)     # manifest
        self.assertIn("-MaxBytes (1KB)", ps1)      # signature
        self.assertIn("-MaxBytes (8MB)", ps1)      # patcher.py
        self.assertIn("-MaxBytes (1MB)", ps1)      # API JSON

    def test_sh_bounded_https_downloads(self):
        sh = (REPO / "install.sh").read_text(encoding="utf-8")
        self.assertIn("--max-filesize", sh)
        self.assertIn("empty response", sh)
        self.assertIn("refusing non-https URL", sh)
        self.assertIn("65536", sh)    # manifest cap
        self.assertIn("8388608", sh)  # patcher.py cap

    def test_both_modes_use_same_verifier_cli(self):
        """Локальный и удалённый режимы проходят через ОДИН и тот же
        вызов верификатора (одинаковая модель доверия)."""
        ps1 = (REPO / "install.ps1").read_text(encoding="utf-8")
        sh = (REPO / "install.sh").read_text(encoding="utf-8")
        for text in (ps1, sh):
            self.assertIn("--manifest", text)
            self.assertIn("--signature", text)
            self.assertIn("--tag", text)
            self.assertIn("--require-newer-than", text)
            self.assertIn("--file", text)

    def test_sh_syntax(self):
        r = subprocess.run(["sh", "-n", str(REPO / "install.sh")],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_ps1_parses(self):
        """Только ПАРСИНГ скрипта (без исполнения) через PS-парсер."""
        if shutil.which("powershell") is None:
            self.skipTest("powershell not available")
        script = (
            "$e=$null; "
            "[System.Management.Automation.Language.Parser]::ParseFile("
            f"'{REPO / 'install.ps1'}', [ref]$null, [ref]$e) | Out-Null; "
            "if ($e -and $e.Count -gt 0) { $e | ForEach-Object "
            "{ Write-Output $_.Message }; exit 1 }; exit 0")
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", script],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class EmbeddedVerifierBehaviorTests(unittest.TestCase):
    """Извлечённый из установщика верификатор обязан вести себя как
    tools/verify_release.py на ОДНИХ fixtures (§3) и отказывать с
    заглушкой ключа (fail-closed, пока ключ не provisioned)."""

    def _run(self, verifier_bytes, args):
        with tempfile.TemporaryDirectory() as td:
            vf = pathlib.Path(td) / "verify_release.py"
            vf.write_bytes(verifier_bytes)
            r = subprocess.run([sys.executable, str(vf)] + args,
                               capture_output=True, text=True, timeout=120)
            return r.returncode, (r.stdout + r.stderr)

    @staticmethod
    def provisioned_copy(verifier_bytes: bytes, pub_hex: str) -> bytes:
        """Эмуляция provisioning в КОПИИ верификатора: CLI-оверрайда ключа
        не существует (--key-hex удалён из production CLI), поэтому тестовый
        ключ подставляется только строковой заменой KEY_HEX."""
        provisioned = verifier_bytes.replace(
            b'KEY_HEX = "' + (b"00" * 32) + b'"',
            b'KEY_HEX = "' + pub_hex.encode("ascii") + b'"')
        assert provisioned != verifier_bytes, "KEY_HEX replacement failed"
        return provisioned

    def _cli_args(self, td, manifest_bytes, sig_bytes, tag, extra=()):
        (pathlib.Path(td) / "manifest.txt").write_bytes(manifest_bytes)
        (pathlib.Path(td) / "manifest.sig").write_bytes(sig_bytes)
        args = ["--manifest", str(pathlib.Path(td) / "manifest.txt"),
                "--signature", str(pathlib.Path(td) / "manifest.sig"),
                "--tag", tag]
        return args + list(extra)

    def _test_corpus_for(self, installer_name):
        verifier_bytes = extract_embedded(REPO / installer_name)
        priv = Ed25519PrivateKey.from_private_bytes(b"\x42" * 32)
        pub_hex = priv.public_key().public_bytes_raw().hex()
        provisioned = self.provisioned_copy(verifier_bytes, pub_hex)
        mismatches = []
        with tempfile.TemporaryDirectory() as td:
            for name, data, ok in fx.MANIFEST_FIXTURES:
                sig = priv.sign(data)
                args = self._cli_args(td, data, sig, fx.TAG)
                rc, out = self._run(provisioned, args)
                if (rc == 0) != ok:
                    mismatches.append((name, f"expected={ok} rc={rc} {out}"))
        self.assertEqual(mismatches, [])

    def test_ps1_embedded_verifier_fixture_corpus(self):
        self._test_corpus_for("install.ps1")

    def test_sh_embedded_verifier_fixture_corpus(self):
        self._test_corpus_for("install.sh")

    def test_shipped_placeholder_fails_everything(self):
        """В поставляемом виде (заглушка) верификатор установщика обязан
        отклонять даже правильно подписанный манифест: CLI всегда
        использует прошитый ключ."""
        for installer_name in ("install.ps1", "install.sh"):
            verifier_bytes = extract_embedded(REPO / installer_name)
            priv = Ed25519PrivateKey.from_private_bytes(b"\x42" * 32)
            manifest = fx.make_manifest(
                "v9.9.9", {"patcher.py": b"payload"})
            sig = priv.sign(manifest)
            with tempfile.TemporaryDirectory() as td:
                args = self._cli_args(td, manifest, sig, "v9.9.9")
                rc, out = self._run(verifier_bytes, args)
            self.assertNotEqual(
                rc, 0, f"{installer_name}: placeholder accepted a manifest")
            self.assertIn("not provisioned", out)

    def test_provisioned_copy_accepts_valid_release(self):
        """Эмуляция provisioning (подмена строки ключа в КОПИИ
        верификатора): подписанный релиз проходит проверку полностью,
        включая downgrade-контроль."""
        verifier_bytes = extract_embedded(REPO / "install.ps1")
        priv = Ed25519PrivateKey.from_private_bytes(b"\x42" * 32)
        pub_hex = priv.public_key().public_bytes_raw().hex()
        provisioned = self.provisioned_copy(verifier_bytes, pub_hex)
        manifest = fx.make_manifest("v9.9.9", {"patcher.py": b"payload"})
        sig = priv.sign(manifest)
        with tempfile.TemporaryDirectory() as td:
            art = pathlib.Path(td) / "patcher.py"
            art.write_bytes(b"payload")
            args = self._cli_args(
                td, manifest, sig, "v9.9.9",
                extra=["--file", f"patcher.py={art}",
                       "--require-newer-than", "2.4.5-analog"])
            rc, out = self._run(provisioned, args)
        self.assertEqual(rc, 0, out)


class KeyOverrideRemovalTests(unittest.TestCase):
    """Production CLI верификатора НЕ принимает ключ через CLI:
    доверенный якорь — только прошитый в файле ключ. Тестовый ключ —
    исключительно через внутренний Python API."""

    @staticmethod
    def _load_verifier_module():
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "verify_release_under_test", REPO / "tools" / "verify_release.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def _signed_release(self, td, priv, tag="v9.9.9"):
        manifest = fx.make_manifest(tag, {"patcher.py": b"payload"})
        sig = priv.sign(manifest)
        m = pathlib.Path(td) / "manifest.txt"
        s = pathlib.Path(td) / "manifest.sig"
        m.write_bytes(manifest)
        s.write_bytes(sig)
        return str(m), str(s)

    def test_shipped_cli_rejects_key_hex(self):
        """--key-hex больше не существует: argparse завершается ошибкой."""
        pub = Ed25519PrivateKey.from_private_bytes(b"\x42" * 32) \
            .public_key().public_bytes_raw().hex()
        targets = [REPO / "tools" / "verify_release.py",
                   REPO / "install.ps1", REPO / "install.sh"]
        for target in targets:
            verifier_bytes = (target.read_bytes() if target.suffix == ".py"
                              else extract_embedded(target))
            with tempfile.TemporaryDirectory() as td:
                vf = pathlib.Path(td) / "verify_release.py"
                vf.write_bytes(verifier_bytes)
                r = subprocess.run(
                    [sys.executable, str(vf), "--manifest", "x",
                     "--signature", "x", "--tag", "v1.0.0",
                     "--key-hex", pub],
                    capture_output=True, text=True, timeout=120)
            self.assertNotEqual(r.returncode, 0,
                                f"{target.name}: --key-hex was accepted")
            self.assertIn("unrecognized arguments", r.stdout + r.stderr)

    def test_installers_do_not_contain_key_hex(self):
        for name in ("install.ps1", "install.sh", "install.cmd"):
            text = (REPO / name).read_text(encoding="utf-8")
            self.assertNotIn("--key-hex", text,
                             f"{name} must not reference --key-hex")

    def test_python_api_accepts_test_key(self):
        """Тестовый ключ работает только через внутренний Python API."""
        vr = self._load_verifier_module()
        priv = Ed25519PrivateKey.from_private_bytes(b"\x42" * 32)
        pub_hex = priv.public_key().public_bytes_raw().hex()
        with tempfile.TemporaryDirectory() as td:
            m, s = self._signed_release(td, priv)
            manifest = vr.verify(m, s, "v9.9.9", [], None, pub_hex)
            self.assertEqual(manifest["version"], "v9.9.9")

    def test_python_api_placeholder_fails_closed(self):
        """Заглушка отвергается ЯВНОЙ проверкой ДО проверки подписи —
        даже если под ней лежит валидная подпись."""
        vr = self._load_verifier_module()
        priv = Ed25519PrivateKey.from_private_bytes(b"\x42" * 32)
        with tempfile.TemporaryDirectory() as td:
            m, s = self._signed_release(td, priv)
            for key in (vr.KEY_HEX, vr.PLACEHOLDER_HEX):
                with self.assertRaises(vr.VerifyError) as cm:
                    vr.verify(m, s, "v9.9.9", [], None, key)
                self.assertIn("not provisioned", str(cm.exception))


if __name__ == "__main__":
    unittest.main()

