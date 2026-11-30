"""Регресс-тесты патча IDE main.js.

Проверяют главное: патч меняет только гейт и не трогает переводы строк
(в сборках IDE 2.34 main.js поставляется с CRLF), а при отсутствии гейта
выдаёт внятную диагностику вместо голого ide-gate-missing.

Запуск: python -m unittest discover -s tests -v
"""
import importlib.util
import pathlib
import sys
import tempfile
import unittest

_PATCHER = pathlib.Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)

GATE = b"resetIsTierGCPTos() , this.isGoogleInternal"
PATCHED = b"resetIsTierGCPTos() , true"


class IdePatchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="agy-ide-test-"))
        self.app = self.tmp / "resources" / "app"
        (self.app / "out").mkdir(parents=True)
        self.main = self.app / "out" / "main.js"
        # тесты не должны чистить реальные кэши IDE на машине
        self._orig_caches = p._ide_cache_dirs
        p._ide_cache_dirs = lambda: []

    def tearDown(self):
        p._ide_cache_dirs = self._orig_caches

    def _set_version(self, version="2.34.0"):
        (self.app / "package.json").write_text(
            '{"name":"antigravity","version":"%s"}' % version, encoding="utf-8")

    def _assert_only_gate_changed(self, original, result, expected_newlines):
        self.assertEqual(result, "patched")
        data = self.main.read_bytes()
        self.assertEqual(data, original.replace(GATE, PATCHED))
        self.assertEqual(data.count(b"\r\n"), expected_newlines)
        self.assertEqual(p.scan_ide(self.main)[0], "patched")
        self.assertEqual(p.do_patch_ide(self.main), "already-patched")

    def test_crlf_preserved(self):
        original = b"// head\r\n" + GATE + b"\r\n// tail\r\n"
        self.main.write_bytes(original)
        self._assert_only_gate_changed(
            original, p.do_patch_ide(self.main), original.count(b"\r\n"))

    def test_lf_preserved(self):
        original = b"// head\n" + GATE + b"\n// tail\n"
        self.main.write_bytes(original)
        self._assert_only_gate_changed(original, p.do_patch_ide(self.main), 0)

    def test_cr_preserved(self):
        original = b"// head\r" + GATE + b"\r// tail\r"
        self.main.write_bytes(original)
        self._assert_only_gate_changed(original, p.do_patch_ide(self.main), 0)

    def test_template_literal_bytes_untouched(self):
        original = (b"const t = `line1\r\nline2`;\r\n"
                    + GATE + b"\r\n")
        self.main.write_bytes(original)
        self._assert_only_gate_changed(
            original, p.do_patch_ide(self.main), original.count(b"\r\n"))

    def test_gate_with_crlf_inside(self):
        original = b"resetIsTierGCPTos()\r\n,\r\nthis.isGoogleInternal\r\n"
        self.main.write_bytes(original)
        res = p.do_patch_ide(self.main)
        self.assertEqual(res, "patched")
        self.assertEqual(self.main.read_bytes(),
                         b"resetIsTierGCPTos()\r\n,\r\ntrue\r\n")

    def test_missing_gate_diagnostic_234(self):
        self._set_version("2.34.0")
        self.main.write_bytes(b"const x = require('./languageServer');\r\n")
        res = p.do_patch_ide(self.main)
        self.assertIn("ide-gate-missing", res)
        self.assertIn("2.34", res)
        self.assertIn("language_server", res)
        self.assertIn("CRLF", res)

    def test_missing_gate_diagnostic_old_build(self):
        self._set_version("2.2.0")
        self.main.write_bytes(b"// no gate\n")
        res = p.do_patch_ide(self.main)
        self.assertIn("ide-gate-missing", res)
        self.assertIn("2.2.0", res)
        self.assertIn("learn ide", res)

    def test_multiple_gates_refused(self):
        self.main.write_bytes(GATE + b"\r\n" + GATE + b"\r\n")
        res = p.do_patch_ide(self.main)
        self.assertIn("ide-gate-count=2-refusing", res)
        self.assertNotIn(b"true", self.main.read_bytes())

    def test_desktop_new_arch_unchanged(self):
        dist = self.app / "dist"
        dist.mkdir()
        shell = dist / "main.js"
        shell.write_text(
            "require('./languageServer'); require('./ipcHandlers');\n",
            encoding="utf-8")
        self.assertEqual(p.scan_ide(shell)[0], "new-arch")
        self.assertIn("new-arch", p.do_patch_ide(shell))


if __name__ == "__main__":
    unittest.main()
