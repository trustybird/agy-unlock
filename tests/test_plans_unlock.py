"""Регресс: unlock применяет plans-гейт 2.40 вместе с обычными гейтами.

Проверяется реальное поведение: байты language_server меняются, а результат
остаётся успешным. Подменяется только разбор PE (exec_info) — синтетический
файл не является настоящим PE.
"""
import importlib.util
import io
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

_PATCHER = pathlib.Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)

PAD = b"\x90" * 64
AUTH_PATCHED = bytes.fromhex("c64008019090488b04249048899060")
RENAME_PATCHED = b"inexigible"
PLANS_ORIG = bytes.fromhex("837a60010f1f40000f852f040000")
PLANS_PATCHED = bytes.fromhex("837a60010f1f4000909090909090")
AUTH_ORIG = bytes.fromhex("807808007402488b04249048899060")
RENAME_ORIG = b'json:"ineligible,omitempty"'
RENAME_PATCHED = b'json:"inexigible,omitempty"'


def _synthetic(plans=PLANS_ORIG):
    return PAD + AUTH_PATCHED + PAD + RENAME_PATCHED + PAD + plans + PAD


class UnlockPlansTests(unittest.TestCase):
    def _run_unlock(self, content, plans=True):
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "language_server.exe"
            f.write_bytes(content)
            with mock.patch.object(
                p, "exec_info",
                side_effect=lambda path: ([(0, len(path.read_bytes()))], "x64"),
            ):
                result = p.do_unlock(f, plans=plans)
            return result, f.read_bytes()

    def test_already_patched_manager_gets_plans_gate(self):
        result, data = self._run_unlock(_synthetic())
        self.assertEqual(result, "already-patched;plans")
        self.assertTrue(p.patch_ok(result))
        self.assertIn(PLANS_PATCHED, data)

    def test_missing_plans_signature_is_silent_skip(self):
        content = _synthetic(b"\x00" * 32)
        result, data = self._run_unlock(content)
        self.assertEqual(result, "already-patched")
        self.assertEqual(data, content)

    def test_ambiguous_plans_signature_is_reported(self):
        content = _synthetic(PLANS_ORIG + PLANS_PATCHED)
        result, data = self._run_unlock(content)
        self.assertEqual(result, "already-patched;plans-ambiguous")
        self.assertEqual(data, content)

    def test_no_plans_flag_leaves_gate_untouched(self):
        content = _synthetic()
        result, data = self._run_unlock(content, plans=False)
        self.assertEqual(result, "already-patched")
        self.assertEqual(data, content)


    def test_fresh_unlock_applies_main_gates_and_plans(self):
        content = PAD + AUTH_ORIG + PAD + RENAME_ORIG + PAD + PLANS_ORIG + PAD
        result, data = self._run_unlock(content)
        self.assertTrue(result.startswith("patched;plans"), result)
        self.assertIn(AUTH_PATCHED, data)
        self.assertIn(RENAME_PATCHED, data)
        self.assertIn(PLANS_PATCHED, data)


class UnlockCliTests(unittest.TestCase):
    def test_no_plans_flag_is_forwarded(self):
        with mock.patch.object(p, "autoupdate_check"), \
                mock.patch.object(p, "cmd_unlock", return_value=0) as unlock, \
                redirect_stdout(io.StringIO()):
            rc = p.main(["unlock", "manager", "--no-plans"])
        self.assertEqual(rc, 0)
        unlock.assert_called_once_with("manager", False, None, False)


if __name__ == "__main__":
    unittest.main()
