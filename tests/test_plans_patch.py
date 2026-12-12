"""Тесты экспериментального патча unified sign-in refusal (подкоманда plans).

Кандидат из RE language_server 2.40.0: cmp [rdx+0x60],1 / nop / jne -> nop*6.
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

ORIG = bytes.fromhex("837a60010f1f40000f852f040000")
PATCHED = bytes.fromhex("837a60010f1f4000909090909090")
PAD = b"\x90" * 64


class PlansGateTests(unittest.TestCase):
    def test_state_unpatched_and_patched(self):
        data = PAD + ORIG + PAD
        st, off = p.PLANS_GATE.state(data, [(0, len(data))])
        self.assertEqual(st, "unpatched")
        self.assertEqual(off, len(PAD))
        data2 = PAD + PATCHED + PAD
        st, off = p.PLANS_GATE.state(data2, [(0, len(data2))])
        self.assertEqual(st, "patched")

    def test_wrong_context_rejected(self):
        bad = bytearray(ORIG)
        bad[2] = 0x61  # cmp [rdx+0x61],1 — не наш гейт
        data = PAD + bytes(bad) + PAD
        with self.assertRaises(p.SigError):
            p.PLANS_GATE.state(data, [(0, len(data))])


class PatchPlansRefusalTests(unittest.TestCase):
    def _tmp_ls(self, td, content):
        f = pathlib.Path(td) / "language_server.exe"
        f.write_bytes(content)
        return f

    def test_patches_and_backs_up(self):
        with tempfile.TemporaryDirectory() as td:
            content = PAD + ORIG + PAD
            f = self._tmp_ls(td, content)
            status, off = p._patch_plans_refusal(f, ranges=[(0, len(content))])
            self.assertEqual(status, "patched")
            self.assertEqual(off, len(PAD))
            self.assertEqual(f.read_bytes(), PAD + PATCHED + PAD)
            bak = f.with_name(f.name + ".preplansbak")
            self.assertEqual(bak.read_bytes(), content)

    def test_check_only_no_write(self):
        with tempfile.TemporaryDirectory() as td:
            content = PAD + ORIG + PAD
            f = self._tmp_ls(td, content)
            status, off = p._patch_plans_refusal(
                f, check_only=True, ranges=[(0, len(content))])
            self.assertEqual(status, "patchable")
            self.assertEqual(f.read_bytes(), content)
            self.assertFalse(f.with_name(f.name + ".preplansbak").exists())

    def test_already_patched(self):
        with tempfile.TemporaryDirectory() as td:
            content = PAD + PATCHED + PAD
            f = self._tmp_ls(td, content)
            status, _ = p._patch_plans_refusal(f, ranges=[(0, len(content))])
            self.assertEqual(status, "already")

    def test_not_found(self):
        with tempfile.TemporaryDirectory() as td:
            content = PAD + b"\x00" * 32 + PAD
            f = self._tmp_ls(td, content)
            status, off = p._patch_plans_refusal(f, ranges=[(0, len(content))])
            self.assertEqual(status, "not-found")
            self.assertIsNone(off)
            self.assertEqual(f.read_bytes(), content)


if __name__ == "__main__":
    unittest.main()
