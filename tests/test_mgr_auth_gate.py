"""Регресс-тесты гейта hasValidAuth (MGR_X64_AUTH и раскладка v2 для 2.40).

v1 (<=2.39): cmp byte[rax+8],0; je ..; mov rdx,[rsp+disp8]; mov [rax+60],rdx
v2 (2.40):   тот же cmp+je, но mov rdx,[rsp+disp32]; mov [rax+60],rdx —
             сигнатура v1 в чистом 2.40 не матчится (0 вхождений), фикс
             первых 6 байт одинаковый.

Запуск: python -m unittest discover -s tests -v
"""
import importlib.util
import pathlib
import sys
import unittest

_PATCHER = pathlib.Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)

FIX = b"\xc6\x40\x08\x01\x90\x90"
V1_ORIG = bytes.fromhex("80780800743e488b54247848895060")
V2_ORIG = bytes.fromhex("807808007447488b94249000000048895060")
PAD = b"\x90" * 64


def patched(orig):
    return FIX + orig[6:]


class MgrAuthGateTests(unittest.TestCase):
    def _ranges(self, data):
        return [(0, len(data))]

    def test_v1_unpatched_and_patched(self):
        data = PAD + V1_ORIG + PAD
        st, off = p.MGR_X64_AUTH.state(data, self._ranges(data))
        self.assertEqual(st, "unpatched")
        self.assertEqual(off, len(PAD))
        data2 = PAD + patched(V1_ORIG) + PAD
        st, off = p.MGR_X64_AUTH.state(data2, self._ranges(data2))
        self.assertEqual(st, "patched")

    def test_v2_unpatched_and_patched(self):
        data = PAD + V2_ORIG + PAD
        st, off = p.MGR_X64_AUTH_V2.state(data, self._ranges(data))
        self.assertEqual(st, "unpatched")
        self.assertEqual(off, len(PAD))
        data2 = PAD + patched(V2_ORIG) + PAD
        st, off = p.MGR_X64_AUTH_V2.state(data2, self._ranges(data2))
        self.assertEqual(st, "patched")

    def test_layouts_do_not_cross_match(self):
        data = PAD + V1_ORIG + PAD
        with self.assertRaises(p.SigError):
            p.MGR_X64_AUTH_V2.state(data, self._ranges(data))
        data = PAD + V2_ORIG + PAD
        with self.assertRaises(p.SigError):
            p.MGR_X64_AUTH.state(data, self._ranges(data))

    def test_v2_wrong_store_tail_rejected(self):
        # тот же префикс и disp32, но store не в [rax+60] — не наш гейт
        bad = V2_ORIG[:-1] + b"\x68"
        data = PAD + bad + PAD
        with self.assertRaises(p.SigError):
            p.MGR_X64_AUTH_V2.state(data, self._ranges(data))

    def test_resolve_picks_strict_v2_on_240_layout(self):
        data = PAD + V2_ORIG + PAD
        out = p.resolve_manager_gates(data, self._ranges(data), "x64")
        self.assertEqual(out["auth"], ("unpatched", len(PAD), "strict-v2"))

    def test_resolve_picks_strict_on_239_layout(self):
        data = PAD + V1_ORIG + PAD
        out = p.resolve_manager_gates(data, self._ranges(data), "x64")
        self.assertEqual(out["auth"], ("unpatched", len(PAD), "strict"))

    def test_applying_fix_yields_patched_state(self):
        for gate, orig in ((p.MGR_X64_AUTH, V1_ORIG), (p.MGR_X64_AUTH_V2, V2_ORIG)):
            buf = bytearray(PAD + orig + PAD)
            for delta, fix in gate.fixes:
                at = len(PAD) + delta
                buf[at:at + len(fix)] = fix
            st, _ = gate.state(bytes(buf), self._ranges(bytes(buf)))
            self.assertEqual(st, "patched")


LOOSE_ORIG = bytes.fromhex("807808007447488b94249000000048894860")  # store [rax+60],rcx — не v1 и не v2
LOOSE_PATCHED = FIX + LOOSE_ORIG[6:]


class LooseAuthTests(unittest.TestCase):
    def test_loose_unpatched_resolved_when_tail_unknown(self):
        data = PAD + LOOSE_ORIG + PAD
        out = p.resolve_manager_gates(data, [(0, len(data))], "x64")
        self.assertEqual(out["auth"], ("unpatched", len(PAD), "loose"))

    def test_loose_patched_detected(self):
        data = PAD + LOOSE_PATCHED + PAD
        out = p.resolve_manager_gates(data, [(0, len(data))], "x64")
        self.assertEqual(out["auth"], ("patched", len(PAD), "loose"))

    def test_two_candidates_not_resolved(self):
        data = PAD + LOOSE_ORIG + PAD + LOOSE_ORIG + PAD
        out = p.resolve_manager_gates(data, [(0, len(data))], "x64")
        self.assertNotIn("auth", out)


if __name__ == "__main__":
    unittest.main()
