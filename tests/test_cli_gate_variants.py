"""CLI 1.5.28+ гейты: логин в RCX (backend) и plan eligibility (x64/arm64).

Сигнатуры взяты из vezlin1/antigravity-bypass-russia (MIT), src/core/opcodes.rs.
Наши старые CLI_X64_V1/V2 покрывают только «long» раскладку (RAX + spill),
поэтому в новых сборках не матчатся вовсе. Здесь проверяется:
  - backend-вариант (AuthResult в RCX) и plan-вариант различаются и не
    перекрёстно матчатся;
  - в одном бинаре живут ДВА гейта одновременно, и применяются оба;
  - V1 не дублирует V2 на одном и том же сайте.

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

PAD = b"\x90" * 32


def hexb(s):
    return bytes.fromhex("".join(s.split()))


def nop_at(b, at, n=4):
    return b[:at] + b"\x90" * n + b[at + n:]


# test rax,rax; jne err; test rcx,rcx; je nil; cmp byte[rcx+8],0; jne ineligible;
# mov rax,rcx; nop; call IneligibilityFromResult
BACKEND_ORIG = hexb("""
    4885c0 0f8501000000
    4885c9 0f8401000000
    80790800 0f8501000000
    4889c8 90 e8aabbccdd
""")
BACKEND_PATCHED = nop_at(BACKEND_ORIG, 18)

# Тот же префикс, но после флага — колбэк-проверка плана и call:
# ...mov rdx,[rsp+0x20]; mov rax,[rdx]; call rax; test al,al; jne skip;
# mov rax,[rsp+0x20]; nop; call IneligibilityFromResult
PLAN_ORIG = hexb("""
    4885c0 0f8501000000
    4885c9 0f8401000000
    80790800 0f8501000000
    488b9424 20000000 488b02 ffd0 90 84c0 0f8501000000
    488b8424 20000000 90 e8aabbccdd
""")
PLAN_PATCHED = nop_at(PLAN_ORIG, 18)

# Старая «long» раскладка (наш CLI_X64_V2): je после test rax, а не jne.
X64_LONG = hexb("""
    4885c0 0f8401000000 80780800 0f8501000000 e8aabbccdd
    48898424 d8000000 48899c24 e0000000 48898c24 e8000000
""")

# ARM64: CBNZ X1; CBZ X0; LDRB W3,[X0,#8]; TBNZ W3,#0; ...; BLR X0;
# TBNZ W0,#0; ...; BL IneligibilityFromResult
ARM64_PLAN = hexb("""
    010000b5 000000b4 03204039 03000037
    0000000000000000 00003fd6
    00000037 00000000000000 94
""")
ARM64_PLAN_PATCHED = ARM64_PLAN[:8] + hexb("23008052") + ARM64_PLAN[12:]

# ARM64 логин: LDRB W2,[X0,#8] + TBNZ W2,#0
ARM64_LOGIN = hexb("""
    010000b5 000000b4 02204039 02000037 000000 94
""")


def rng(data):
    return [(0, len(data))]


class BackendGateTests(unittest.TestCase):
    def test_backend_unpatched(self):
        data = PAD + BACKEND_ORIG + PAD
        st, off = p.CLI_X64_BACKEND.state(data, rng(data))
        self.assertEqual(st, "unpatched")
        self.assertEqual(off, len(PAD))

    def test_backend_patched(self):
        data = PAD + BACKEND_PATCHED + PAD
        st, _off = p.CLI_X64_BACKEND.state(data, rng(data))
        self.assertEqual(st, "patched")

    def test_backend_fix_is_four_nops_at_18(self):
        (delta, fix), = p.CLI_X64_BACKEND.fixes
        self.assertEqual(delta, 18)
        self.assertEqual(fix, b"\x90" * 4)

    def test_backend_does_not_match_plan(self):
        data = PAD + PLAN_ORIG + PAD
        with self.assertRaises(p.SigError):
            p.CLI_X64_BACKEND.state(data, rng(data))

    def test_backend_does_not_match_long_layout(self):
        data = PAD + X64_LONG + PAD
        with self.assertRaises(p.SigError):
            p.CLI_X64_BACKEND.state(data, rng(data))


class PlanGateX64Tests(unittest.TestCase):
    def test_plan_unpatched_and_patched(self):
        data = PAD + PLAN_ORIG + PAD
        st, off = p.CLI_X64_PLAN.state(data, rng(data))
        self.assertEqual((st, off), ("unpatched", len(PAD)))
        data2 = PAD + PLAN_PATCHED + PAD
        self.assertEqual(p.CLI_X64_PLAN.state(data2, rng(data2))[0], "patched")

    def test_plan_does_not_match_backend(self):
        data = PAD + BACKEND_ORIG + PAD
        with self.assertRaises(p.SigError):
            p.CLI_X64_PLAN.state(data, rng(data))


class PlanGateArm64Tests(unittest.TestCase):
    def test_arm64_plan_unpatched_and_patched(self):
        data = PAD + ARM64_PLAN + PAD
        st, off = p.CLI_ARM64_PLAN.state(data, rng(data))
        self.assertEqual((st, off), ("unpatched", len(PAD)))
        data2 = PAD + ARM64_PLAN_PATCHED + PAD
        self.assertEqual(p.CLI_ARM64_PLAN.state(data2, rng(data2))[0], "patched")

    def test_arm64_plan_does_not_match_login(self):
        data = PAD + ARM64_LOGIN + PAD
        with self.assertRaises(p.SigError):
            p.CLI_ARM64_PLAN.state(data, rng(data))

    def test_arm64_login_still_matches(self):
        data = PAD + ARM64_LOGIN + PAD
        st, _off = p.CLI_ARM64.state(data, rng(data))
        self.assertEqual(st, "unpatched")


class ResolveAllCliGatesTests(unittest.TestCase):
    def test_both_gates_in_one_binary(self):
        data = PAD + X64_LONG + PAD + PLAN_ORIG + PAD
        gates = p.resolve_cli_gates(data, rng(data), "x64")
        self.assertEqual([g[0] for g in gates], ["cli", "cli-plan"])

    def test_v1_does_not_duplicate_v2_site(self):
        data = PAD + X64_LONG + PAD
        gates = p.resolve_cli_gates(data, rng(data), "x64")
        self.assertEqual(len(gates), 1)
        self.assertEqual(gates[0][0], "cli")

    def test_arm64_both_gates(self):
        data = PAD + ARM64_LOGIN + PAD + ARM64_PLAN + PAD
        gates = p.resolve_cli_gates(data, rng(data), "arm64")
        self.assertEqual([g[0] for g in gates], ["cli", "cli-plan"])

    def test_arm64_gates_are_not_tried_on_x64(self):
        data = PAD + ARM64_LOGIN + PAD
        with self.assertRaises(p.SigError):
            p.resolve_cli_gates(data, rng(data), "x64")

    def test_apply_makes_every_gate_patched(self):
        data = PAD + X64_LONG + PAD + PLAN_ORIG + PAD
        gates = p.resolve_cli_gates(data, rng(data), "x64")
        new = p._apply_cli_gates(data, gates)
        again = p.resolve_cli_gates(new, rng(new), "x64")
        self.assertEqual([g[1] for g in again], ["patched", "patched"])
        self.assertNotEqual(new, data)

    def test_apply_is_idempotent(self):
        data = PAD + X64_LONG + PAD + PLAN_ORIG + PAD
        once = p._apply_cli_gates(data, p.resolve_cli_gates(data, rng(data), "x64"))
        twice = p._apply_cli_gates(once, p.resolve_cli_gates(once, rng(once), "x64"))
        self.assertEqual(once, twice)


class CliSummaryTests(unittest.TestCase):
    def test_summary_patched_unpatched_partial(self):
        self.assertEqual(p._cli_summary([("cli", "patched", 0)]), "patched")
        self.assertEqual(p._cli_summary([("cli", "unpatched", 0)]), "unpatched")
        st = p._cli_summary([("cli", "patched", 0), ("cli-plan", "unpatched", 9)])
        self.assertTrue(st.startswith("partial-"))
        self.assertIn("cli-plan=unpatched", st)

    def test_summary_empty_is_unknown(self):
        self.assertEqual(p._cli_summary([]), "unknown")


class CliFileEndToEndTests(unittest.TestCase):
    """scan_cli/do_patch_cli на настоящем файле: патчатся ОБА гейта, есть бэкап."""

    @staticmethod
    def _pe(code: bytes) -> bytes:
        pe_off = 0x80
        raw_off = 0x200
        data = bytearray(raw_off + len(code))
        data[0:2] = b"MZ"
        data[0x3C:0x40] = (pe_off).to_bytes(4, "little")
        data[pe_off:pe_off + 4] = b"PE\0\0"
        coff = pe_off + 4
        data[coff:coff + 2] = (0x8664).to_bytes(2, "little")     # x64
        data[coff + 2:coff + 4] = (1).to_bytes(2, "little")      # 1 section
        data[coff + 16:coff + 18] = (0).to_bytes(2, "little")    # sizeopt = 0
        sec = coff + 20
        data[sec:sec + 6] = b".text\0"
        data[sec + 8:sec + 12] = len(code).to_bytes(4, "little")  # vsize
        data[sec + 12:sec + 16] = (0x1000).to_bytes(4, "little")  # va
        data[sec + 16:sec + 20] = len(code).to_bytes(4, "little")  # rawsize
        data[sec + 20:sec + 24] = raw_off.to_bytes(4, "little")    # rawptr
        data[sec + 36:sec + 40] = (0x20000000).to_bytes(4, "little")  # execute
        data[raw_off:] = code
        return bytes(data)

    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.tmp.name) / "agy.exe"

    def tearDown(self):
        self.tmp.cleanup()

    def test_patches_login_and_plan_and_keeps_backup(self):
        self.path.write_bytes(self._pe(PAD + X64_LONG + PAD + PLAN_ORIG + PAD))
        self.assertEqual(p.scan_cli(self.path)[0], "unpatched")
        self.assertEqual(p.do_patch_cli(self.path), "patched")
        st, res, _ = p.scan_cli(self.path)
        self.assertEqual(st, "patched")
        self.assertEqual(res["cli"][0], "patched")
        self.assertEqual(res["cli-plan"][0], "patched")
        bak = pathlib.Path(str(self.path) + ".agybak")
        self.assertTrue(bak.exists())
        self.assertEqual(p.scan_cli(bak)[0], "unpatched")

    def test_second_run_is_already_patched(self):
        self.path.write_bytes(self._pe(PAD + X64_LONG + PAD + PLAN_ORIG + PAD))
        self.assertEqual(p.do_patch_cli(self.path), "patched")
        self.assertEqual(p.do_patch_cli(self.path), "already-patched")

    def test_unknown_binary_is_not_touched(self):
        raw = self._pe(PAD * 8)
        self.path.write_bytes(raw)
        res = p.do_patch_cli(self.path)
        self.assertTrue(res.startswith("pattern-not-found"), res)
        self.assertEqual(self.path.read_bytes(), raw)
        self.assertFalse(pathlib.Path(str(self.path) + ".agybak").exists())


if __name__ == "__main__":
    unittest.main()
