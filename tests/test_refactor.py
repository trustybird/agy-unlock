"""Behavioral contracts for the internal, single-file refactoring."""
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


class GateSummaryTests(unittest.TestCase):
    def test_scans_agree_on_rename_only_states(self):
        cases = (
            (b"unrecognized", "unknown", {}),
            (b"ineligible", "unpatched", {"rename": ("unpatched", None)}),
            (b"inexigible", "patched", {"rename": ("patched", None)}),
            (b"ineligible inexigible", "partial-rename=partial", {"rename": ("partial", None)}),
        )
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "binary"
            for content, status, gates in cases:
                target.write_bytes(content)
                for scanner in (p.scan_manager, p.scan_cli):
                    with self.subTest(content=content, scanner=scanner.__name__):
                        self.assertEqual(scanner(target), (status, gates, {}))

    def test_summary_priorities_and_deterministic_order(self):
        cases = (
            ({}, "unknown"),
            ({"auth": ("patched", 12)}, "patched"),
            ({"cli": ("unpatched", 2)}, "unpatched"),
            ({"rename": ("partial", None)}, "partial-rename=partial"),
            ({"rename": ("patched", None), "auth": ("unpatched", 3)},
             "partial-auth=unpatched+rename=patched"),
            ({"rename": ("partial", None), "auth": ("ambiguous:two matches", None)},
             "ambiguous-auth=ambiguous:two matches+rename=partial"),
        )
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "binary"
            target.write_bytes(b"unrecognized")
            for results, expected in cases:
                gates = [(name, state, offset, None) for name, (state, offset) in results.items()]
                with self.subTest(results=results), \
                        mock.patch.object(p, "resolve_cli_gates", return_value=gates):
                    self.assertEqual(p.scan_cli(target), (expected, results, {}))


class CliPatchContractTests(unittest.TestCase):
    def test_rename_only_bytes_backup_and_repeat_result(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "agy"
            original = b"prefix ineligible suffix"
            target.write_bytes(original)
            self.assertEqual(p.do_patch_cli(target), "patched (rename)")
            self.assertEqual(target.read_bytes(), b"prefix inexigible suffix")
            self.assertEqual(pathlib.Path(str(target) + ".agybak").read_bytes(), original)
            self.assertEqual(p.do_patch_cli(target),
                             "pattern-not-found:cli: сигнатура не найдена (неподдерживаемая версия?)")

    def test_rename_only_verify_failure_restores_original(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "agy"
            target.write_bytes(b"prefix ineligible suffix")
            with mock.patch.object(p, "scan_cli", return_value=("unknown", {}, {})):
                self.assertEqual(p.do_patch_cli(target), "verify-failed;rolled-back")
            self.assertEqual(target.read_bytes(), b"prefix ineligible suffix")

    def test_rename_only_locked_file_keeps_bytes_and_has_no_backup(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "agy"
            target.write_bytes(b"ineligible")
            with mock.patch.object(p, "_locked_win", return_value=True):
                result = p.do_patch_cli(target)
            self.assertEqual(result, "locked: close Antigravity CLI first (file is busy), then retry")
            self.assertEqual(target.read_bytes(), b"ineligible")
            self.assertFalse(pathlib.Path(str(target) + ".agybak").exists())


class TargetCommandTests(unittest.TestCase):
    def test_explicit_unlock_and_status_for_each_target(self):
        cases = (
            ("language_server", b"ineligible license_required", b"inexigible licenxe_required", "manager"),
            ("agy", b"ineligible", b"inexigible", "cli"),
            ("main.js", b"x.resetIsTierGCPTos(),this.isGoogleInternal;",
             b"x.resetIsTierGCPTos(),true;", "ide"),
        )
        with tempfile.TemporaryDirectory() as td:
            for filename, original, expected, kind in cases:
                with self.subTest(kind=kind):
                    target = pathlib.Path(td) / filename
                    target.write_bytes(original)
                    out = io.StringIO()
                    with mock.patch.object(p, "_ide_cache_dirs", return_value=[]), redirect_stdout(out):
                        rc = p.cmd_unlock("all", False, str(target), plans=False)
                        p.cmd_status(str(target))
                    self.assertEqual(rc, 0)
                    self.assertEqual(target.read_bytes(), expected)
                    self.assertIn(f"[*] {kind}: {target}", out.getvalue())
                    self.assertIn("статус: patched", out.getvalue())

    def test_manager_cli_flags_keep_plan_gate_untouched(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "language_server"
            plans = bytes.fromhex("837a60010f1f40000f852f040000")
            target.write_bytes(b"ineligible" + b"\x90" * 64 + plans)
            with mock.patch.object(p, "autoupdate_check", return_value="skipped"), \
                    redirect_stdout(io.StringIO()):
                rc = p.main(["unlock", "manager", "--path", str(target), "--if-needed", "--no-plans"])
            self.assertEqual(rc, 0)
            self.assertEqual(target.read_bytes(), b"inexigible" + b"\x90" * 64 + plans)


if __name__ == "__main__":
    unittest.main()
