"""Regressions found during the local audit: backups, restore, discovery, CLI."""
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

JS_ORIGINAL = b"v.resetIsTierGCPTos(),this.isGoogleInternal;"
JS_PATCHED = b"v.resetIsTierGCPTos(),true;"
CLI_ORIGINAL = bytes.fromhex(
    "4885c00f85010000004885c90f8401000000"
    "807908000f85010000004889c890e8aabbccdd")
CLI_PATCHED = bytes.fromhex(
    "4885c00f85010000004885c90f8401000000"
    "909090900f85010000004889c890e8aabbccdd")


class RestoreTests(unittest.TestCase):
    def test_js_restore_prefers_clean_previous_backup(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "main.js"
            backup = pathlib.Path(str(target) + ".agybak")
            previous = pathlib.Path(str(target) + ".agybak.prev")
            target.write_bytes(JS_PATCHED)
            backup.write_bytes(JS_PATCHED)
            previous.write_bytes(JS_ORIGINAL)
            result = p.do_restore(target)
            self.assertEqual(target.read_bytes(), JS_ORIGINAL)
            self.assertEqual(result, "restored")

    def test_mixed_cli_gates_do_not_overwrite_clean_backup(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "agy.exe"
            original = b"\x90" * 32 + CLI_ORIGINAL + b" ineligible "
            partial = b"\x90" * 32 + CLI_PATCHED + b" ineligible "
            target.write_bytes(partial)
            backup = pathlib.Path(str(target) + ".agybak")
            backup.write_bytes(original)
            self.assertTrue(p.scan_cli(target)[0].startswith("partial"))
            self.assertIsNone(p._ensure_backup(target))
            self.assertEqual(backup.read_bytes(), original)
            self.assertEqual(target.read_bytes(), partial)

    def test_bulk_restore_fails_when_backup_is_still_patched(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "main.js"
            target.write_bytes(JS_PATCHED)
            pathlib.Path(str(target) + ".agybak").write_bytes(JS_PATCHED)
            with mock.patch.object(p, "resolve_targets", return_value={"ide": target}), \
                    redirect_stdout(io.StringIO()):
                result = p.cmd_restore("all", None)
            self.assertNotEqual(result, 0)
            self.assertEqual(target.read_bytes(), JS_PATCHED)

    def test_explicit_asar_restore_succeeds(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "app.asar"
            pathlib.Path(str(target) + ".bak").write_bytes(b"original archive")
            app = pathlib.Path(td) / "app"
            app.mkdir()
            (app / "main.js").write_bytes(JS_PATCHED)
            with redirect_stdout(io.StringIO()):
                result = p.cmd_restore("ide", str(target))
            self.assertEqual(result, 0)
            self.assertEqual(target.read_bytes(), b"original archive")
            self.assertFalse(app.exists())

    def test_bulk_clean_restore_succeeds(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "main.js"
            target.write_bytes(JS_PATCHED)
            pathlib.Path(str(target) + ".agybak").write_bytes(JS_ORIGINAL)
            with mock.patch.object(p, "resolve_targets", return_value={"ide": target}), \
                    redirect_stdout(io.StringIO()):
                result = p.cmd_restore("all", None)
            self.assertEqual(result, 0)
            self.assertEqual(target.read_bytes(), JS_ORIGINAL)


class DiscoveryTests(unittest.TestCase):
    def test_rotated_plans_backup_is_not_a_target(self):
        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "language_server.exe"
            backup = pathlib.Path(str(target) + ".preplansbak.prev")
            target.write_bytes(b"original executable")
            backup.write_bytes(b"previous build")
            self.assertEqual(p._dedup([backup, target]), [target])

    def test_matching_directory_is_not_a_target(self):
        with tempfile.TemporaryDirectory() as td:
            directory = pathlib.Path(td) / "language_server_cache"
            directory.mkdir()
            target = pathlib.Path(td) / "language_server.exe"
            target.write_bytes(b"original executable")
            self.assertEqual(p._dedup([directory, target, target]), [target])


class DaemonCliTests(unittest.TestCase):
    def test_invalid_poll_fails_before_discovering_targets(self):
        for value in ("0", "-1", "nan", "inf"):
            with self.subTest(poll=value), \
                    mock.patch.object(p, "autoupdate_check", return_value="skipped"), \
                    mock.patch.object(p, "find_all_targets", side_effect=AssertionError("invalid poll")), \
                    redirect_stdout(io.StringIO()):
                result = p.main(["daemon", "refresh", "--poll", value])
                self.assertNotEqual(result, 0)

    def test_valid_refresh_returns_success(self):
        with mock.patch.object(p, "autoupdate_check", return_value="skipped"), \
                mock.patch.object(p, "find_all_targets", return_value={}), \
                redirect_stdout(io.StringIO()):
            result = p.main(["daemon", "refresh", "--poll", "0.01"])
        self.assertEqual(result, 0)


if __name__ == "__main__":
    unittest.main()
