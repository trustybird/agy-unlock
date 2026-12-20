"""Agysha public command and update-source integration."""
import importlib.util
import io
import os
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


class BrandingTests(unittest.TestCase):
    def test_help_displays_new_command_and_title(self):
        out = io.StringIO()
        with redirect_stdout(out), self.assertRaises(SystemExit) as stopped:
            p.main(["--help"])
        self.assertEqual(stopped.exception.code, 0)
        self.assertIn("usage: agysha", out.getvalue())
        self.assertIn("Agysha - unlock Antigravity", out.getvalue())

    def test_version_uses_new_command_and_plain_number(self):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(p.main(["version"]), 0)
        self.assertEqual(out.getvalue(), "agysha 2.4.13\n")

    def test_menu_points_to_new_repository(self):
        out = io.StringIO()
        with redirect_stdout(out):
            p._banner()
        self.assertIn("Agysha - unlock Antigravity", out.getvalue())
        self.assertIn("github.com/trustybird/agy-unlock", out.getvalue())

    def test_new_optout_prevents_network_and_state_changes(self):
        for env in ({"AGYSHA_NO_UPDATE": "1"},
                    {"AGY_UNLOCK_NO_UPDATE": "1"},
                    {"AGYSHA_NO_UPDATE": "0", "AGY_UNLOCK_NO_UPDATE": "1"},
                    {"AGYSHA_NO_UPDATE": "1", "AGY_UNLOCK_NO_UPDATE": "0"}):
            with self.subTest(env=env), \
                    mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(p, "_cleanup_old_exe", side_effect=AssertionError("state changed")), \
                    mock.patch.object(p, "_fetch_latest_release", side_effect=AssertionError("network")):
                self.assertEqual(p.autoupdate_check(), "skipped")

    def test_source_update_fetches_and_installs_from_new_repository(self):
        payload = b'VERSION = "9.9.9"\n'

        def opener(request, timeout=None):
            self.assertEqual(request.full_url,
                             "https://raw.githubusercontent.com/trustybird/agy-unlock/v9.9.9/patcher.py")
            self.assertEqual(request.get_header("User-agent"), "agysha")
            return io.BytesIO(payload)

        with tempfile.TemporaryDirectory() as td:
            target = pathlib.Path(td) / "agysha.py"
            target.write_bytes(b"original")
            with mock.patch.object(p, "_self_path", return_value=target):
                self.assertTrue(p._install_update({"tag_name": "v9.9.9"}, _open=opener))
            self.assertEqual(target.read_bytes(), payload)
            self.assertEqual(target.with_name("agysha.py.bak").read_bytes(), b"original")


if __name__ == "__main__":
    unittest.main()
