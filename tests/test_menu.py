"""Тесты интерактивного меню: пункт проверки DNS (doctor).

Запуск: python -m unittest discover -s tests -v
"""
import importlib.util
import io
import pathlib
import sys
import tempfile
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

_PATCHER = pathlib.Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)


class InteractiveMenuTests(unittest.TestCase):
    def test_dns_check_item_runs_doctor(self):
        out = io.StringIO()
        with mock.patch.object(p, "_menu_state", return_value={}), \
                mock.patch.object(p, "_print_menu_panel", lambda state: None), \
                mock.patch.object(p, "_pause", lambda: None), \
                mock.patch.object(p, "_clear", lambda: None), \
                mock.patch.object(p, "cmd_doctor") as doctor, \
                mock.patch("builtins.input", side_effect=["8", "0"]), \
                redirect_stdout(out):
            p.interactive()
        doctor.assert_called_once_with()
        self.assertIn("DNS check (doctor)", out.getvalue())

    def test_exit_still_works(self):
        with mock.patch.object(p, "_menu_state", return_value={}), \
                mock.patch.object(p, "_print_menu_panel", lambda state: None), \
                mock.patch("builtins.input", side_effect=["0"]):
            p.interactive()  # не должен падать и не должен звать doctor


class _FakeProc:
    def __init__(self, on_first_poll):
        self._on_first_poll = on_first_poll
        self._n = 0

    def poll(self):
        self._n += 1
        if self._n == 1:
            self._on_first_poll()
            return None
        return 0


class LaunchAntigravityTests(unittest.TestCase):
    def test_exe_derived_from_ls_path(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ls = root / "resources" / "bin" / "language_server.exe"
            ls.parent.mkdir(parents=True)
            ls.write_bytes(b"x")
            self.assertIsNone(p._antigravity_exe(ls))
            exe = root / "Antigravity.exe"
            exe.write_bytes(b"x")
            self.assertEqual(p._antigravity_exe(ls), exe)

    def test_launch_writes_log_lines_to_file_only_path_in_console(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            logs = root / "logs"
            logs.mkdir()
            main_log = logs / "main.log"
            main_log.write_text("old line\n", encoding="utf-8")
            exe = root / "Antigravity.exe"
            exe.write_bytes(b"x")
            launch_log = root / "launch.log"
            seen = {}

            def on_poll():
                with main_log.open("a", encoding="utf-8") as fh:
                    fh.write("new debug line\n")

            def fake_popen(args, **kw):
                seen["args"] = args
                seen["kw"] = kw
                return _FakeProc(on_poll)

            fake_mod = types.SimpleNamespace(Popen=fake_popen, STDOUT=2)
            out = io.StringIO()
            with mock.patch.dict(sys.modules, {"subprocess": fake_mod}), \
                    redirect_stdout(out):
                rc = p._launch_antigravity(exe, logs, launch_log, poll_interval=0.01)
            self.assertEqual(rc, 0)
            self.assertEqual(seen["args"], [str(exe)])
            text = out.getvalue()
            self.assertIn(str(launch_log), text)
            self.assertNotIn("new debug line", text)
            file_text = launch_log.read_text(encoding="utf-8")
            self.assertIn("new debug line", file_text)
            self.assertNotIn("old line", file_text)

    def test_menu_item_9_launches(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            ls = root / "resources" / "bin" / "language_server.exe"
            ls.parent.mkdir(parents=True)
            ls.write_bytes(b"x")
            exe = root / "Antigravity.exe"
            exe.write_bytes(b"x")
            state = {"manager": (str(ls), "patched")}
            with mock.patch.object(p, "_menu_state", return_value=state), \
                    mock.patch.object(p, "_print_menu_panel", lambda s: None), \
                    mock.patch.object(p, "_pause", lambda: None), \
                    mock.patch.object(p, "_clear", lambda: None), \
                    mock.patch.object(p, "_launch_antigravity") as launch, \
                    mock.patch("builtins.input", side_effect=["9", "0"]), \
                    redirect_stdout(io.StringIO()):
                p.interactive()
            launch.assert_called_once()
            self.assertEqual(launch.call_args[0][0], exe)


class LaunchErrorLoggingTests(unittest.TestCase):
    def test_popen_failure_only_path_in_console(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            logs = root / "logs"
            logs.mkdir()
            exe = root / "Antigravity.exe"
            exe.write_bytes(b"x")
            launch_log = root / "antigravity-launch.log"

            def boom(args, **kw):
                raise OSError("boom-launch")

            fake_mod = types.SimpleNamespace(Popen=boom, STDOUT=2)
            out = io.StringIO()
            with mock.patch.dict(sys.modules, {"subprocess": fake_mod}), \
                    redirect_stdout(out):
                rc = p._launch_antigravity(exe, logs, launch_log, poll_interval=0.01)
            self.assertEqual(rc, 1)
            text = out.getvalue()
            self.assertIn(str(launch_log), text)
            self.assertNotIn("boom-launch", text)
            self.assertIn("boom-launch", launch_log.read_text(encoding="utf-8"))

    def test_menu9_not_found_only_path_in_console(self):
        with tempfile.TemporaryDirectory() as td:
            launch_log = pathlib.Path(td) / "antigravity-launch.log"
            out = io.StringIO()
            with mock.patch.object(p, "_menu_state",
                                   return_value={"manager": (None, "not found")}), \
                    mock.patch.object(p, "_print_menu_panel", lambda s: None), \
                    mock.patch.object(p, "_pause", lambda: None), \
                    mock.patch.object(p, "_clear", lambda: None), \
                    mock.patch.object(p, "_state_path", return_value=launch_log), \
                    mock.patch("builtins.input", side_effect=["9", "0"]), \
                    redirect_stdout(out):
                p.interactive()
            text = out.getvalue()
            self.assertIn(str(launch_log), text)
            self.assertIn("not found", launch_log.read_text(encoding="utf-8"))


class BannerTests(unittest.TestCase):
    def test_banner_shows_patcher_version(self):
        out = io.StringIO()
        with redirect_stdout(out):
            p._banner()
        self.assertIn(f"{p.TOOL_NAME} {p.VERSION}", out.getvalue())


if __name__ == "__main__":
    unittest.main()
