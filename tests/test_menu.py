"""Тесты интерактивного меню: пункт проверки DNS (doctor).

Запуск: python -m unittest discover -s tests -v
"""
import importlib.util
import io
import pathlib
import sys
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


if __name__ == "__main__":
    unittest.main()
