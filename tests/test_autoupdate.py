"""Тесты автообновления патчера: версии, троттлинг, установка, запуск.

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


class VerCoreTests(unittest.TestCase):
    def test_strips_v_prefix(self):
        self.assertEqual(p._ver_core("v2.3.0"), (2, 3, 0))

    def test_strips_analog_suffix(self):
        self.assertEqual(p._ver_core("2.3.0-analog"), (2, 3, 0))

    def test_newer_true(self):
        self.assertTrue(p._is_newer("v2.4.0", "2.3.0-analog"))

    def test_no_downgrade(self):
        self.assertFalse(p._is_newer("v2.3.0", "2.4.0-analog"))

    def test_equal_not_newer(self):
        self.assertFalse(p._is_newer("v2.3.0", "v2.3.0"))


class UpdateDueTests(unittest.TestCase):
    NOW = 1_700_000_000.0

    def test_no_state_due(self):
        self.assertTrue(p._update_due({}, self.NOW))

    def test_fresh_not_due(self):
        self.assertFalse(p._update_due({"last_check": self.NOW - 100}, self.NOW))

    def test_stale_due(self):
        self.assertTrue(p._update_due({"last_check": self.NOW - 90000}, self.NOW))


if __name__ == "__main__":
    unittest.main()
