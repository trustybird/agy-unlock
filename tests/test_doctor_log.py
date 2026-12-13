"""doctor: детект отказа планов 2.40 в логе language_server.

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

PLANS_LINE = (
    '[ls] ERROR: logging before google.Init: I1212 13:39:05.474455     454 '
    'plans.go:332] Plans of the unified session: 0 listed; personal lookup '
    'PLAN_SOURCE_STATUS_OK (err=<nil>, refusal="Your current account is not '
    'eligible for Antigravity, because it is not currently available in your '
    'location.", shown=true), business lookup PLAN_SOURCE_STATUS_OK'
)
LICENSE_LINE = (
    '[ls] ERROR: logging before google.Init: I1212 13:39:05.474992     454 '
    'login_telemetry.go:435] [auth-login] attempt=1 done '
    'failure_kind=license_required last_step=code_exchanged outcome=error'
)


class ScanLsLogTests(unittest.TestCase):
    def test_plans_refusal_line_detected(self):
        verdict, detail, count, ts = p._scan_ls_log(PLANS_LINE)
        self.assertEqual(verdict, "location-block")
        self.assertEqual(detail, "plans-refusal")
        self.assertEqual(count, 1)
        self.assertEqual(ts, "1212 13:39:05")

    def test_license_required_line_detected(self):
        verdict, detail, count, ts = p._scan_ls_log(LICENSE_LINE)
        self.assertEqual(verdict, "location-block")
        self.assertEqual(detail, "plans-refusal")
        self.assertEqual(count, 1)

    def test_same_event_counted_once(self):
        _v, _d, count, _ts = p._scan_ls_log(PLANS_LINE + "\n" + LICENSE_LINE)
        self.assertEqual(count, 1)

    def test_unsupported_location_still_detected(self):
        verdict, detail, count, _ts = p._scan_ls_log(
            'E1212 13:39:05 API Error: {Reason:UNSUPPORTED_LOCATION}')
        self.assertEqual(verdict, "location-block")
        self.assertEqual(detail, "403 UNSUPPORTED_LOCATION")
        # строка «API Error» — дубль JSON-блока, счётчик намеренно не растёт


if __name__ == "__main__":
    unittest.main()
