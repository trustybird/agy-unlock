"""rename-гейт для поля license_required (Antigravity 2.40).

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

DESC = b"\x0a\x10license_required\x52\x0flicenseRequired"
GO_TAG = b'protobuf:"bytes,1,opt,name=license_required,json=licenseRequired,proto3"'
PAD = b"\x90" * 32


def _sample():
    return PAD + DESC + b".exa.language_server_pb.LicenseRequiredInfo" + GO_TAG + PAD


class LicenseRenameTests(unittest.TestCase):
    def test_state_unpatched_and_patched(self):
        data = _sample()
        st, n = p.license_rename_state(data)
        self.assertEqual(st, "unpatched")
        self.assertEqual(n, 4)
        new, cnt = p._apply_license_rename(data)
        self.assertEqual(cnt, 4)
        self.assertEqual(new.count(b"licenxe_required"), 2)
        self.assertEqual(new.count(b"licenxeRequired"), 2)
        st, n = p.license_rename_state(new)
        self.assertEqual(st, "patched")
        self.assertEqual(n, 4)

    def test_type_name_untouched(self):
        data = _sample()
        new, _cnt = p._apply_license_rename(data)
        self.assertIn(b".exa.language_server_pb.LicenseRequiredInfo", new)

    def test_unknown_when_field_absent(self):
        st, n = p.license_rename_state(b"no protobuf field here")
        self.assertEqual((st, n), ("unknown", 0))

    def test_original_ineligible_gate_unchanged(self):
        data = b"\x0a\x0aineligible\x52\x0aineligible"
        st, n = p.rename_state(data)
        self.assertEqual((st, n), ("unpatched", 2))
        new, cnt = p._apply_rename(data)
        self.assertEqual(cnt, 2)
        self.assertEqual(p.rename_state(new)[0], "patched")


if __name__ == "__main__":
    unittest.main()
