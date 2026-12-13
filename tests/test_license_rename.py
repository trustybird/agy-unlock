"""rename-гейт для поля license_required (Antigravity 2.40).

Запуск: python -m unittest discover -s tests -v
"""
import importlib.util
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

_PATCHER = pathlib.Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)

DESC = b"\x0a\x10license_required\x52\x0flicenseRequired"
GO_TAG = b'protobuf:"bytes,1,opt,name=license_required,json=licenseRequired,proto3"'
PAD = b"\x90" * 32

# Менеджер, у которого байтовые гейты и rename уже на месте: дальше решает
# только license-поле. Синтетика: подменяем лишь разбор PE.
AUTH_PATCHED = bytes.fromhex("c64008019090488b04249048899060")
RENAME_PATCHED = b'json:"inexigible,omitempty"'
LICENSE_ORIG = DESC + b".exa.language_server_pb.LicenseRequiredInfo" + GO_TAG
LICENSE_PATCHED = (
    b"\x0a\x10licenxe_required\x52\x0flicenxeRequired"
    b".exa.language_server_pb.LicenseRequiredInfo"
    b'protobuf:"bytes,1,opt,name=licenxe_required,json=licenxeRequired,proto3"'
)


def _sample():
    return PAD + DESC + b".exa.language_server_pb.LicenseRequiredInfo" + GO_TAG + PAD


def _manager(license_blob):
    return PAD + AUTH_PATCHED + PAD + RENAME_PATCHED + PAD + license_blob + PAD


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


def _exec_info_stub(path):
    return [(0, len(path.read_bytes()))], "x64"


class UnlockLicenseTests(unittest.TestCase):
    def _run_unlock(self, content):
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "language_server.exe"
            f.write_bytes(content)
            with mock.patch.object(p, "exec_info", side_effect=_exec_info_stub):
                result = p.do_unlock(f)
            return result, f.read_bytes()

    def test_scan_manager_reports_license_rename(self):
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "language_server.exe"
            f.write_bytes(_manager(LICENSE_ORIG))
            with mock.patch.object(p, "exec_info", side_effect=_exec_info_stub):
                st, res, _ = p.scan_manager(f)
        self.assertTrue(st.startswith("partial"), st)
        self.assertEqual(res["license-rename"], ("unpatched", None))

    def test_unlock_applies_license_rename(self):
        result, data = self._run_unlock(_manager(LICENSE_ORIG))
        self.assertTrue(result.startswith("patched"), result)
        self.assertEqual(p.license_rename_state(data)[0], "patched")
        self.assertIn(b"licenxe_required", data)
        self.assertNotIn(b"license_required", data)

    def test_already_patched_license_field_is_noop(self):
        result, data = self._run_unlock(_manager(LICENSE_PATCHED))
        self.assertEqual(result, "already-patched")
        self.assertEqual(data, _manager(LICENSE_PATCHED))


if __name__ == "__main__":
    unittest.main()
