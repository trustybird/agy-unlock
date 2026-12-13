"""Версии и release tags: строгая валидация и запрет даунгрейда (задача §6).

Раньше _ver_core молча превращал мусор в 0 и терял всё после '-'; теперь
некорректная версия — ошибка. Единый формат: tag 'vX.Y.Z', внутренняя
VERSION 'X.Y.Z-analog' (спецификация — docs/release-verification.md §2).

Запуск: python -m unittest discover -s tests -v
"""
import importlib.util
import pathlib
import sys
import unittest
from unittest import mock

_PATCHER = pathlib.Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)


class VerCoreValidTests(unittest.TestCase):
    def test_v_prefixed(self):
        self.assertEqual(p._ver_core("v1.2.3"), (1, 2, 3))

    def test_plain(self):
        self.assertEqual(p._ver_core("1.2.3"), (1, 2, 3))

    def test_analog_suffix(self):
        self.assertEqual(p._ver_core("2.4.5-analog"), (2, 4, 5))
        self.assertEqual(p._ver_core("v2.4.5-analog"), (2, 4, 5))

    def test_zeros(self):
        self.assertEqual(p._ver_core("v0.0.0"), (0, 0, 0))

    def test_project_version_parses(self):
        self.assertEqual(p._ver_core(p.VERSION), (2, 4, 5))

    def test_single_zero_components(self):
        self.assertEqual(p._ver_core("v1.0.3"), (1, 0, 3))


class VerCoreInvalidTests(unittest.TestCase):
    """Всё из списка задачи §6: отвергается, а не превращается в ноль."""

    def assert_bad(self, v):
        with self.assertRaises(ValueError, msg=repr(v)):
            p._ver_core(v)

    def test_two_components(self):
        self.assert_bad("v1.2")
        self.assert_bad("1.2")

    def test_prerelease_suffix(self):
        self.assert_bad("v1.2.3-beta")

    def test_build_metadata(self):
        self.assert_bad("v1.2.3+build")

    def test_double_dot(self):
        self.assert_bad("v1..3")

    def test_non_numeric_component(self):
        self.assert_bad("v1.x.3")

    def test_empty(self):
        self.assert_bad("")
        self.assert_bad(None)

    def test_whitespace(self):
        self.assert_bad(" 1.2.3")
        self.assert_bad("1.2.3 ")
        self.assert_bad("\tv1.2.3")

    def test_leading_zero(self):
        self.assert_bad("01.2.3")
        self.assert_bad("v1.02.3")

    def test_huge_component(self):
        self.assert_bad("v9999999999.0.0")     # > 2^31-1
        self.assert_bad("v1.99999999999.0")

    def test_four_components(self):
        self.assert_bad("1.2.3.4")

    def test_uppercase_v(self):
        self.assert_bad("V1.2.3")

    def test_unknown_suffix(self):
        self.assert_bad("1.2.3-analog-beta")
        self.assert_bad("1.2.3-rc1")

    def test_garbage(self):
        self.assert_bad("latest")
        self.assert_bad("v1.2.3.")
        self.assert_bad(".1.2.3")


class TagCoreTests(unittest.TestCase):
    def test_valid_tag(self):
        self.assertEqual(p._tag_core("v2.4.6"), (2, 4, 6))

    def test_tag_requires_v(self):
        with self.assertRaises(ValueError):
            p._tag_core("2.4.6")

    def test_tag_rejects_analog_suffix(self):
        with self.assertRaises(ValueError):
            p._tag_core("v2.4.6-analog")

    def test_tag_rejects_junk(self):
        for bad in ("", "latest", "v1.2", "v1.2.3-beta", "v1.x.3",
                    "v 1.2.3", "V1.2.3"):
            with self.assertRaises(ValueError, msg=bad):
                p._tag_core(bad)


class IsNewerTests(unittest.TestCase):
    def test_newer(self):
        self.assertTrue(p._is_newer("v2.4.6", "2.4.5-analog"))

    def test_older_not_newer(self):
        self.assertFalse(p._is_newer("v2.4.0", "2.4.5-analog"))

    def test_equal_not_newer(self):
        self.assertFalse(p._is_newer("v2.4.5", "2.4.5-analog"))
        self.assertFalse(p._is_newer("v2.4.5-analog", "v2.4.5"))

    def test_minor_beats_patch(self):
        self.assertTrue(p._is_newer("v2.5.0", "v2.4.99-analog"))
        self.assertFalse(p._is_newer("v2.4.99", "v2.5.0-analog"))

    def test_invalid_raises(self):
        for a, b in (("v1.2", "1.2.3"), ("1.2.3", "junk"),
                     ("", "1.2.3"), ("1.2.3", "")):
            with self.assertRaises(ValueError, msg=f"{a!r} vs {b!r}"):
                p._is_newer(a, b)


class _FakeResp:
    def __init__(self, data):
        self._data = data
        self._pos = 0

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        if n is None or n < 0:
            chunk = self._data[self._pos:]
            self._pos = len(self._data)
            return chunk
        chunk = self._data[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk


class DowngradeAndTagRefusalTests(unittest.TestCase):
    """_install_update обязан отказывать ДО скачивания артефактов, если
    тег некорректен или версия не новее установленной."""

    def _install(self, release):
        calls = []

        def op(req, timeout=None):
            calls.append(req)
            return _FakeResp(b"x")

        ok = p._install_update(release, _open=op)
        return ok, calls

    def test_downgrade_refused_before_download(self):
        ok, calls = self._install({"tag_name": "v1.0.0"})
        self.assertFalse(ok)
        self.assertEqual(calls, [])

    def test_equal_version_refused(self):
        ok, calls = self._install({"tag_name": "v2.4.5"})
        self.assertFalse(ok)
        self.assertEqual(calls, [])

    def test_malformed_tag_refused(self):
        for tag in ("2.4.6", "latest", "v9.9", "v9.9.9-beta", ""):
            ok, calls = self._install({"tag_name": tag})
            self.assertFalse(ok, tag)
            self.assertEqual(calls, [], tag)

    def test_unprovisioned_key_refuses_even_with_manifest(self):
        """Без прошитого ключа даже подписанный манифест не принимается:
        _release_verify обязан отказать (заглушка -> fail-closed)."""
        manifest = (b"AGY-UNLOCK-MANIFEST v1\nversion: v9.9.9\n"
                    b"file: patcher.py sha256:" + b"ab" * 32 + b"\n")

        def op(req, timeout=None):
            url = req.full_url
            if url.endswith("manifest.txt"):
                return _FakeResp(manifest)
            if url.endswith("manifest.sig"):
                return _FakeResp(b"\x00" * 64)
            return _FakeResp(b"py payload")

        ok = p._install_update({"tag_name": "v9.9.9"}, _open=op)
        self.assertFalse(ok)

    def test_autoupdate_bad_tag_is_error_not_uptodate(self):
        with mock.patch.object(p, "_update_state_load", return_value={}), \
                mock.patch.object(p, "_update_state_stamp"), \
                mock.patch.object(p, "_write_error_log"), \
                mock.patch.object(p, "_fetch_latest_release",
                                  return_value={"tag_name": "garbage"}):
            self.assertEqual(p.autoupdate_check(_now=1700000000.0),
                             "error")


if __name__ == "__main__":
    unittest.main()
