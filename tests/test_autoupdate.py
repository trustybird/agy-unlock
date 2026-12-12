"""Тесты автообновления патчера: версии, троттлинг, установка, запуск.

Запуск: python -m unittest discover -s tests -v
"""
import hashlib
import importlib.util
import io
import json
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


def _release(tag="v9.9.9"):
    return {
        "tag_name": tag,
        "assets": [{
            "name": "agy-unlock-analog.exe",
            "browser_download_url": "https://example.invalid/agy-unlock-analog.exe",
            "digest": "sha256:" + "ab" * 32,
        }],
    }


def _opener(payload=None, exc=None):
    calls = []

    def open_(req, timeout=None):
        calls.append((req, timeout))
        if exc is not None:
            raise exc
        return _FakeResp(json.dumps(payload).encode("utf-8"))

    open_.calls = calls
    return open_


class FetchLatestTests(unittest.TestCase):
    def test_parses_release_json(self):
        rel = _release()
        op = _opener(rel)
        got = p._fetch_latest_release(_open=op)
        self.assertEqual(got, rel)
        self.assertIn("api.github.com/repos/trustybird/agy-unlock/releases/latest",
                      op.calls[0][0].full_url)
        self.assertEqual(op.calls[0][1], 5)  # timeout доходит до opener

    def test_opener_error_returns_none(self):
        self.assertIsNone(p._fetch_latest_release(_open=_opener(exc=OSError("down"))))

    def test_garbage_returns_none(self):
        def bad(req, timeout=None):
            return _FakeResp(b"not json")
        self.assertIsNone(p._fetch_latest_release(_open=bad))

    def test_api_down_fallback_to_redirect_tag(self):
        class RedirectResp(_FakeResp):
            def geturl(self):
                return "https://github.com/trustybird/agy-unlock/releases/tag/v9.9.9"

        def op(req, timeout=None):
            if "api.github.com" in req.full_url:
                raise OSError("403 rate limit")
            return RedirectResp(b"")

        got = p._fetch_latest_release(_open=op)
        self.assertEqual(got["tag_name"], "v9.9.9")
        asset = p._release_asset(got, "agy-unlock-analog.exe")
        self.assertTrue(asset["browser_download_url"].endswith(
            "/releases/download/v9.9.9/agy-unlock-analog.exe"))
        self.assertNotIn("digest", asset)


class ReleaseAssetTests(unittest.TestCase):
    def test_found(self):
        asset = p._release_asset(_release(), "agy-unlock-analog.exe")
        self.assertEqual(asset["name"], "agy-unlock-analog.exe")

    def test_missing(self):
        self.assertIsNone(p._release_asset(_release(), "nope.exe"))
        self.assertIsNone(p._release_asset({}, "agy-unlock-analog.exe"))


class AutoupdateCheckTests(unittest.TestCase):
    NOW = 1_700_000_000.0

    def _check(self, release=None, state=None, exc=None, env=None):
        op = _opener(release, exc=exc)
        install = mock.Mock(return_value=True)
        with mock.patch.object(p, "_update_state_load", return_value=state or {}), \
                mock.patch.object(p, "_update_state_stamp"), \
                mock.patch.object(p, "_write_error_log"), \
                mock.patch.object(p, "_install_update", install), \
                mock.patch.dict(os.environ, env or {}, clear=False):
            if env is None:
                with mock.patch.dict(os.environ, {}, clear=True):
                    result = p.autoupdate_check(_open=op, _now=self.NOW)
            else:
                result = p.autoupdate_check(_open=op, _now=self.NOW)
        return result, op, install

    def test_env_optout_skips(self):
        result, op, install = self._check(env={p.UPDATE_ENV: "1"})
        self.assertEqual(result, "skipped")
        self.assertEqual(op.calls, [])
        install.assert_not_called()

    def test_throttle_skips(self):
        result, op, install = self._check(
            state={"last_check": self.NOW - 100})
        self.assertEqual(result, "skipped")
        self.assertEqual(op.calls, [])

    def test_fetch_error(self):
        result, _, install = self._check(exc=OSError("down"))
        self.assertEqual(result, "error")
        install.assert_not_called()

    def test_older_release_up_to_date_no_install(self):
        result, _, install = self._check(release=_release("v0.0.1"))
        self.assertEqual(result, "up-to-date")
        install.assert_not_called()

    def test_newer_delegates_to_install(self):
        result, _, install = self._check(release=_release("v9.9.9"))
        self.assertEqual(result, "updated v9.9.9")
        install.assert_called_once()

    def test_newer_install_failure_is_error(self):
        op = _opener(_release("v9.9.9"))
        with mock.patch.object(p, "_update_state_load", return_value={}), \
                mock.patch.object(p, "_update_state_stamp"), \
                mock.patch.object(p, "_install_update", return_value=False):
            self.assertEqual(p.autoupdate_check(_open=op, _now=self.NOW), "error")


def _py_payload(ver="9.9.9", broken=False):
    if broken:
        return f'VERSION = "{ver}-analog"\ndef broken(:\n'.encode("utf-8")
    return f'VERSION = "{ver}-analog"\nX = 1\n'.encode("utf-8")


class InstallPyTests(unittest.TestCase):
    def test_replaces_and_backs_up(self):
        with tempfile.TemporaryDirectory() as td:
            dest = pathlib.Path(td) / "patcher.py"
            dest.write_bytes(b"OLD\n")
            self.assertTrue(p._install_py_update(_py_payload(), dest, "9.9.9"))
            self.assertEqual(dest.read_bytes(), _py_payload())
            bak = dest.with_name(dest.name + ".bak")
            self.assertEqual(bak.read_bytes(), b"OLD\n")

    def test_wrong_version_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            dest = pathlib.Path(td) / "patcher.py"
            dest.write_bytes(b"OLD\n")
            self.assertFalse(p._install_py_update(_py_payload("1.0.0"), dest, "9.9.9"))
            self.assertEqual(dest.read_bytes(), b"OLD\n")

    def test_syntax_error_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            dest = pathlib.Path(td) / "patcher.py"
            dest.write_bytes(b"OLD\n")
            self.assertFalse(p._install_py_update(_py_payload(broken=True), dest, "9.9.9"))
            self.assertEqual(dest.read_bytes(), b"OLD\n")


class InstallExeTests(unittest.TestCase):
    def test_rename_trick(self):
        with tempfile.TemporaryDirectory() as td:
            dest = pathlib.Path(td) / "agy-unlock-analog.exe"
            newf = pathlib.Path(td) / "new.exe"
            dest.write_bytes(b"OLD")
            newf.write_bytes(b"NEWX")
            self.assertTrue(p._install_exe_update(newf, dest))
            self.assertEqual(dest.read_bytes(), b"NEWX")
            old = dest.with_name(dest.name + ".old")
            self.assertEqual(old.read_bytes(), b"OLD")


class Sha256FileTests(unittest.TestCase):
    def test_matches_hashlib(self):
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "f.bin"
            f.write_bytes(b"abc" * 100000)
            self.assertEqual(p._sha256_file(f),
                             hashlib.sha256(b"abc" * 100000).hexdigest())


class ForcedInstallTests(unittest.TestCase):
    NOW = 1_700_000_000.0

    def test_force_bypasses_env_optout(self):
        # явный update (force) игнорирует env-отключение: fetch происходит
        op = _opener(_release("v0.0.1"))
        with mock.patch.object(p, "_update_state_load", return_value={}), \
                mock.patch.object(p, "_update_state_stamp"), \
                mock.patch.dict(os.environ, {p.UPDATE_ENV: "1"}, clear=False):
            r = p.autoupdate_check(force=True, _open=op, _now=self.NOW)
        self.assertEqual(r, "up-to-date")
        self.assertEqual(len(op.calls), 1)

    def test_forced_check_installs_py_payload(self):
        with tempfile.TemporaryDirectory() as td:
            dest = pathlib.Path(td) / "patcher.py"
            dest.write_bytes(b"OLD\n")
            payload = _py_payload("9.9.9")

            def dispatch(req, timeout=None):
                if "api.github.com" in req.full_url:
                    return _FakeResp(json.dumps(_release("v9.9.9")).encode("utf-8"))
                return _FakeResp(payload)

            with mock.patch.object(p, "_self_path", return_value=dest), \
                    mock.patch.object(p, "_update_state_load", return_value={}), \
                    mock.patch.object(p, "_update_state_stamp"), \
                    mock.patch.dict(os.environ, {}, clear=True):
                r = p.autoupdate_check(force=True, _open=dispatch, _now=self.NOW)
            self.assertEqual(r, "updated v9.9.9")
            self.assertEqual(dest.read_bytes(), payload)
            bak = dest.with_name(dest.name + ".bak")
            self.assertEqual(bak.read_bytes(), b"OLD\n")


class ReadDeadlineTests(unittest.TestCase):
    def test_chunks_joined(self):
        resp = _FakeResp(b"abcdef")
        self.assertEqual(p._read_with_deadline(resp, 5), b"abcdef")

    def test_endless_stream_times_out(self):
        class Endless:
            def read(self, n=-1):
                return b"x"
        with self.assertRaises(TimeoutError):
            p._read_with_deadline(Endless(), 0.05)


class StampOnAttemptTests(unittest.TestCase):
    def test_fetch_error_still_stamps(self):
        op = _opener(exc=OSError("down"))
        with mock.patch.object(p, "_update_state_load", return_value={}), \
                mock.patch.object(p, "_write_error_log"), \
                mock.patch.object(p, "_update_state_stamp") as stamp:
            r = p.autoupdate_check(_open=op, _now=1700000000.0)
        self.assertEqual(r, "error")
        stamp.assert_called_once_with(1700000000.0)


class FrozenInstallTests(unittest.TestCase):
    def _install(self, td, release, payload):
        dest = pathlib.Path(td) / "agy-unlock-analog.exe"
        dest.write_bytes(b"OLD")
        calls = []

        def op(req, timeout=None):
            calls.append(req)
            return _FakeResp(payload)

        with mock.patch.object(sys, "frozen", True, create=True), \
                mock.patch.object(p, "_self_path", return_value=dest):
            ok = p._install_update(release, _open=op)
        return ok, dest, calls

    def _rel(self, digest):
        asset = {"name": "agy-unlock-analog.exe",
                 "browser_download_url": "https://example.invalid/x.exe"}
        if digest is not None:
            asset["digest"] = digest
        return {"tag_name": "v9.9.9", "assets": [asset]}

    def test_no_digest_refused_before_download(self):
        with tempfile.TemporaryDirectory() as td:
            ok, dest, calls = self._install(td, self._rel(None), b"NEWEXE")
            self.assertFalse(ok)
            self.assertEqual(dest.read_bytes(), b"OLD")
            self.assertEqual(calls, [])

    def test_digest_mismatch_refused(self):
        with tempfile.TemporaryDirectory() as td:
            wrong = "sha256:" + hashlib.sha256(b"OTHER").hexdigest()
            ok, dest, _ = self._install(td, self._rel(wrong), b"NEWEXE")
            self.assertFalse(ok)
            self.assertEqual(dest.read_bytes(), b"OLD")
            self.assertEqual(list(pathlib.Path(td).glob("*.new*")), [])

    def test_digest_match_installs(self):
        with tempfile.TemporaryDirectory() as td:
            good = "sha256:" + hashlib.sha256(b"NEWEXE").hexdigest()
            ok, dest, _ = self._install(td, self._rel(good), b"NEWEXE")
            self.assertTrue(ok)
            self.assertEqual(dest.read_bytes(), b"NEWEXE")
            self.assertEqual(dest.with_name(dest.name + ".old").read_bytes(), b"OLD")


class ExeRestoreTests(unittest.TestCase):
    def test_failed_second_replace_restores_original(self):
        with tempfile.TemporaryDirectory() as td:
            dest = pathlib.Path(td) / "agy-unlock-analog.exe"
            dest.write_bytes(b"OLD")
            missing = pathlib.Path(td) / "nope.exe"
            self.assertFalse(p._install_exe_update(missing, dest))
            self.assertEqual(dest.read_bytes(), b"OLD")


class MainHookTests(unittest.TestCase):
    def test_version_skips_autoupdate(self):
        with mock.patch.object(p, "autoupdate_check") as chk, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(p.main(["version"]), 0)
        chk.assert_not_called()

    def test_status_swallows_autoupdate_error(self):
        with tempfile.TemporaryDirectory() as td:
            err = pathlib.Path(td) / "autoupdate-error.log"
            with mock.patch.object(p, "autoupdate_check", side_effect=RuntimeError("boom")), \
                    mock.patch.object(p, "_autoupdate_error_path", return_value=err), \
                    mock.patch.object(p, "cmd_status") as st, \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(p.main(["status"]), 0)
            st.assert_called_once()
            self.assertIn("boom", err.read_text(encoding="utf-8"))

    def test_main_hook_error_prints_only_path(self):
        with tempfile.TemporaryDirectory() as td:
            err = pathlib.Path(td) / "autoupdate-error.log"
            out = io.StringIO()
            with mock.patch.object(p, "autoupdate_check", return_value="error"), \
                    mock.patch.object(p, "_autoupdate_error_path", return_value=err), \
                    mock.patch.object(p, "cmd_status"), \
                    redirect_stdout(out):
                self.assertEqual(p.main(["status"]), 0)
            self.assertIn(str(err), out.getvalue())


class ErrorLogTests(unittest.TestCase):
    def test_check_error_writes_details_to_file(self):
        with tempfile.TemporaryDirectory() as td:
            err = pathlib.Path(td) / "autoupdate-error.log"
            op = _opener(exc=OSError("boom-xyz"))
            with mock.patch.object(p, "_update_state_load", return_value={}), \
                    mock.patch.object(p, "_update_state_stamp"), \
                    mock.patch.object(p, "_autoupdate_error_path", return_value=err):
                r = p.autoupdate_check(_open=op, _now=1700000000.0)
            self.assertEqual(r, "error")
            self.assertIn("boom-xyz", err.read_text(encoding="utf-8"))

    def test_cmd_update_error_prints_only_path(self):
        with tempfile.TemporaryDirectory() as td:
            err = pathlib.Path(td) / "autoupdate-error.log"
            out = io.StringIO()
            with mock.patch.object(p, "autoupdate_check", return_value="error"), \
                    mock.patch.object(p, "_autoupdate_error_path", return_value=err), \
                    redirect_stdout(out):
                rc = p.cmd_update()
            self.assertEqual(rc, 1)
            text = out.getvalue()
            self.assertIn(str(err), text)
            self.assertNotIn("ошибка проверки обновления", text)


if __name__ == "__main__":
    unittest.main()
