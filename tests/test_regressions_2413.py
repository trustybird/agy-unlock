"""Регресс-тесты аудита 2.4.12->2.4.13:

1. elig template: офсеты v2 (5/36) для template-кандидата, а не v1 (9/41);
   runtime template-fallback работает на сжатой раскладке 2.29.
2. partial-семантика: license при одном написании не partial навечно;
   скан с результатом только partial не превращается в unknown.
3. Бэкап не ротируется с уже пропатченного файла; verify-failed откатывает.
4. doctor: token-402 доходит до вердикта; IDE/CLI влияют на exit code.
5. plans: гейт пишется до mac-finalize; .preplansbak не протухает;
   plans-error не считается успехом.
6. daemon: повтор после неудачной попытки (с троттлом), плохой poll;
   CLI ambiguous не роняет трейсбеком; битый sigpack не отравляет сканы.

Запуск: python -m unittest discover -s tests -v
"""
import importlib.util
import io
import json
import pathlib
import socket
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

PAD = b"\x90" * 64
AUTH_ORIG = bytes.fromhex("807808007402488b04249048899060")
AUTH_PATCHED = bytes.fromhex("c64008019090488b04249048899060")
RENAME_ORIG = b'json:"ineligible,omitempty"'
RENAME_PATCHED = b'json:"inexigible,omitempty"'
PLANS_ORIG = bytes.fromhex("837a60010f1f40000f852f040000")
PLANS_PATCHED = bytes.fromhex("837a60010f1f4000909090909090")
BACKEND_ORIG = bytes.fromhex(
    "4885c00f8501000000" "4885c90f8401000000"
    "807908000f8501000000" "4889c890" "e8aabbccdd")


def _exec_stub(path):
    return [(0, len(path.read_bytes()))], "x64"


def _elig_v2_orig():
    raw = bytearray(b if b is not None else 0 for b in p.ELIG_ORIG_V2)
    raw[36] = p.ELIG_ORIG_OP2
    return bytes(raw)


class EligTemplateV2Tests(unittest.TestCase):
    def test_fixes_for_template_via_uses_v2_offsets(self):
        data = PAD + _elig_v2_orig() + PAD
        fixes = p._fixes_for("mgr_x64_elig", "template-local", data, len(PAD))
        self.assertEqual(fixes, [(5, b"\x90" * 6), (36, b"\xeb")])

    def test_template_fallback_resolves_drifted_v2(self):
        drifted = bytearray(_elig_v2_orig())
        drifted[27] = 0xEE  # фиксированный байт шаблона: strict обязан отказать
        data = PAD + bytes(drifted) + PAD
        with self.assertRaises(p.SigError):
            p.ELIG_GATE.state(data, [(0, len(data))])
        out = p.resolve_manager_gates(data, [(0, len(data))], "x64")
        self.assertIn("elig", out)
        st, off, via = out["elig"]
        self.assertEqual(st, "unpatched")
        self.assertEqual(off, len(PAD))
        self.assertEqual(via, "template-layout")

    def test_unlock_drifted_v2_end_to_end(self):
        drifted = bytearray(_elig_v2_orig())
        drifted[27] = 0xEE
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "language_server.exe"
            f.write_bytes(PAD + bytes(drifted) + PAD)
            with mock.patch.object(p, "exec_info", side_effect=_exec_stub):
                result = p.do_unlock(f, plans=False)
                patched = f.read_bytes()
            self.assertTrue(result.startswith("patched"), result)
            gate = patched[len(PAD):len(PAD) + 38]
            self.assertEqual(gate[5:11], b"\x90" * 6)
            self.assertEqual(gate[36], 0xEB)
            self.assertEqual(gate[27], 0xEE)  # дрейфующий байт не тронут


class PartialSemanticsTests(unittest.TestCase):
    def test_license_single_spelling(self):
        self.assertEqual(
            p.license_rename_state(b"xx licenxe_required yy")[0], "patched")
        self.assertEqual(
            p.license_rename_state(b"xx license_required yy")[0], "unpatched")
        self.assertEqual(
            p.license_rename_state(b"xx licenxeRequired yy")[0], "patched")
        self.assertEqual(
            p.license_rename_state(b"xx licenseRequired yy")[0], "unpatched")

    def test_license_mixed_same_spelling_is_partial(self):
        data = b"license_required licenxe_required licenseRequired"
        self.assertEqual(p.license_rename_state(data)[0], "partial")

    def test_scan_partial_only_is_not_unknown_and_unlock_completes(self):
        content = PAD + b"ineligible " + PAD + b"inexigible" + PAD
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "language_server.exe"
            f.write_bytes(content)
            with mock.patch.object(p, "exec_info", side_effect=_exec_stub):
                st, res, _ = p.scan_manager(f)
                self.assertTrue(st.startswith("partial"), st)
                self.assertEqual(res["rename"][0], "partial")
                result = p.do_unlock(f, plans=False)
                self.assertTrue(result.startswith("patched"), result)
                st2, _, _ = p.scan_manager(f)
            self.assertEqual(st2, "patched")


class BackupGuardTests(unittest.TestCase):
    def _write(self, td, content):
        f = pathlib.Path(td) / "language_server.exe"
        f.write_bytes(content)
        return f

    def test_backup_not_rotated_from_patched_target(self):
        patched = PAD + AUTH_PATCHED + PAD + RENAME_PATCHED + PAD
        pristine = PAD + AUTH_ORIG + PAD + RENAME_ORIG + PAD
        with tempfile.TemporaryDirectory() as td:
            f = self._write(td, patched)
            bp = pathlib.Path(str(f) + ".agybak")
            bp.write_bytes(pristine)
            with mock.patch.object(p, "exec_info", side_effect=_exec_stub):
                self.assertIsNone(p._ensure_backup(f))
            self.assertEqual(bp.read_bytes(), pristine)
            self.assertFalse(pathlib.Path(str(f) + ".agybak.prev").exists())

    def test_backup_rotates_for_fresh_pristine(self):
        pristine1 = PAD + AUTH_ORIG + PAD + RENAME_ORIG + PAD
        pristine2 = PAD * 2 + AUTH_ORIG + PAD + RENAME_ORIG + PAD
        with tempfile.TemporaryDirectory() as td:
            f = self._write(td, pristine2)
            bp = pathlib.Path(str(f) + ".agybak")
            bp.write_bytes(pristine1)
            with mock.patch.object(p, "exec_info", side_effect=_exec_stub):
                self.assertIsNone(p._ensure_backup(f))
            self.assertEqual(bp.read_bytes(), pristine2)
            self.assertEqual(
                pathlib.Path(str(f) + ".agybak.prev").read_bytes(), pristine1)

    def test_verify_failed_rolls_back(self):
        content = PAD + AUTH_ORIG + PAD + RENAME_ORIG + PAD + PLANS_ORIG + PAD
        with tempfile.TemporaryDirectory() as td:
            f = self._write(td, content)
            scans = mock.Mock(side_effect=[
                ("unpatched", {}, {}),
                ("partial-auth=unpatched", {}, {}),
            ])
            with mock.patch.object(p, "exec_info", side_effect=_exec_stub), \
                    mock.patch.object(p, "scan_manager", scans):
                result = p.do_unlock(f, plans=False)
            self.assertTrue(result.startswith("verify-failed"), result)
            self.assertTrue(result.endswith(";rolled-back"), result)
            self.assertEqual(f.read_bytes(), content)


class DoctorRegressionTests(unittest.TestCase):
    TOKEN_402 = 'E1215 10:00:00.000000 1 x.go:1] Post "https://oauth2.googleapis.com/token": Payment Required\n'

    def _run_doctor(self, log_text, ide_st="patched", cli_st="patched"):
        with tempfile.TemporaryDirectory() as td:
            log = pathlib.Path(td) / "language_server.log"
            log.write_text(log_text, encoding="utf-8")
            google = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("142.251.127.95", 443))]
            # doctor смотрит и состояние обхода: в тесте оно пустое, а не как на машине
            with mock.patch.object(p, "find_all_targets", return_value={
                    "manager": pathlib.Path(td) / "ls.exe",
                    "ide": pathlib.Path(td) / "main.js",
                    "cli": pathlib.Path(td) / "agy.exe"}), \
                mock.patch.object(p, "scan_manager",
                                  return_value=("patched", {"auth": ("patched", 0)}, {})), \
                mock.patch.object(p, "scan_ide", return_value=(ide_st, {}, {})), \
                mock.patch.object(p, "scan_cli",
                                  return_value=(cli_st, {"cli": (cli_st, 0)}, {})), \
                mock.patch.object(p, "_ide_version", return_value=((1, 107, 0), "1.107.0")), \
                mock.patch.object(p, "_ide_bytes_for_ex", return_value=(b"x", "")), \
                mock.patch.object(p, "_ls_log_paths", return_value=[log]), \
                mock.patch.object(p, "_net_state_path",
                                  return_value=pathlib.Path(td) / "net.json"), \
                mock.patch.object(p.socket, "getaddrinfo", return_value=google):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = p.cmd_doctor()
            return rc, buf.getvalue()

    def test_token402_only_is_reported_and_fails(self):
        rc, out = self._run_doctor(self.TOKEN_402)
        self.assertEqual(rc, 1)
        self.assertIn("402 Payment Required", out)
        self.assertNotIn("Проблем не видно", out)

    def test_unpatched_ide_and_cli_fail_doctor(self):
        rc, out = self._run_doctor("clean log line\n", ide_st="unpatched",
                                   cli_st="unpatched")
        self.assertEqual(rc, 1)
        self.assertIn("IDE не пропатчен", out)
        self.assertIn("CLI не пропатчен", out)

    def test_all_patched_clean_log_passes(self):
        rc, out = self._run_doctor("clean log line\n")
        self.assertEqual(rc, 0)
        self.assertIn("Проблем не видно", out)

    def test_scan_log_token_does_not_overwrite_location(self):
        text = ("E1215 10:00:00.000000 1 x.go:1] FAILED_PRECONDITION: "
                "User location is not supported\n" + self.TOKEN_402)
        verdict, _d, _c, _ts = p._scan_ls_log(text)
        self.assertEqual(verdict, "location-block")


class PlansRegressionTests(unittest.TestCase):
    def test_patch_ok_rejects_plans_error(self):
        self.assertFalse(p.patch_ok("patched;plans-error:locked"))
        self.assertFalse(p.patch_ok("patched;plans-error:verify-failed"))
        self.assertTrue(p.patch_ok("patched;plans"))
        self.assertTrue(p.patch_ok("already-patched;plans-ambiguous"))

    def test_stale_preplansbak_is_refreshed(self):
        with tempfile.TemporaryDirectory() as td:
            content = PAD + PLANS_ORIG + PAD
            f = pathlib.Path(td) / "language_server.exe"
            f.write_bytes(content)
            bak = f.with_name(f.name + ".preplansbak")
            bak.write_bytes(b"OLD-BUILD")
            status, _off = p._patch_plans_refusal(f, ranges=[(0, len(content))])
            self.assertEqual(status, "patched")
            self.assertEqual(bak.read_bytes(), content)
            self.assertEqual(
                f.with_name(f.name + ".preplansbak.prev").read_bytes(), b"OLD-BUILD")

    def test_locked_plans_refusal(self):
        with tempfile.TemporaryDirectory() as td:
            content = PAD + PLANS_ORIG + PAD
            f = pathlib.Path(td) / "language_server.exe"
            f.write_bytes(content)
            with mock.patch.object(p, "_locked_win", return_value=True):
                status, _off = p._patch_plans_refusal(f, ranges=[(0, len(content))])
            self.assertEqual(status, "locked")
            self.assertEqual(f.read_bytes(), content)

    def test_fresh_unlock_finalizes_after_plans_write(self):
        content = PAD + AUTH_ORIG + PAD + RENAME_ORIG + PAD + PLANS_ORIG + PAD
        seen = {}

        def fake_finalize(path):
            seen["bytes"] = pathlib.Path(path).read_bytes()
            return None

        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "language_server.exe"
            f.write_bytes(content)
            with mock.patch.object(p, "exec_info", side_effect=_exec_stub), \
                    mock.patch.object(p, "_mac_finalize", side_effect=fake_finalize):
                result = p.do_unlock(f, plans=True)
        self.assertTrue(result.startswith("patched;plans"), result)
        self.assertIn(PLANS_PATCHED, seen["bytes"])


class DaemonRetryTests(unittest.TestCase):
    def test_bad_poll_rejected(self):
        for bad in (0, -1, float("nan"), float("inf")):
            buf = io.StringIO()
            with redirect_stdout(buf):
                p.daemon_run(poll=bad, once=True)
            self.assertIn("недопустимый интервал", buf.getvalue())

    def test_failed_patch_is_retried_after_throttle(self):
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "language_server.exe"
            f.write_bytes(b"x")
            now = [0.0]
            sleeps = {"n": 0}

            def fake_sleep(_s):
                sleeps["n"] += 1
                if sleeps["n"] == 1:
                    now[0] = 30.0
                elif sleeps["n"] == 2:
                    now[0] = 100.0
                else:
                    raise KeyboardInterrupt()

            with mock.patch.object(p, "find_all_targets",
                                   return_value={"manager": f}), \
                    mock.patch.object(p, "scan_manager",
                                      return_value=("unpatched", {}, {})), \
                    mock.patch.object(p, "do_unlock",
                                      side_effect=["locked: busy", "patched"]) as unlock, \
                    mock.patch.object(p.time, "monotonic", side_effect=lambda: now[0]), \
                    mock.patch.object(p.time, "sleep", side_effect=fake_sleep):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    p.daemon_run(poll=0.01)
            self.assertEqual(unlock.call_count, 2)


class CliAmbiguousTests(unittest.TestCase):
    def test_ambiguous_cli_gate_is_state_not_traceback(self):
        data = PAD + BACKEND_ORIG + PAD + BACKEND_ORIG + PAD
        gates = p.resolve_cli_gates(data, [(0, len(data))], "x64")
        self.assertTrue(any(str(s).startswith("ambiguous") for _n, s, _o, _g in gates))
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "agy.exe"
            f.write_bytes(data)
            with mock.patch.object(p, "exec_info", side_effect=_exec_stub):
                st, res, _ = p.scan_cli(f)
                self.assertTrue(st.startswith("ambiguous"), st)
                result = p.do_patch_cli(f)
            self.assertTrue(result.startswith("pattern-not-found:ambiguous"), result)


class SigpackValidationTests(unittest.TestCase):
    def test_validate_accepts_good_pack(self):
        gates = {"mgr_x64_auth": {"template": "80 78 08 00 74 00 48 8b 00 24",
                                   "volatile": [4, 5]}}
        self.assertIs(p._validate_sigpack_gates(gates), gates)

    def test_validate_rejects_bad_packs(self):
        bad = [
            ["not", "a", "dict"],
            {"g": {"volatile": []}},
            {"g": {"template": "zz zz zz zz zz zz zz zz"}},
            {"g": {"template": "80 78", "volatile": []}},
            {"g": {"template": "80 78 08 00 74 00 48 8b", "volatile": "x"}},
            {"g": {"template": "80 78 08 00 74 00 48 8b", "volatile": [99]}},
            {"g": "nope"},
        ]
        for gates in bad:
            with self.assertRaises(ValueError, msg=str(gates)):
                p._validate_sigpack_gates(gates)

    def test_load_local_templates_ignores_poisoned_pack(self):
        with tempfile.TemporaryDirectory() as td:
            pack = pathlib.Path(td) / "signatures.local.json"
            pack.write_text(json.dumps({
                "format": p.SIGPACK_FORMAT,
                "gates": {"mgr_x64_auth": {"template": "80", "volatile": [[1]]}},
            }), encoding="utf-8")
            with mock.patch.object(p, "_local_pack_path", return_value=pack):
                self.assertEqual(p._load_local_templates(), {})

    def test_py_update_rejects_version_in_comment(self):
        payload = b'# VERSION = "9.9.9"\nVERSION = "1.0.0"\nX = 1\n'
        with tempfile.TemporaryDirectory() as td:
            dest = pathlib.Path(td) / "patcher.py"
            dest.write_bytes(b"OLD\n")
            self.assertFalse(p._install_py_update(payload, dest, "9.9.9"))
            self.assertEqual(dest.read_bytes(), b"OLD\n")


if __name__ == "__main__":
    unittest.main()
