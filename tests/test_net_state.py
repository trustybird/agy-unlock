"""netlayer: приватная переменная прокси, классификация проб, состояние, лог LS.

Всё офлайн. Запуск: python -m unittest discover -s tests -v
"""
import importlib.util
import json
import pathlib
import sys
import tempfile
import time
import unittest
from unittest import mock

_PATCHER = pathlib.Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)

# Кусок Go-строковой таблицы language_server 2.41.3: литерал https_proxy один.
PRISTINE = b"Rsilent_inithttps_proxyHTTPS_PROXYPro\x00all_proxyALL_PROXY\x00tail"
G401 = '{"error": {"code": 401, "message": "Request is missing required authentication credential."}}'
G400 = ('{"error": {"code": 400, "message": "User location is not supported for the API use.", '
        '"status": "FAILED_PRECONDITION"}}')
G403 = ('{"error": {"code": 403, "message": "Your location are not eligible for this service '
        'at this time. Detected location: BY.", "status": "PERMISSION_DENIED"}}')
G404 = "<!DOCTYPE html> <html lang=en> <title>Error 404 (Not Found)!!1</title>"

LS_START = 'ERROR: logging before google.Init: I1220 02:25:39.880186 1 server.go:3575] Language server version: 2.41.3'
LS_AICODE_403 = (
    'ERROR: logging before google.Init: W1220 02:33:03.206278 100 aicode_scope.go:426] '
    'AICode rejected request with LOCATION_NOT_ELIGIBLE; hiding AICode-backed flags on CCPA fallback until AICode succeeds\n'
    'ERROR: logging before google.Init: W1220 02:33:03.206782 100 aicode_fallback.go:117] '
    'AICode request for fetch_config failed (failed to make AI Code FetchConfig request: '
    'PERMISSION_DENIED (code 403): Your location is not eligible for this service at this '
    'time. Detected location: BY.); falling back to CCPA')
LS_AICODE_DEADLINE = (
    'ERROR: logging before google.Init: W1220 02:40:04.485572 131 aicode_fallback.go:117] '
    'AICode request for fetch_config failed (failed to make AI Code FetchConfig request: '
    'Get "https://aicode.googleapis.com/v1alpha:fetchConfig": context deadline exceeded); '
    'falling back to CCPA')


class ProxyRenameStateTests(unittest.TestCase):
    def test_pristine_blob_is_unpatched(self):
        self.assertEqual(p.proxy_rename_state(PRISTINE), ("unpatched", 1))

    def test_renamed_blob_is_patched(self):
        data = PRISTINE.replace(b"https_proxy", p.NET_PROXY_RENAME_TO)
        self.assertEqual(p.proxy_rename_state(data), ("patched", 1))

    def test_same_length_so_offsets_do_not_move(self):
        self.assertEqual(len(p.NET_PROXY_RENAME_FROM), len(p.NET_PROXY_RENAME_TO))

    def test_foreign_rename_is_left_alone(self):
        data = PRISTINE.replace(b"https_proxy", b"AGY_LS_PROXY")
        self.assertEqual(p.proxy_rename_state(data)[0], "foreign")

    def test_no_literal_is_unknown(self):
        self.assertEqual(p.proxy_rename_state(b"nothing to see here"), ("unknown", 0))

    def test_two_occurrences_are_ambiguous(self):
        self.assertEqual(p.proxy_rename_state(b"https_proxy https_proxy")[0], "ambiguous")


class ProxyRenameApplyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self._tmp.name) / "language_server.exe"
        self.path.write_bytes(b"MZ" + PRISTINE + b"\x00" * 64)
        self.orig = self.path.read_bytes()

    def tearDown(self):
        self._tmp.cleanup()

    def test_apply_revert_and_idempotence(self):
        self.assertEqual(p._net_rename_apply(self.path, True), "patched")
        patched = self.path.read_bytes()
        self.assertEqual(len(patched), len(self.orig))
        self.assertEqual(patched.count(p.NET_PROXY_RENAME_TO), 1)
        self.assertNotIn(b"https_proxy", patched)
        self.assertEqual(p._net_rename_apply(self.path, True), "already")
        self.assertEqual(p._net_rename_apply(self.path, False), "unpatched")
        self.assertEqual(self.path.read_bytes(), self.orig)
        self.assertEqual(p._net_rename_apply(self.path, False), "already")

    def test_foreign_file_is_untouched(self):
        data = b"MZ" + PRISTINE.replace(b"https_proxy", b"AGY_LS_PROXY")
        self.path.write_bytes(data)
        self.assertEqual(p._net_rename_apply(self.path, True), "foreign")
        self.assertEqual(self.path.read_bytes(), data)

    def test_unknown_file_is_untouched(self):
        self.path.write_bytes(b"MZ no proxy literal")
        self.assertEqual(p._net_rename_apply(self.path, True), "unknown")
        self.assertEqual(self.path.read_bytes(), b"MZ no proxy literal")


class NetClassifyTests(unittest.TestCase):
    def test_401_means_alive_not_location(self):
        self.assertEqual(p.net_classify(401, G401), ("ok", "UNAUTHENTICATED", None))

    def test_400_location_is_location(self):
        self.assertEqual(p.net_classify(400, G400), ("location", "FAILED_PRECONDITION", None))

    def test_403_with_detected_json(self):
        body = '{"detected_location":"CN"}'
        self.assertEqual(p.net_classify(403, body)[::2], ("location", "CN"))

    def test_403_aicode_text_form(self):
        kind, _reason, detected = p.net_classify(403, G403)
        self.assertEqual((kind, detected), ("location", "BY"))

    def test_404_html_says_nothing(self):
        self.assertEqual(p.net_classify(404, G404)[0], "unknown")


class _StateCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        base = pathlib.Path(self._tmp.name)

        def sp(name, _base=base):
            return _base / name
        self._patches = [mock.patch.object(p, "_state_path", sp),
                         mock.patch.object(p, "_net_state_path", lambda: sp("net.json")),
                         mock.patch.object(p, "_net_exits_path", lambda: sp("net-exits.json"))]
        for q in self._patches:
            q.start()

    def tearDown(self):
        for q in self._patches:
            q.stop()
        self._tmp.cleanup()


class NetStateTests(_StateCase):
    def test_defaults(self):
        st = p._net_state_load()
        self.assertFalse(st["enabled"])
        self.assertEqual(st["port"], p.NET_PORT)

    def test_direct_exit_survives_round_trip(self):
        # Регрессия: «direct» — строка, а по умолчанию None; сверка типов по
        # умолчанию отбрасывала его, и роутер оставался на прежнем выходе.
        st = p._net_state_load()
        st["exit"] = "direct"
        p._net_state_save(st)
        self.assertEqual(p._net_state_load()["exit"], "direct")

    def test_wrong_types_are_dropped(self):
        p._net_state_path().write_text(json.dumps({"port": "17890", "enabled": "yes"}),
                                       encoding="utf-8")
        st = p._net_state_load()
        self.assertEqual(st["port"], p.NET_PORT)
        self.assertIs(st["enabled"], False)

    def test_selected_exit_goes_first(self):
        tbl = p._net_exits_load()
        tbl["exits"].append({"id": "extra", "addr": "203.0.113.7"})
        p._net_exits_path().write_text(json.dumps(tbl), encoding="utf-8")
        self.assertEqual(p._net_route_addrs({"exit": "extra"}), ["203.0.113.7", "31.58.216.201"])
        self.assertEqual(p._net_route_addrs({"exit": None}), ["31.58.216.201", "203.0.113.7"])

    def test_table_overrides_builtin_by_id(self):
        tbl = {"version": 1, "exits": [{"id": "xbox", "addr": "198.51.100.9"}]}
        p._net_exits_path().write_text(json.dumps(tbl), encoding="utf-8")
        self.assertEqual([e["addr"] for e in p._net_exits_load()["exits"]], ["198.51.100.9"])

    def test_garbage_table_falls_back_to_builtin(self):
        p._net_exits_path().write_text("not json", encoding="utf-8")
        self.assertEqual([e["id"] for e in p._net_exits_load()["exits"]], ["xbox"])

    def test_bezmezhau_main_is_not_an_exit(self):
        # Google видит 143.20.64.55 как BY: на AICode отвечает «Detected location: BY».
        self.assertNotIn("143.20.64.55", p._net_route_addrs({}))


class ViaAddrTests(unittest.TestCase):
    def test_bare_ip_means_443(self):
        self.assertEqual(p._net_via_addr("31.58.216.201"), ("31.58.216.201", 443))

    def test_ip_and_port(self):
        self.assertEqual(p._net_via_addr("127.0.0.1:8443"), ("127.0.0.1", 8443))

    def test_split_hostport(self):
        self.assertEqual(p._split_hostport("AICODE.googleapis.com:443"),
                         ("aicode.googleapis.com", 443))
        self.assertEqual(p._split_hostport("[::1]:8443"), ("::1", 8443))
        self.assertIsNone(p._split_hostport("no-port"))
        self.assertIsNone(p._split_hostport("host:abc"))


class LsEventsTests(unittest.TestCase):
    def kinds(self, text):
        return [e["kind"] for e in p._ls_events(text)]

    def test_aicode_refusal_is_one_event_with_country(self):
        ev = p._ls_events(LS_AICODE_403)
        self.assertEqual([e["kind"] for e in ev], ["aicode"])
        self.assertEqual(ev[0]["detail"], "BY")

    def test_aicode_deadline_is_not_a_location_refusal(self):
        self.assertEqual(self.kinds(LS_AICODE_DEADLINE), ["aicode-deadline"])

    def test_start_plans_and_token(self):
        ev = p._ls_events("\n".join((
            LS_START,
            'I1212 13:39:05.474455 454 plans.go:332] Plans of the unified session: 0 listed; '
            'personal lookup (refusal="Your current account is not eligible for Antigravity.")',
            'E1212 13:39:05.474455 454 login.go:210] login failed: '
            'Post "https://oauth2.googleapis.com/token": Payment Required')))
        self.assertEqual([e["kind"] for e in ev], ["start", "plans", "token402"])

    def test_api_location_refusal(self):
        self.assertEqual(self.kinds("E1212 13:39:05 API Error: {Reason:UNSUPPORTED_LOCATION}"),
                         ["location"])

    def test_scan_ls_log_reads_text_form_of_detected_location(self):
        verdict, detail, count, _ts = p._scan_ls_log(LS_AICODE_403)
        self.assertEqual((verdict, detail), ("location-block", "BY"))

    def test_last_detected_location_wins(self):
        # После смены выхода регион в логе меняется: нужно последнее вхождение.
        text = LS_AICODE_403 + "\n" + LS_AICODE_403.replace("BY", "DE")
        self.assertEqual(p._scan_ls_log(text)[1], "DE")

    def test_ts_never_lands_in_the_future(self):
        now = time.time()
        early_jan = p._ls_ts_to_epoch("0102", "03:00:00")
        self.assertLess(early_jan, now + 86400)
        self.assertGreater(early_jan, now - 366 * 86400)


class NetObserveTests(unittest.TestCase):
    """_net_observe по подставному логу: какое состояние присвоит."""

    NOW = 1_800_000_000.0

    def observe(self, events, logs=(pathlib.Path("ls.log"),), st=None):
        with mock.patch.object(p, "_net_log_verdict", return_value=(events, list(logs))), \
                mock.patch.object(p.time, "time", return_value=self.NOW):
            return p._net_observe(st or {})

    def ev(self, kind, ago, detail=None):
        return {"ts": self.NOW - ago, "kind": kind, "detail": detail}

    def test_no_log(self):
        self.assertEqual(self.observe([], logs=())["state"], "no-log")

    def test_blocked_with_detected(self):
        ob = self.observe([self.ev("start", 600), self.ev("aicode", 30, "BY")])
        self.assertEqual((ob["state"], ob["refusals"][-1]["detail"]), ("blocked", "BY"))

    def test_flake_is_not_blocked(self):
        ob = self.observe([self.ev("start", 600), self.ev("aicode-deadline", 30)])
        self.assertEqual(ob["state"], "flake")

    def test_pending_then_ok(self):
        st = {"enabled": True, "enabled_at": self.NOW - 100}
        ob = self.observe([self.ev("start", 100)], st=st)
        self.assertEqual(ob["state"], "pending")
        st = {"enabled": True, "enabled_at": self.NOW - 300}
        self.assertEqual(self.observe([self.ev("start", 300)], st=st)["state"], "ok")

    def test_restart_needed_when_ls_predates_enable(self):
        st = {"enabled": True, "enabled_at": self.NOW - 60}
        ob = self.observe([self.ev("start", 600)], st=st)
        self.assertEqual(ob["state"], "restart-needed")

    def test_switch_ignores_old_refusals(self):
        st = {"enabled": True, "enabled_at": self.NOW - 900, "switched_at": self.NOW - 200}
        ob = self.observe([self.ev("start", 900), self.ev("aicode", 500, "BY")], st=st)
        self.assertEqual((ob["state"], ob["refusals"]), ("ok", []))

    def test_account_verdict_outranks_network(self):
        st = {"enabled": True, "enabled_at": self.NOW - 600}
        ob = self.observe([self.ev("start", 600), self.ev("token402", 100, "402")], st=st)
        self.assertEqual(ob["state"], "account")


if __name__ == "__main__":
    unittest.main()
