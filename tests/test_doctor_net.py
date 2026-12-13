"""doctor: отказ 402 на обмене токена и проверка сетевого этапа (DNS -> TCP).

402 Payment Required приходит от самого Google на oauth2.googleapis.com/token —
это вердикт по аккаунту/региону, а не сломанный geo-DNS. Поэтому:
  - в логе это отдельный вердикт token-402, а не location-block;
  - домены входа (oauth2/accounts/www) ДОЛЖНЫ идти в настоящий Google:
    geo-провайдеры их не подменяют, иначе висит сплэш (vezlin, provider.rs).
    Проблема — если домен входа резолвится в чужой IP или не резолвится вовсе;
  - этап «нет TCP:443» отделяется от «DNS не вернул адрес».

Запуск: python -m unittest discover -s tests -v
"""
import importlib.util
import pathlib
import socket
import sys
import unittest

_PATCHER = pathlib.Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)

TOKEN_402 = (
    '[ls] E1212 13:39:05.474455 454 login.go:210] login failed: '
    'Post "https://oauth2.googleapis.com/token": Payment Required'
)
TOKEN_402_ALT = (
    'E1212 13:39:05.474455 454 login_telemetry.go:435] [auth-login] '
    'attempt=1 done failure_kind=general_error last_step=token_exchange '
    'status=402 Payment Required (oauth2.googleapis.com)'
)
PLANS_LINE = (
    'I1212 13:39:05.474455 454 plans.go:332] refusal="Your current account is '
    'not eligible for Antigravity, because it is not currently available in your '
    'location."'
)


class Token402Tests(unittest.TestCase):
    def test_payment_required_on_token_endpoint(self):
        verdict, detail, _count, ts = p._scan_ls_log(TOKEN_402)
        self.assertEqual(verdict, "token-402")
        self.assertEqual(detail, "402")
        self.assertEqual(ts, "1212 13:39:05")

    def test_402_with_stage_line(self):
        self.assertEqual(p._scan_ls_log(TOKEN_402_ALT)[0], "token-402")

    def test_402_is_not_reported_as_location_block(self):
        self.assertNotEqual(p._scan_ls_log(TOKEN_402)[0], "location-block")

    def test_plans_refusal_still_location_block(self):
        self.assertEqual(p._scan_ls_log(PLANS_LINE)[0], "location-block")


class AuthDomainExpectationTests(unittest.TestCase):
    def test_real_google_is_expected_and_not_reported(self):
        kind_of = {h: "google" for h in p.DOCTOR_AUTH_DOMAINS}
        self.assertEqual(p._auth_domain_problems(kind_of), [])

    def test_unresolvable_auth_domain_is_reported(self):
        kind_of = {h: "google" for h in p.DOCTOR_AUTH_DOMAINS}
        kind_of["oauth2.googleapis.com"] = "fail"
        self.assertEqual(p._auth_domain_problems(kind_of),
                         [("oauth2.googleapis.com", "fail")])

    def test_auth_domain_on_foreign_ip_is_reported(self):
        kind_of = {h: "google" for h in p.DOCTOR_AUTH_DOMAINS}
        kind_of["accounts.google.com"] = "custom"
        self.assertEqual(p._auth_domain_problems(kind_of),
                         [("accounts.google.com", "custom")])

    def test_missing_domain_is_not_invented(self):
        self.assertEqual(p._auth_domain_problems({}), [])


class TcpProbeTests(unittest.TestCase):
    def test_open_port(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        try:
            port = srv.getsockname()[1]
            self.assertTrue(p._tcp_alive("127.0.0.1", port, timeout=1.0))
        finally:
            srv.close()

    def test_closed_port(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.close()
        self.assertFalse(p._tcp_alive("127.0.0.1", port, timeout=0.5))

    def test_garbage_host_is_false_not_exception(self):
        self.assertFalse(p._tcp_alive("", 443, timeout=0.3))


if __name__ == "__main__":
    unittest.main()
