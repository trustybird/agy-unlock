"""netlayer: роутер на loopback — эхо-сервер вместо выхода, без сети.

Запуск: python -m unittest discover -s tests -v
"""
import importlib.util
import pathlib
import socket
import sys
import threading
import time
import unittest
from unittest import mock

_PATCHER = pathlib.Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)

AG_HOST = "aicode.googleapis.com"          # хост из набора Antigravity
DEAD_HOST = "nonexistent.invalid"          # не резолвится: и напрямую не выйдет


class Echo(threading.Thread):
    """«Выход»: принимает соединения и возвращает байты отправителю."""

    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.conns = 0
        self._stop = threading.Event()

    def run(self):
        while not self._stop.is_set():
            try:
                c, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.conns += 1
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    @staticmethod
    def _serve(c):
        c.settimeout(5)
        try:
            while True:
                data = c.recv(4096)
                if not data:
                    break
                c.sendall(data)
        except OSError:
            pass
        finally:
            c.close()

    def close(self):
        self._stop.set()
        self.sock.close()


def tunnel(port, target, payload=b"hello", timeout=3.0):
    """CONNECT через роутер -> (первый ответ роутера, ответ эха)."""
    c = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        c.settimeout(timeout)
        c.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        head = c.recv(1024)
        if b" 200" not in head.split(b"\r\n")[0]:
            return head, b""
        c.sendall(payload)
        out = b""
        while len(out) < len(payload):
            data = c.recv(4096)
            if not data:
                break
            out += data
        return head, out
    finally:
        c.close()


def wait_for(cond, timeout=3.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return cond()


class RouterCase(unittest.TestCase):
    HOSTS = (AG_HOST, DEAD_HOST)

    def setUp(self):
        self.echo = Echo()
        self.echo.start()
        self._hosts = mock.patch.object(p, "NET_HOSTS", self.HOSTS)
        self._hosts.start()
        self.routers = []

    def tearDown(self):
        for r in self.routers:
            r.stop()
        self._hosts.stop()
        self.echo.close()

    def router(self, addrs, **kw):
        r = p.NetRouter(port=0, addrs=addrs, **kw)
        r.listen()
        threading.Thread(target=r.serve_forever, daemon=True).start()
        self.routers.append(r)
        return r

    def test_ag_host_goes_through_exit(self):
        r = self.router([f"127.0.0.1:{self.echo.port}"])
        head, out = tunnel(r.port, f"{AG_HOST}:443")
        self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
        self.assertEqual(out, b"hello")
        self.assertEqual(r.stats["routed"], 1)
        self.assertEqual(r.stats["direct"], 0)
        self.assertEqual(self.echo.conns, 1)

    def test_foreign_host_goes_direct(self):
        r = self.router([f"127.0.0.1:{self.echo.port}"])
        head, out = tunnel(r.port, f"127.0.0.1:{self.echo.port}")
        self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
        self.assertEqual(out, b"hello")
        self.assertTrue(wait_for(lambda: r.stats["direct"] == 1))
        self.assertEqual(r.stats["routed"], 0)

    def test_dead_exit_closes_tunnel_instead_of_hanging(self):
        r = self.router(["127.0.0.1:1"])          # закрытый порт
        head, out = tunnel(r.port, f"{DEAD_HOST}:443")
        self.assertTrue(head.startswith(b"HTTP/1.1 200"), head)
        self.assertEqual(out, b"")                # обрыв до ServerHello
        self.assertTrue(wait_for(lambda: r.stats["failed"] == 1))

    def test_second_exit_is_used_when_first_is_dead(self):
        r = self.router(["127.0.0.1:1", f"127.0.0.1:{self.echo.port}"])
        _head, out = tunnel(r.port, f"{AG_HOST}:443")
        self.assertEqual(out, b"hello")
        self.assertEqual(r.stats["routed"], 1)

    def test_non_connect_request_is_501(self):
        r = self.router([f"127.0.0.1:{self.echo.port}"])
        c = socket.create_connection(("127.0.0.1", r.port), timeout=3)
        try:
            c.sendall(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
            self.assertIn(b"501", c.recv(1024))
        finally:
            c.close()

    def test_garbage_target_is_rejected(self):
        r = self.router([f"127.0.0.1:{self.echo.port}"])
        head, _out = tunnel(r.port, ":abc")
        self.assertIn(b"501", head)

    def test_close_tunnels_disconnects_client(self):
        r = self.router([f"127.0.0.1:{self.echo.port}"])
        c = socket.create_connection(("127.0.0.1", r.port), timeout=3)
        try:
            c.sendall(f"CONNECT {AG_HOST}:443 HTTP/1.1\r\n\r\n".encode())
            self.assertTrue(c.recv(1024).startswith(b"HTTP/1.1 200"))
            self.assertTrue(wait_for(lambda: len(r._tunnels) == 1))
            self.assertEqual(r.close_tunnels(), 1)
            self.assertEqual(c.recv(1024), b"")
        finally:
            c.close()

    def test_only_loopback_can_connect(self):
        r = self.router([])
        self.assertEqual(r._srv.getsockname()[0], "127.0.0.1")

    def test_trace_line_describes_tunnel(self):
        lines = []
        r = self.router([f"127.0.0.1:{self.echo.port}"], trace=lines.append)
        tunnel(r.port, f"{AG_HOST}:443")
        self.assertTrue(wait_for(lambda: len(lines) == 1))
        self.assertIn(AG_HOST, lines[0])
        self.assertIn(f"127.0.0.1:{self.echo.port}", lines[0])

    def test_set_addrs_reconnects_clients(self):
        r = self.router([f"127.0.0.1:{self.echo.port}"])
        c = socket.create_connection(("127.0.0.1", r.port), timeout=3)
        try:
            c.sendall(f"CONNECT {AG_HOST}:443 HTTP/1.1\r\n\r\n".encode())
            c.recv(1024)
            self.assertTrue(wait_for(lambda: len(r._tunnels) == 1))
            self.assertEqual(r.set_addrs(["127.0.0.1:1"]), 1)
            self.assertEqual(c.recv(1024), b"")
        finally:
            c.close()


class DialProxyTests(unittest.TestCase):
    """Чужой прокси: HTTP CONNECT без авторизации, на loopback."""

    def test_http_connect_proxy(self):
        seen = []

        def serve(c):
            c.settimeout(3)
            head = b""
            while b"\r\n\r\n" not in head:
                head += c.recv(1024)
            seen.append(head.split(b"\r\n")[0])
            c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            try:
                while True:
                    d = c.recv(4096)
                    if not d:
                        break
                    c.sendall(d)
            except OSError:
                pass
            c.close()

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]
        threads = []

        def acceptor():
            for _ in range(2):
                c, _ = srv.accept()
                t = threading.Thread(target=serve, args=(c,), daemon=True)
                t.start()
                threads.append(t)
        th = threading.Thread(target=acceptor, daemon=True)
        th.start()
        try:
            s = p._net_dial_proxy(f"http://127.0.0.1:{port}", "aicode.googleapis.com", 443)
            self.assertIsNotNone(s)
            s.sendall(b"ping")
            self.assertEqual(s.recv(4), b"ping")
            s.close()
            self.assertEqual(seen[0], b"CONNECT aicode.googleapis.com:443 HTTP/1.1")

            # прокси отвечает отказом — соединение не выдаётся
            srv2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv2.bind(("127.0.0.1", 0))
            srv2.listen(1)
            port2 = srv2.getsockname()[1]

            def refuse():
                c, _ = srv2.accept()
                head = b""
                while b"\r\n\r\n" not in head:
                    head += c.recv(1024)
                c.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                c.close()
            threading.Thread(target=refuse, daemon=True).start()
            self.assertIsNone(p._net_dial_proxy(f"http://127.0.0.1:{port2}",
                                                "aicode.googleapis.com", 443))
            srv2.close()
        finally:
            srv.close()
            th.join(3)
            for t in threads:
                t.join(3)

    def test_unknown_scheme_is_refused(self):
        self.assertIsNone(p._net_dial_proxy("ftp://127.0.0.1:1", "aicode.googleapis.com", 443))


if __name__ == "__main__":
    unittest.main()
