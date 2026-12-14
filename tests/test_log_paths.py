"""Поиск логов language_server: mac-пути и предупреждение о старом логе.

Живой отчёт с macOS: doctor нашёл только
~/.gemini/antigravity/log/cli-20261204_213605.log (лог CLI от 4 декабря),
просканировал его и выдал «Проблем не видно». А language_server.log, где
лежал отказ по локации, не нашёлся вообще: на macOS он пишется не в
~/Library/Application Support/Antigravity/logs (наш единственный кандидат),
а в ~/Library/Logs/Antigravity. Плюс 2.40 пишет language_server.log и в
~/.gemini/antigravity/log рядом с клиентским.

Поведение: собираем все известные места, самый свежий лог — первым;
если ни в одном нет свежих записей, doctor обязан сказать «лог старый»,
а не «проблем не видно».
"""
import importlib.util
import os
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


def _touch(path: pathlib.Path, age_sec: int = 0) -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("x", encoding="utf-8")
    ts = time.time() - age_sec
    os.utime(path, (ts, ts))
    return path


class LogPathTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def _paths(self, platform: str):
        with mock.patch.object(p.sys, "platform", platform), \
             mock.patch("pathlib.Path.home", return_value=self.home):
            return [pathlib.Path(x) for x in p._ls_log_paths()]

    def test_macos_library_logs_dir_is_scanned(self):
        log = _touch(self.home / "Library" / "Logs" / "Antigravity" /
                     "language_server.log")
        self.assertIn(log, self._paths("darwin"))

    def test_macos_gemini_language_server_log_is_scanned(self):
        log = _touch(self.home / ".gemini" / "antigravity" / "log" /
                     "language_server.log")
        self.assertIn(log, self._paths("darwin"))

    def test_fresh_log_comes_first(self):
        old = _touch(self.home / ".gemini" / "antigravity" / "log" /
                     "cli-20261204_213605.log", age_sec=3600)
        new = _touch(self.home / "Library" / "Logs" / "Antigravity" /
                     "language_server.log", age_sec=5)
        paths = self._paths("darwin")
        self.assertIn(old, paths)
        self.assertLess(paths.index(new), paths.index(old))

    def test_same_file_listed_once(self):
        log = _touch(self.home / "Library" / "Logs" / "Antigravity" /
                     "language_server.log")
        paths = self._paths("darwin")
        self.assertEqual(paths.count(log), 1)


class StaleLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_fresh_log_has_no_note(self):
        self.assertIsNone(p._stale_log_note([]))

    def test_old_log_is_reported(self):
        old = _touch(self.home / "language_server.log", age_sec=6 * 3600)
        note = p._stale_log_note([old])
        self.assertIsNotNone(note)
        self.assertIn("старый", note)

    def test_recent_log_is_not_stale(self):
        fresh = _touch(self.home / "language_server.log", age_sec=10)
        self.assertIsNone(p._stale_log_note([fresh]))


if __name__ == "__main__":
    unittest.main()
