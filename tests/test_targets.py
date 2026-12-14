"""Обнаружение нескольких установок: status должен показать все копии.

Жалоба #2 «видит только мою старую версию» — это не отсутствие --path,
а то, что status печатал ровно один бинарь на тип. Если на диске лежат
две установки (старая и 2.6.0), вторая молча исчезала из вывода, и
казалось, что патчер её не видит.

Поведение: полный скан — только для основной (свежей) копии, остальные
перечисляются путями: их патчат явным --path.
"""
import contextlib
import importlib.util
import io
import os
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


class TargetGroupsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.a = self.dir / "old" / "language_server"
        self.b = self.dir / "new" / "language_server"
        for f in (self.a, self.b):
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(b"MZ" + b"\x00" * 32)

    def tearDown(self):
        self.tmp.cleanup()

    def test_all_copies_are_listed(self):
        with mock.patch.object(p, "find_manager_bins", return_value=[self.b, self.a]), \
             mock.patch.object(p, "find_cli_bins", return_value=[]), \
             mock.patch.object(p, "find_ide_mains", return_value=[]):
            groups = p._target_groups()
        self.assertEqual(groups["manager"], [self.b, self.a])
        self.assertEqual(groups["cli"], [])

    def test_same_file_twice_is_listed_once(self):
        with mock.patch.object(p, "find_manager_bins", return_value=[self.a, self.a]), \
             mock.patch.object(p, "find_cli_bins", return_value=[]), \
             mock.patch.object(p, "find_ide_mains", return_value=[]):
            groups = p._target_groups()
        self.assertEqual(groups["manager"], [self.a])

    def test_same_inode_via_other_spelling_listed_once(self):
        # macOS: Contents/Resources и Contents/resources — один файл.
        link = self.dir / "spelling" / "language_server"
        link.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.link(self.a, link)
        except OSError:
            self.skipTest("файловая система не умеет hardlink")
        with mock.patch.object(p, "find_manager_bins", return_value=[self.a, link]), \
             mock.patch.object(p, "find_cli_bins", return_value=[]), \
             mock.patch.object(p, "find_ide_mains", return_value=[]):
            groups = p._target_groups()
        self.assertEqual(len(groups["manager"]), 1)

    def test_status_prints_extra_copies(self):
        buf = io.StringIO()
        with mock.patch.object(p, "find_manager_bins", return_value=[self.b, self.a]), \
             mock.patch.object(p, "find_cli_bins", return_value=[]), \
             mock.patch.object(p, "find_ide_mains", return_value=[]):
            with contextlib.redirect_stdout(buf):
                p.cmd_status()
        out = buf.getvalue()
        self.assertIn(str(self.b), out)
        self.assertIn(str(self.a), out)
        self.assertIn("--path", out)

    def test_backup_files_are_not_targets(self):
        for name in ("language_server.exe.agybak",
                     "language_server.exe.preplansbak",
                     "language_server.bak",
                     "language_server.orig"):
            self.assertTrue(p._is_junk_name(pathlib.Path(name)), name)

    def test_real_binary_is_not_junk(self):
        self.assertFalse(p._is_junk_name(pathlib.Path("language_server.exe")))

    def test_unlock_all_warns_about_other_copies(self):
        buf = io.StringIO()
        with mock.patch.object(p, "find_manager_bins", return_value=[self.b, self.a]), \
             mock.patch.object(p, "find_cli_bins", return_value=[]), \
             mock.patch.object(p, "find_ide_mains", return_value=[]), \
             mock.patch.object(p, "do_unlock", return_value="patched"):
            with contextlib.redirect_stdout(buf):
                rc = p.cmd_unlock("all", False, None)
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn(str(self.a), out)
        self.assertIn("--path", out)


if __name__ == "__main__":
    unittest.main()
