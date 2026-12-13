"""ASAR: границы, структура, лимиты, файловая система, откат (задача §5).

asar_extract обязан проверять ВСЁ дерево ДО записи на диск (типы и границы
offset/size относительно фактического payload, структуру, имена, лимиты
записей/глубины/суммарного объёма), распаковывать во временный каталог и
публиковать его только целиком. Любой отказ оставляет файловую систему
нетронутой. Все лимиты задокументированы в patcher.py и подобраны так,
чтобы не ломать реальные архивы Antigravity (десятки тысяч файлов).

Запуск: python -m unittest discover -s tests -v
"""
import importlib.util
import json
import os
import pathlib
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock

_PATCHER = pathlib.Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)


def build_asar(tree, payload=b""):
    """Собирает корректный asar с данным деревом и payload.

    Формат Electron/asar: [u32=4][header_size][u32=4][json_size][json,
    выровненный до header_size][payload]. Патчер считает базу payload как
    8 + header_size, поэтому header_size = 8 + len(json)."""
    js = json.dumps(tree).encode("utf-8")
    header_size = 8 + len(js)
    head = struct.pack("<IIII", 4, header_size, 4, len(js))
    return head + js + payload


def leaf(offset, size):
    return {"size": size, "offset": offset}


class AsarTestBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.td.name)
        self.addCleanup(self.td.cleanup)
        self.asar = self.dir / "app.asar"
        self.app_dir = self.dir / "app"
        self.payload = b"PAYLOAD-DATA"

    def _write(self, tree, payload=b""):
        self.asar.write_bytes(build_asar(tree, payload))

    def _extract(self):
        return p.asar_extract(self.asar, self.app_dir)

    def _no_leftovers(self):
        """Ни временных каталогов, ни опубликованного app, ни .bak."""
        self.assertFalse(self.app_dir.exists(), "app dir must not be created")
        self.assertFalse(self.asar.with_suffix(".asar.bak").exists(),
                         ".bak must not appear on failure")
        tmp = list(self.dir.glob(".asar-extract-*"))
        self.assertEqual(tmp, [], f"temp dirs leaked: {tmp}")

    def _symlink(self, target, link):
        try:
            os.symlink(target, link)
        except (OSError, NotImplementedError, AttributeError):
            self.skipTest("symlink creation unavailable on this system")


class HappyPathTests(AsarTestBase):
    def test_valid_archive_extracts_and_renames_to_bak(self):
        tree = {"files": {
            "main.js": leaf(0, len(self.payload)),
            "sub": {"files": {"x.txt": leaf(1, 6)}},
        }}
        self._write(tree, self.payload)
        self.assertIsNone(self._extract())
        self.assertEqual((self.app_dir / "main.js").read_bytes(),
                         self.payload)
        self.assertEqual((self.app_dir / "sub" / "x.txt").read_bytes(),
                         self.payload[1:7])
        bak = self.asar.with_name("app.asar.bak")
        self.assertTrue(bak.exists())
        self.assertFalse(self.asar.exists())
        # повторная распаковка идемпотентна
        self.assertIsNone(self._extract())

    def test_offset_size_exactly_at_payload_boundary(self):
        tree = {"files": {"main.js": leaf(0, len(self.payload))}}
        self._write(tree, self.payload)
        self.assertIsNone(self._extract())

    def test_empty_root_dir_is_valid(self):
        self._write({"files": {}}, b"")
        self.assertIsNone(self._extract())
        self.assertTrue(self.app_dir.is_dir())

    def test_restore_rolls_back(self):
        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        self.assertIsNone(self._extract())
        self.assertEqual(p.asar_restore(self.asar), "restored-asar")
        self.assertTrue(self.asar.exists())
        self.assertFalse(self.app_dir.exists())


class NumericBoundsTests(AsarTestBase):
    """§5: отрицательные offset/size, выход за payload, неверные типы,
    гигантские значения — отказ ДО записи на диск."""

    def _refused(self, tree, payload=None):
        self._write(tree, payload if payload is not None else self.payload)
        err = self._extract()
        self.assertTrue(err, "extraction must fail")
        self.assertTrue(err.startswith("asar-extract-error"), err)
        self._no_leftovers()

    def test_negative_offset(self):
        self._refused({"files": {"x": {"size": 4, "offset": -1}}})

    def test_negative_size(self):
        self._refused({"files": {"x": {"size": -4, "offset": 0}}})

    def test_offset_size_beyond_payload(self):
        self._refused({"files": {"x": leaf(len(self.payload), 1)}})
        self._refused({"files": {"x": leaf(0, len(self.payload) + 1)}})

    def test_huge_values(self):
        self._refused({"files": {"x": leaf(2 ** 40, 2 ** 40)}})

    def test_offset_string_type(self):
        self._refused({"files": {"x": {"size": "4", "offset": "0"}}})

    def test_offset_float_type(self):
        self._refused({"files": {"x": {"size": 1.5, "offset": 0}}})

    def test_offset_bool_type(self):
        self._refused({"files": {"x": {"size": True, "offset": 0}}})

    def test_offset_null_type(self):
        self._refused({"files": {"x": {"size": None, "offset": 0}}})

    def test_missing_offset(self):
        self._refused({"files": {"x": {"size": 4}}})

    def test_truncated_file_rejected_by_bounds(self):
        # заявленный размер больше физического payload — отказ до записи
        self._refused({"files": {"x": leaf(0, 10 ** 9)}}, payload=b"short")


class StructureTests(AsarTestBase):
    """§5: структура дерева, конфликты, вложенность, количество записей."""

    def _refused(self, tree):
        self._write(tree, self.payload)
        err = self._extract()
        self.assertTrue(err, "extraction must fail")
        self._no_leftovers()

    def test_entry_both_file_and_directory(self):
        self._refused({"files": {
            "x": {"files": {"y": leaf(0, 1)}, "size": 2, "offset": 0}}})

    def test_files_not_an_object(self):
        self._refused({"files": {"x": {"files": [1, 2], "size": 2,
                                        "offset": 0}}})

    def test_case_insensitive_conflict(self):
        self._refused({"files": {
            "readme": leaf(0, 1), "README": leaf(1, 1)}})

    def test_root_not_a_directory(self):
        self._refused({"files": {"x": leaf(0, 1)},
                       "size": 4, "offset": 0})
        self._refused({"size": 4, "offset": 0})
        self._refused([])

    def test_traversal_name_rejected(self):
        self._refused({"files": {"..": {"files": {"x": leaf(0, 1)}}}})
        self._refused({"files": {".": {"files": {"x": leaf(0, 1)}}}})

    def test_separator_in_name_rejected(self):
        tree = json.loads(json.dumps({"files": {"a/b": leaf(0, 1)}}))
        self._refused(tree)

    def test_windows_reserved_name_rejected(self):
        self._refused({"files": {"con": leaf(0, 1)}})
        self._refused({"files": {"aux.js": leaf(0, 1)}})

    def test_unknown_entry_keys_rejected(self):
        self._refused({"files": {"x": {"size": 1, "offset": 0,
                                       "evil": True}}})

    def test_too_deep_nesting(self):
        node = {"files": {"x": leaf(0, 1)}}
        for _ in range(p._ASAR_MAX_DEPTH):
            node = {"files": {"d": node}}
        self._refused(node)

    def test_depth_limit_allows_normal_archives(self):
        # глубина 30 — нормальный asar; лимит 64 не должен ломать её
        node = {"files": {"x": leaf(0, 1)}}
        for _ in range(30):
            node = {"files": {"d": node}}
        self._write(node, self.payload)
        self.assertIsNone(self._extract())
        self.assertTrue(self.app_dir.is_dir())

    def test_entry_count_limit(self):
        # граница _ASAR_MAX_ENTRIES проверяется с уменьшенной константой:
        # код пути — тот же, реальный лимит 200k задокументирован
        files = {f"f{i}": leaf(0, 1) for i in range(11)}
        self._write({"files": files}, self.payload)
        with mock.patch.object(p, "_ASAR_MAX_ENTRIES", 10):
            err = self._extract()
        self.assertTrue(err)
        self._no_leftovers()

    def test_total_size_limit(self):
        # три записи на весь payload (перекрытия) превышают лимит 2x
        # при обнулённом полу; код пути — тот же
        files = {"a": leaf(0, len(self.payload)),
                 "b": leaf(0, len(self.payload)),
                 "c": leaf(0, len(self.payload))}
        self._write({"files": files}, self.payload)
        with mock.patch.object(p, "_ASAR_TOTAL_FLOOR", 0), \
                mock.patch.object(p, "_ASAR_TOTAL_FACTOR", 2):
            err = self._extract()
        self.assertTrue(err)
        self._no_leftovers()


class FilesystemTests(AsarTestBase):
    """§5: symlink в каталоге назначения, запись через symlink,
    временный каталог, очистка при ошибке."""

    def test_app_dir_symlink_rejected(self):
        outside = self.dir / "outside"
        outside.mkdir()
        self._symlink(str(outside), self.app_dir)
        err = self._extract()
        self.assertTrue(err)
        self.assertIn("symlink", err)
        self.assertTrue(self.app_dir.is_symlink())

    def test_app_dir_junction_rejected(self):
        # Windows junction создаётся БЕЗ прав администратора и потому
        # опаснее symlink: is_symlink() его НЕ видит
        if os.name != "nt" or not hasattr(os.path, "isjunction"):
            self.skipTest("junctions are a Windows-only concern")
        import _winapi
        outside = self.dir / "outside"
        outside.mkdir()
        _winapi.CreateJunction(str(outside), str(self.app_dir))
        self.assertFalse(self.app_dir.is_symlink())
        self.assertTrue(os.path.isjunction(str(self.app_dir)))
        err = self._extract()
        self.assertTrue(err)
        self.assertIn("symlink/junction", err)

    def test_unpacked_dangling_symlink_rejected(self):
        unpacked = self.dir / "app.asar.unpacked"
        sub = unpacked / "assets"
        sub.mkdir(parents=True)
        self._symlink(str(self.dir / "nowhere.bin"),
                      sub / "evil.bin")
        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        err = self._extract()
        self.assertTrue(err, "dangling symlink in unpacked must be refused")
        self.assertIn("asar-unpacked-copy-error", err)
        self._no_leftovers()


class UnpackedLinkSafetyTests(AsarTestBase):
    """§2 review: shutil.copytree(symlinks=False) РАЗЫМЕНОВЫВАЕТ ссылки,
    а не запрещает их. Содержимое внешнего файла/каталога, на который ведёт
    symlink (или Windows junction), НЕ должно попадать в распакованное
    приложение: всё дерево .asar.unpacked проверяется ДО копирования,
    любая ссылка — отказ; ни одна ссылка не читается и не копируется."""

    def _unpacked(self):
        unpacked = self.dir / "app.asar.unpacked"
        unpacked.mkdir()
        return unpacked

    def _extract_refused(self):
        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        err = self._extract()
        self.assertTrue(err, "links in .asar.unpacked must be refused")
        self.assertIn("asar-unpacked-copy-error", err)
        self.assertIn("refused", err)
        self._no_leftovers()
        return err

    def test_symlink_to_external_file_rejected(self):
        unpacked = self._unpacked()
        target = self.dir / "outside.txt"
        target.write_bytes(b"OUTSIDE")
        self._symlink(str(target), unpacked / "linked.txt")
        err = self._extract_refused()
        # внешний файл не прочитан и не скопирован: app не опубликован,
        # содержимое внешнего файла не изменилось
        self.assertFalse(self.app_dir.exists())
        self.assertEqual(target.read_bytes(), b"OUTSIDE")

    def test_symlink_to_external_directory_rejected(self):
        unpacked = self._unpacked()
        outside = self.dir / "outside-dir"
        outside.mkdir()
        (outside / "secret.txt").write_bytes(b"SECRET")
        self._symlink(str(outside), unpacked / "linked-dir")
        self._extract_refused()
        self.assertFalse(self.app_dir.exists())

    def test_nested_symlink_rejected(self):
        unpacked = self._unpacked()
        sub = unpacked / "deep" / "nested"
        sub.mkdir(parents=True)
        target = self.dir / "outside.txt"
        target.write_bytes(b"OUTSIDE")
        self._symlink(str(target), sub / "evil.bin")
        self._extract_refused()
        self.assertFalse(self.app_dir.exists())

    def test_junction_in_unpacked_rejected(self):
        # junction создаётся БЕЗ прав администратора; is_symlink() его
        # не видит — нужен lstat-обход с проверкой reparse point
        if os.name != "nt" or not hasattr(os.path, "isjunction"):
            self.skipTest("junctions are a Windows-only concern")
        import _winapi
        unpacked = self._unpacked()
        outside = self.dir / "outside-dir"
        outside.mkdir()
        _winapi.CreateJunction(str(outside), str(unpacked / "junction"))
        self.assertFalse((unpacked / "junction").is_symlink())
        self.assertTrue(os.path.isjunction(str(unpacked / "junction")))
        self._extract_refused()
        self.assertFalse(self.app_dir.exists())

    def test_symlink_branch_covered_without_fs_support(self):
        """На платформах, где создание symlink недоступно (Windows без
        режима разработчика), ветка S_ISLNK всё равно проверяется:
        lstat-результат одного файла подменяется на symlink-стат."""
        unpacked = self._unpacked()
        victim = unpacked / "maybe-link.bin"
        victim.write_bytes(b"DATA")
        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        real_lstat = pathlib.Path.lstat

        class FakeStat:
            def __init__(self, mode, attrs=0):
                self.st_mode = mode
                self.st_file_attributes = attrs

        def fake_lstat(path_obj):
            st = real_lstat(path_obj)
            if str(path_obj) == str(victim):
                # S_IFLNK вместо обычного файла
                return FakeStat((st.st_mode & ~0o170000) | 0o120000)
            return FakeStat(st.st_mode,
                            getattr(st, "st_file_attributes", 0))

        with mock.patch.object(p.Path, "lstat", autospec=True,
                               side_effect=fake_lstat):
            err = self._extract()
        self.assertTrue(err, "S_ISLNK in lstat result must be refused")
        self.assertIn("asar-unpacked-copy-error", err)
        self.assertIn("refused", err)
        self.assertFalse(self.app_dir.exists())

    def test_regular_unpacked_still_copied(self):
        unpacked = self._unpacked()
        (unpacked / "assets").mkdir()
        (unpacked / "plain.txt").write_bytes(b"PLAIN")
        (unpacked / "assets" / "img.bin").write_bytes(b"IMG")
        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        self.assertIsNone(self._extract())
        self.assertEqual((self.app_dir / "plain.txt").read_bytes(), b"PLAIN")
        self.assertEqual((self.app_dir / "assets" / "img.bin").read_bytes(),
                         b"IMG")
        bak = self.asar.with_name("app.asar.bak")
        self.assertTrue(bak.exists())

    def test_temp_dir_cleaned_on_error(self):
        # ошибка в середине: не оставляем .asar-extract-*
        self._write({"files": {"x": leaf(0, len(self.payload) + 5)}},
                    self.payload)
        self.assertTrue(self._extract())
        self._no_leftovers()

    def test_no_partial_publish_when_rename_fails(self):
        # публикация прошла, а переименование asar->bak упало: откат
        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        with mock.patch.object(p.Path, "rename",
                               side_effect=OSError("locked")):
            err = self._extract()
        self.assertTrue(err)
        self.assertIn("rename", err)
        self.assertFalse(self.app_dir.exists(),
                         "published dir must be rolled back")
        self.assertFalse(self.asar.with_suffix(".asar.bak").exists())
        self.assertTrue(self.asar.exists(), "archive must survive")
        self.assertEqual(list(self.dir.glob(".asar-extract-*")), [])


class ReadEntryBoundsTests(AsarTestBase):
    """Границы применяются и к пути чтения без распаковки."""

    def _err(self, tree, payload=None, rel="main.js"):
        self._write(tree, payload if payload is not None else self.payload)
        return p.asar_read_entry_ex(self.asar, rel)[1]

    def test_negative_offset(self):
        err = self._err({"files": {"main.js": {"size": 4, "offset": -1}}})
        self.assertEqual(err, "bad-archive: negative offset in 'main.js'")

    def test_negative_size(self):
        err = self._err({"files": {"main.js": {"size": -4, "offset": 0}}})
        self.assertEqual(err, "bad-archive: negative size in 'main.js'")

    def test_beyond_payload(self):
        err = self._err({"files": {"main.js": leaf(len(self.payload), 1)}})
        self.assertEqual(err, "bad-archive: entry out of bounds")

    def test_string_size(self):
        err = self._err({"files": {"main.js": {"size": "4", "offset": 0}}})
        self.assertEqual(err,
                         "bad-archive: size of 'main.js' is not an integer")

    def test_string_offset(self):
        err = self._err({"files": {"main.js": {"size": 4, "offset": "0"}}})
        self.assertEqual(err,
                         "bad-archive: offset of 'main.js' is not an integer")

    def test_valid_read(self):
        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        data, err = p.asar_read_entry_ex(self.asar, "main.js")
        self.assertIsNone(err)
        self.assertEqual(data, self.payload)

    def test_nested_read(self):
        tree = {"files": {"dist": {"files": {"main.js": leaf(1, 6)}}}}
        self._write(tree, self.payload)
        data, err = p.asar_read_entry_ex(self.asar, "dist/main.js")
        self.assertIsNone(err)
        self.assertEqual(data, self.payload[1:7])


class MemorySafetyTests(AsarTestBase):
    """§5: malformed архивы не должны вызывать чрезмерное потребление."""

    def test_huge_json_size_field(self):
        js = json.dumps({"files": {}}).encode()
        head = struct.pack("<IIII", 4, len(js), 4, 2 ** 30)
        self.asar.write_bytes(head + js)
        err = self._extract()
        self.assertTrue(err)
        self._no_leftovers()

    def test_huge_header_size_field(self):
        js = b"{}"
        head = struct.pack("<IIII", 4, 2 ** 30, 4, len(js))
        self.asar.write_bytes(head + js)
        err = self._extract()
        self.assertTrue(err)
        self._no_leftovers()

    def test_short_header(self):
        self.asar.write_bytes(b"\x04\x00")
        err = self._extract()
        self.assertTrue(err)
        self._no_leftovers()

    def test_not_json(self):
        head = struct.pack("<IIII", 4, 4, 4, 4)
        self.asar.write_bytes(head + b"junk")
        err = self._extract()
        self.assertTrue(err)
        self._no_leftovers()


class UnpackedRaceTests(AsarTestBase):
    """§3.1 review: TOCTOU — подмена объекта на ссылку МЕЖДУ
    предварительной проверкой и копированием. Проверяется фактическое
    поведение (отказ копирования и нетронутый внешний объект), а не
    повторный вызов lstat."""

    def _unpacked(self):
        unpacked = self.dir / "app.asar.unpacked"
        unpacked.mkdir()
        return unpacked

    def _make_victim_dir(self, unpacked, outside):
        victim = unpacked / "sub"
        victim.mkdir()
        (victim / "inner.txt").write_bytes(b"INNOCENT")
        return victim

    def test_swap_to_link_between_check_and_copy_refused(self):
        unpacked = self._unpacked()
        outside = self.dir / "outside-dir"
        outside.mkdir()
        secret = outside / "secret.txt"
        secret.write_bytes(b"SECRET")
        victim = self._make_victim_dir(unpacked, outside)
        real_check = p._asar_check_unpacked_tree

        def check_then_swap(u):
            err = real_check(u)
            if err:
                return err
            # ГОНКА: подменяем обычный каталог на ссылку на внешний
            # каталог ПОСЛЕ предварительной проверки
            (victim / "inner.txt").unlink()
            victim.rmdir()
            if os.name == "nt":
                import _winapi
                _winapi.CreateJunction(str(outside), str(victim))
            else:
                self._symlink(str(outside), victim)
            return None

        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        with mock.patch.object(p, "_asar_check_unpacked_tree",
                               side_effect=check_then_swap):
            err = self._extract()
        self.assertTrue(err, "swap to link between check and copy "
                             "must be refused")
        self.assertIn("asar-unpacked-copy-error", err)
        # фактическое поведение: внешний объект не прочитан и не скопирован,
        # частично опубликованного результата нет
        self.assertFalse(self.app_dir.exists())
        self.assertEqual(secret.read_bytes(), b"SECRET")
        self.assertEqual(list(self.dir.glob(".asar-extract-*")), [])
        self.assertFalse(self.asar.with_name("app.asar.bak").exists())

    def test_mixed_dir_payload_and_unpacked_merges(self):
        """Слияние каталогов (часть файлов модуля в payload, часть в
        .unpacked) — нормальный случай Electron-архивов."""
        unpacked = self._unpacked()
        sub = unpacked / "mod"
        sub.mkdir()
        (sub / "native.node").write_bytes(b"NATIVE")
        payload = self.payload
        tree = {"files": {
            "main.js": leaf(0, len(payload)),
            "mod": {"files": {"index.js": leaf(0, len(payload))}},
        }}
        self._write(tree, payload)
        self.assertIsNone(self._extract())
        self.assertEqual((self.app_dir / "main.js").read_bytes(), payload)
        self.assertEqual((self.app_dir / "mod" / "index.js").read_bytes(),
                         payload)
        self.assertEqual((self.app_dir / "mod" / "native.node").read_bytes(),
                         b"NATIVE")


class WindowsJunctionRaceTests(AsarTestBase):
    """Stage 3.2: Windows-ветка копирования .asar.unpacked — handle-based
    вход (FILE_FLAG_OPEN_REPARSE_POINT), а НЕ os.walk. Гонки проверяются
    РЕАЛЬНЫМИ junction'ами на Windows (без mock-имитации защиты): подмена
    корня после предварительной проверки и вложенного каталога
    непосредственно перед входом в него. Внешний SECRET обязан остаться
    непрочитанным и не скопированным, публикации app и временных остатков
    быть не должно. На POSIX тесты скипаются (там fd-ветка, покрытая
    O_NOFOLLOW)."""

    def _junction(self, target, link):
        import _winapi
        _winapi.CreateJunction(str(target), str(link))

    def _outside_secret(self):
        outside = self.dir / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_bytes(b"SECRET")
        return outside

    def _assert_no_leak_no_publish(self):
        # публикации нет вообще: ни app, ни .bak, ни tmp-остатков
        self.assertFalse(self.app_dir.exists(), "app must not be published")
        self.assertFalse(self.asar.with_name("app.asar.bak").exists())
        self.assertEqual(list(self.dir.glob(".asar-extract-*")), [])
        # SECRET не скопирован: нигде в тестовом дереве, кроме исходного
        # внешнего файла, файла с таким содержимым нет
        for f in self.dir.rglob("*"):
            if f.is_file() and f.name != "secret.txt":
                self.assertNotEqual(
                    f.read_bytes(), b"SECRET",
                    f"leaked copy of the outside secret: {f}")

    @unittest.skipIf(os.name != "nt",
                     "junction race tests are Windows-specific")
    def test_root_swapped_to_junction_after_precheck_refused(self):
        """Гонка: корень .asar.unpacked подменяется junction'ом ПОСЛЕ
        предварительной проверки (первой линии) и ДО начала копирования.
        Копирование обязано проверить корень по ОТКРЫТОМУ дескриптору и
        отказаться: reparse tag виден без разыменования."""
        unpacked = self.dir / "app.asar.unpacked"
        unpacked.mkdir()
        (unpacked / "normal.txt").write_bytes(b"NORMAL")
        outside = self._outside_secret()
        real_check = p._asar_check_unpacked_tree

        def check_then_swap(u):
            err = real_check(u)
            if err:
                return err
            # ГОНКА: предварительная проверка прошла, корень подменяем
            shutil.rmtree(unpacked)
            self._junction(outside, unpacked)
            return None

        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        with mock.patch.object(p, "_asar_check_unpacked_tree",
                               side_effect=check_then_swap):
            err = self._extract()
        self.assertTrue(err, "root swapped to junction must be refused")
        self.assertIn("asar-unpacked-copy-error", err)
        self._assert_no_leak_no_publish()
        # сам внешний файл не изменён и не прочитан как копия
        self.assertEqual((outside / "secret.txt").read_bytes(), b"SECRET")

    @unittest.skipIf(os.name != "nt",
                     "junction race tests are Windows-specific")
    def test_nested_dir_swapped_to_junction_before_entry_refused(self):
        r"""Гонка: вложенный каталог подменяется junction'ом МЕЖДУ
        перечислением имён корня и входом в подкаталог. Копирование обязано
        проверить его ПО ОТКРЫТОМУ дескриптору в момент входа и отказаться.
        Инъекция — через scandir-обёртку: копировщик перечисляет корень по
        каноническому пути с \\?\-префиксом (предварительная проверка ходит
        по обычным путям через os.walk и hook'ом не затрагивается)."""
        unpacked = self.dir / "app.asar.unpacked"
        sub = unpacked / "sub"
        sub.mkdir(parents=True)
        (sub / "inner.txt").write_bytes(b"INNER")
        outside = self._outside_secret()
        real_scandir = os.scandir
        swapped = []

        class _SnapshotDir:
            """Итератор по заранее снятым именам (совместим с os.scandir:
            итерация + контекст-менеджер + close; элементы — объекты
            с атрибутом .name, как DirEntry)."""
            def __init__(self, names):
                import types
                self._names = [types.SimpleNamespace(name=n) for n in names]
                self._pos = 0
            def __iter__(self):  # noqa: E301
                return self
            def __next__(self):
                if self._pos >= len(self._names):
                    raise StopIteration
                n = self._names[self._pos]
                self._pos += 1
                return n
            def __enter__(self):
                return self
            def __exit__(self, *exc):
                return False
            def close(self):
                pass

        def scandir_hook(path, *a, **kw):
            it = real_scandir(path, *a, **kw)
            s = str(path)
            # копировщик ходит по \\?\-каноническим путям; предварительная
            # проверка (os.walk по обычным путям) hook не задевает
            if (s.startswith("\\\\?\\") and s.endswith("app.asar.unpacked")
                    and not swapped):
                with it:
                    names = [e.name for e in it]
                # ГОНКА: после перечисления имён, ДО входа в подкаталог
                (sub / "inner.txt").unlink()
                sub.rmdir()
                self._junction(outside, sub)
                swapped.append(1)
                return _SnapshotDir(names)
            return it

        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        with mock.patch.object(os, "scandir", side_effect=scandir_hook):
            err = self._extract()
        self.assertTrue(err, "nested dir swapped to junction before entry "
                             "must be refused")
        self.assertIn("asar-unpacked-copy-error", err)
        self.assertIn("sub", err)
        self.assertTrue(swapped, "race injection did not fire")
        self._assert_no_leak_no_publish()
        self.assertEqual((outside / "secret.txt").read_bytes(), b"SECRET")

    @unittest.skipIf(os.name != "nt",
                     "Windows handle branch test")
    def test_windows_branch_copies_real_files(self):
        """Windows-ветка копирует обычные файлы/каталоги (реальная ветка,
        без mock'ов) — регрессия базовой функциональности handle-обхода."""
        unpacked = self.dir / "app.asar.unpacked"
        sub = unpacked / "assets"
        sub.mkdir(parents=True)
        (unpacked / "plain.txt").write_bytes(b"PLAIN")
        (sub / "img.bin").write_bytes(b"IMG")
        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        self.assertIsNone(self._extract())
        self.assertEqual((self.app_dir / "plain.txt").read_bytes(), b"PLAIN")
        self.assertEqual((self.app_dir / "assets" / "img.bin").read_bytes(),
                         b"IMG")
        self.assertTrue(self.asar.with_name("app.asar.bak").exists())


class WinOpenNoReparseTests(AsarTestBase):
    """Stage 3.2.1: CreateFileW при ошибке возвращает INVALID_HANDLE_VALUE,
    а не NULL; через ctypes (restype=HANDLE) это беззнаковый truthy int
    0xFFFFFFFFFFFFFFFF, поэтому прежняя проверка `if not h` ошибку НЕ
    ловила и недействительный handle уходил в
    GetFileInformationByHandleEx."""

    @unittest.skipIf(os.name != "nt",
                     "Windows handle API test")
    def test_invalid_handle_raises_and_ex_not_called(self):
        """INVALID_HANDLE_VALUE (truthy) обязан распознаваться как отказ:
        GetFileInformationByHandleEx не вызывается, OSError несёт
        исходный код ошибки CreateFileW."""
        import ctypes
        import types
        ex_calls = []
        invalid = ctypes.c_void_p(-1).value  # 0xFFFFFFFFFFFFFFFF на x64
        self.assertTrue(invalid, "INVALID_HANDLE_VALUE must be truthy "
                                 "through ctypes for this regression to be real")

        stub = types.SimpleNamespace(
            CreateFileW=lambda *a, **kw: invalid,  # «ошибка» WinAPI
            GetFileInformationByHandleEx=lambda *a, **kw: ex_calls.append(1),
            CloseHandle=lambda h: None,
            GetFinalPathNameByHandleW=lambda *a: 0)
        ctypes.set_last_error(131)  # произвольный исходный код CreateFileW
        with mock.patch.object(p, "_win_kernel32", return_value=stub):
            with self.assertRaises(OSError) as cm:
                p._win_open_no_reparse(self.dir / "whatever.bin")
        self.assertEqual(
            ex_calls, [],
            "GetFileInformationByHandleEx must NOT be called for an "
            "INVALID_HANDLE_VALUE result")
        self.assertIn("CreateFileW failed", str(cm.exception))
        self.assertEqual(cm.exception.winerror, 131,
                         "the ORIGINAL CreateFileW error code must be "
                         "preserved in the OSError")

    @unittest.skipIf(os.name != "nt",
                     "Windows handle API test")
    def test_nonexistent_path_real_oserror(self):
        """Реальный WinAPI (не mock): несуществующий путь -> INVALID_HANDLE_
        VALUE -> OSError с настоящим кодом CreateFileW, а не «успех» с
        недействительным handle."""
        import ctypes
        missing = self.dir / "no-such-dir" / "missing.bin"
        with self.assertRaises(OSError) as cm:
            p._win_open_no_reparse(missing)
        self.assertIn("CreateFileW failed", str(cm.exception))
        self.assertIn(cm.exception.winerror, (2, 3),  # FILE/PATH NOT_FOUND
                      "OSError must carry the original CreateFileW code")
        # handle не протёк: повторный вызов по другому пути работает
        real = self.dir / "real.bin"
        real.write_bytes(b"R")
        h, attrs, tag = p._win_open_no_reparse(real)
        try:
            self.assertEqual(tag, 0)
            self.assertTrue(h not in (None, 0, -1,
                                      ctypes.c_void_p(-1).value),
                            "a successful open must yield a valid handle")
        finally:
            p._win_close(h)


class PartialWriteTests(AsarTestBase):
    """§3.1 review: os.write может записать ЧАСТЬ буфера; учёт
    возвращаемого значения, до-запись остатка, контролируемая ошибка при
    нуле/исключении, отсутствие частично опубликованного результата."""

    def _mock_write(self, fake):
        return mock.patch.object(p.os, "write", side_effect=fake)

    def test_partial_write_then_rest_exact_content(self):
        calls = []
        real_write = os.write

        def fake_write(fd, data):
            calls.append(bytes(data))
            n = 3 if len(calls) == 1 else len(data)  # частичная запись
            # mock ФАКТИЧЕСКИ пишет только n байтов, возвращая n
            return real_write(fd, memoryview(data)[:n])

        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        with self._mock_write(fake_write):
            err = self._extract()
        self.assertIsNone(err)
        # точное содержимое: ни один байт не потерян и не продублирован
        self.assertEqual((self.app_dir / "main.js").read_bytes(),
                         self.payload)
        # буфер до-записан с места частичной записи
        self.assertEqual(calls[0], self.payload)
        self.assertEqual(calls[1], self.payload[3:])

    def test_every_write_partial_still_exact(self):
        real_write = os.write

        def fake_write(fd, data):
            # каждый вызов пишет только половину буфера (минимум 1 байт)
            n = max(1, len(data) // 2)
            return real_write(fd, memoryview(data)[:n])

        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        with self._mock_write(fake_write):
            err = self._extract()
        self.assertIsNone(err)
        self.assertEqual((self.app_dir / "main.js").read_bytes(),
                         self.payload)

    def test_zero_write_refused(self):
        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        with self._mock_write(lambda fd, data: 0):
            err = self._extract()
        self.assertTrue(err, "zero write must fail the extraction")
        self.assertIn("asar-extract-error", err)
        self.assertIn("os.write returned", err)
        self._no_leftovers()

    def test_write_exception_refused_no_publish(self):
        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        with self._mock_write(lambda fd, data: (_ for _ in ()).throw(
                OSError("disk full"))):
            err = self._extract()
        self.assertTrue(err)
        self.assertIn("asar-extract-error", err)
        self._no_leftovers()

    def test_partial_write_bytes_are_exact_not_duplicated(self):
        """Гонка проверяется на мультичанковом payload: частичная запись на
        середине каждого чанка не должна ни терять, ни дублировать байты."""
        big = bytes(range(256)) * 3 * 512  # 384 КиБ (один чанк) + ещё
        big += b"TAIL"
        tree = {"files": {"big.bin": leaf(0, len(big))}}
        real_write = os.write

        def fake_write(fd, data):
            # каждый вызов НЕ дописывает часть буфера (но всегда прогресс)
            n = max(1, len(data) // 2)
            return real_write(fd, memoryview(data)[:n])

        self._write(tree, big)
        with self._mock_write(fake_write):
            err = self._extract()
        self.assertIsNone(err)
        self.assertEqual((self.app_dir / "big.bin").read_bytes(), big)



class _ExactJson:
    """JSON-дерево ровно заданной длины (для граничных тестов лимита)."""

    @staticmethod
    def build(n: int) -> bytes:
        for pad in range(0, 4096):
            name = "a" * pad
            js = json.dumps(
                {"files": {name: {"size": 0, "offset": 0}}}).encode("utf-8")
            if len(js) == n:
                return js
        raise AssertionError(f"cannot build exact-size JSON of {n} bytes")


class HeaderLimitTests(AsarTestBase):
    """§1 review: json_size проверяется ДО f.read(json_size) — лимит
    _ASAR_MAX_HEADER_BYTES, физическое размещение в архиве, отказ для
    отрицательных/нулевых/чрезмерных значений. Общая проверка —
    _asar_parse_header, применяется и в чтении, и в распаковке."""

    LIMIT = 100  # уменьшенный лимит: код пути тот же, реальный — 16 МиБ

    def _write_raw(self, json_size, header_size, js, tail=b""):
        head = struct.pack("<IIII", 4, header_size, 4, json_size)
        self.asar.write_bytes(head + js + tail)

    def test_header_exactly_at_limit_accepted(self):
        js = _ExactJson.build(self.LIMIT)
        self._write_raw(len(js), 8 + len(js), js)
        with mock.patch.object(p, "_ASAR_MAX_HEADER_BYTES", self.LIMIT):
            err = self._extract()
        self.assertIsNone(err)
        self.assertTrue(self.app_dir.is_dir())

    def test_header_one_byte_over_limit_rejected(self):
        js = _ExactJson.build(self.LIMIT + 1)
        self._write_raw(len(js), 8 + len(js), js)
        with mock.patch.object(p, "_ASAR_MAX_HEADER_BYTES", self.LIMIT), \
                mock.patch("json.loads") as loads:
            err = self._extract()
        self.assertTrue(err)
        self.assertIn("out of bounds", err)
        loads.assert_not_called()  # json.loads недостижим при превышении
        self._no_leftovers()

    def test_oversized_json_size_read_entry(self):
        js = json.dumps({"files": {}}).encode()
        self._write_raw(10 ** 9, 8 + len(js), js)
        data, err = p.asar_read_entry_ex(self.asar, "main.js")
        self.assertIsNone(data)
        self.assertIn("out of bounds", err)

    def test_declared_header_larger_than_archive_rejected(self):
        # header_size честно согласован с json_size, но архив физически
        # короче заявленного заголовка
        js = json.dumps({"files": {}}).encode()
        self._write_raw(len(js), 8 + len(js), js)
        raw = self.asar.read_bytes()[:-4]  # обрезаем хвост заголовка
        self.asar.write_bytes(raw)
        err = self._extract()
        self.assertTrue(err)
        self.assertIn("does not fit", err)
        self._no_leftovers()
        data, err = p.asar_read_entry_ex(self.asar, "main.js")
        self.assertIsNone(data)
        self.assertIn("does not fit", err)

    def test_truncated_header_rejected(self):
        self._write_raw(4, 12, b"{}")
        self.asar.write_bytes(self.asar.read_bytes()[:10])
        err = self._extract()
        self.assertTrue(err)
        self._no_leftovers()

    def test_zero_json_size_rejected(self):
        self._write_raw(0, 8, b"")
        err = self._extract()
        self.assertTrue(err)
        self.assertIn("out of bounds", err)
        self._no_leftovers()
        data, err = p.asar_read_entry_ex(self.asar, "main.js")
        self.assertIsNone(data)
        self.assertIn("out of bounds", err)

    def test_negative_json_size_rejected(self):
        # struct.unpack("<I") не даёт отрицательных, но проверка явная:
        # страхует от будущих правок формата разбора заголовка
        self.asar.write_bytes(struct.pack("<IIII", 4, 8, 4, -1 & 0xFFFFFFFF))
        with mock.patch.object(p, "_ASAR_MAX_HEADER_BYTES", self.LIMIT):
            err = self._extract()
        self.assertTrue(err)
        self.assertIn("out of bounds", err)

    def test_real_limit_documented_and_generous(self):
        # реальный лимит совместим с нормальными архивами Antigravity:
        # типичный заголовок (десятки тысяч записей) — единицы МиБ << 16 МиБ
        self.assertGreaterEqual(p._ASAR_MAX_HEADER_BYTES, 8 * 1024 * 1024)
        # и он реально применяется без подмены: маленький архив проходит
        self._write({"files": {"main.js": leaf(0, len(self.payload))}},
                    self.payload)
        self.assertIsNone(self._extract())


if __name__ == "__main__":
    unittest.main()

