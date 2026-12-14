"""Регресс-тесты rename-гейта (ineligible -> inexigible).

Гейт работает ровно как рабочий образец: переименовывается **каждое**
вхождение литерала во всём файле, а не только имена protobuf-полей.

Почему так: на живом отчёте с macOS 2.40 arm64 гейт с хирургическим фильтром
(3 вхождения из 30) отчитывался «patched», клиент печатал `reason=inexigible`,
и всё равно получал отказ сервера. Сняло блокировку только переименование
всех 30 вхождений — включая кодовые литералы вида
`codeassistclient.ineligibleReasonsMatch`, по которым клиент и решает,
показывать ли ineligible-экран. Фильтр «только protobuf-поле» был ошибкой.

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

W = p.RENAME_FROM
NEW = p.RENAME_TO

# Замерено на языке_сервер 2.40 x64: 30 вхождений в разных контекстах.
# Ниже — по одному представителю каждого вида.
DESC_NAME = b"\x0a\x0a" + W                      # FieldDescriptorProto.name
DESC_JSON = b"\x52\x0a" + W                      # FieldDescriptorProto.json_name
GO_TAG = b'protobuf:"bytes,3,opt,name=' + W + b',proto3"'
GO_JSON = b'json:"' + W + b',omitempty"'
CODE_LITERAL = b"codeassistclient." + W + b"ReasonsMatch.google"   # кодовый литерал
TELEMETRY = b"ccpa_" + W + b"_tier_id"                              # ccpa_* поле
NATURAL = b"user is " + W + b" for this feature"                    # текст в логе
FAR = b"\x00" * 600


def word_at(data, frag):
    return data.index(frag) + frag.index(W)


class RenameAllTests(unittest.TestCase):
    def _blob(self):
        return (FAR + DESC_NAME + FAR + DESC_JSON + FAR + GO_TAG + GO_JSON
                + CODE_LITERAL + TELEMETRY + NATURAL + FAR)

    def test_every_occurrence_is_renamed(self):
        data = self._blob()
        self.assertEqual(data.count(W), 7)
        st, n = p.rename_state(data)
        self.assertEqual((st, n), ("unpatched", 7))
        new, cnt = p._apply_rename(data)
        self.assertEqual(cnt, 7)
        self.assertEqual(new.count(W), 0)
        self.assertEqual(new.count(NEW), 7)
        self.assertEqual(p.rename_state(new), ("patched", 7))

    def test_code_literal_that_decides_the_block_screen_is_renamed(self):
        # Главное вхождение: по этой строке клиент решает, показать ли
        # ineligible-экран. Фильтр «только protobuf-поле» её пропускал.
        data = FAR + CODE_LITERAL + FAR
        new, cnt = p._apply_rename(data)
        self.assertEqual(cnt, 1)
        self.assertIn(b"codeassistclient.inexigibleReasonsMatch.google", new)

    def test_compound_identifiers_also_stay_consistent(self):
        # ineligible_reason / ineligibleTiers / ccpa_ineligible_* несут тот же
        # литерал: имя поля и его json-имя переименовываются одинаково,
        # поэтому разбор ответа остаётся согласованным.
        data = (b"protobuf\x00ineligible_reason\x00ineligibleTiers\x00"
                + TELEMETRY + b"\x00" + GO_JSON)
        new, cnt = p._apply_rename(data)
        self.assertEqual(cnt, 4)
        self.assertIn(b"inexigible_reason", new)
        self.assertIn(b"inexigibleTiers", new)
        self.assertIn(b"ccpa_inexigible_tier_id", new)
        self.assertIn(b'json:"inexigible,omitempty"', new)

    def test_size_and_offsets_unchanged(self):
        data = self._blob()
        new, _cnt = p._apply_rename(data)
        self.assertEqual(len(new), len(data))
        # меняется ровно по одному байту на вхождение (e -> x), размер тот же
        self.assertEqual(sum(a != b for a, b in zip(new, data)), 7)

    def test_other_words_untouched(self):
        data = b"eligible\x00IneligibleTier\x00ineligibility\x00" + W
        new, cnt = p._apply_rename(data)
        self.assertEqual(cnt, 1)
        self.assertIn(b"eligible\x00IneligibleTier\x00ineligibility\x00", new)

    def test_partial_patch_is_completed(self):
        # старый (хирургический) патч переименовал только имя поля
        data = b"\x0a\x0a" + NEW + DESC_JSON + FAR + CODE_LITERAL
        self.assertEqual(p.rename_state(data), ("partial", 3))
        new, cnt = p._apply_rename(data)
        self.assertEqual(cnt, 2)
        self.assertEqual(p.rename_state(new), ("patched", 3))

    def test_round_trip_restores_bytes(self):
        data = self._blob()
        new, _cnt = p._apply_rename(data)
        back, _cnt2 = p._apply_rename(new, NEW, W)
        self.assertEqual(back, data)

    def test_unknown_when_word_absent(self):
        self.assertEqual(p.rename_state(FAR), ("unknown", 0))

    def test_edges_of_file(self):
        for blob in (W, b"\x0a\x0a" + W, W + b'"'):
            with self.subTest(blob=blob):
                self.assertEqual(p.rename_state(blob), ("unpatched", 1))
                new, cnt = p._apply_rename(blob)
                self.assertEqual(cnt, 1)
                self.assertEqual(new.count(W), 0)


class RenameGateInUnlockTests(unittest.TestCase):
    """do_unlock на синтетическом файле: гейт применяется и откатывается."""

    def _exec_info(self, path):
        return [(0, len(path.read_bytes()))], "x64"

    def test_unlock_patches_bare_literal_without_byte_gates(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            f = pathlib.Path(td) / "language_server.exe"
            f.write_bytes(FAR + CODE_LITERAL + FAR)
            with mock.patch.object(p, "exec_info", side_effect=self._exec_info):
                res = p.do_unlock(f)
            data = f.read_bytes()
        self.assertTrue(res.startswith("patched"), res)
        self.assertEqual(data.count(W), 0)


if __name__ == "__main__":
    unittest.main()
