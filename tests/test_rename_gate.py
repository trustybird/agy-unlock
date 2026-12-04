"""Регресс-тесты rename-гейта (ineligible -> inexigible).

Проверяют главное: фильтр принимает каждое настоящее имя protobuf-поля —
по тегу дескриптора или тегу структуры Go — независимо от того, какие
строки лежат рядом, и не трогает случайные строки и составные идентификаторы.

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
DESC_NAME = b"\x0a\x0a" + W          # FieldDescriptorProto.name
DESC_JSON = b"\x52\x0a" + W          # FieldDescriptorProto.json_name
GO_JSON_TAG = b'json:"' + W + b',omitempty"'
# заполнитель без единого технического анкера; больше окна ±512 байт
FAR = b"\x00" * 600


def word_at(data, frag):
    """Смещение слова внутри data для фрагмента frag, найденного в data."""
    return data.index(frag) + frag.index(W)


class RenameGateTests(unittest.TestCase):
    def _accepted(self, data):
        return p._filter_rename_offsets(data, p._scan_rename_offsets(data))

    def test_structural_needs_no_anchor(self):
        # анкеры выключены: принять может только структурный признак
        frags = (DESC_NAME, DESC_JSON, GO_JSON_TAG,
                 b"name=" + W + b",proto3", b"json=" + W + b",proto3")
        for frag in frags:
            data = FAR + frag + FAR
            with self.subTest(frag=frag), mock.patch.object(p, "_RENAME_CONTEXT_ANCHORS", ()):
                self.assertEqual(self._accepted(data), [word_at(data, frag)])

    def test_struct_kind(self):
        data = FAR + DESC_NAME + DESC_JSON + b"xname=" + W + b'"'
        self.assertEqual(p._rename_struct_kind(data, word_at(data, DESC_NAME)), "proto-name")
        self.assertEqual(p._rename_struct_kind(data, word_at(data, DESC_JSON)), "proto-json")
        self.assertEqual(p._rename_struct_kind(data, word_at(data, b"name=" + W)), "go-tag")
        self.assertEqual(p._rename_struct_kind(W, 0), "")

    def test_descriptor_next_tag_may_look_like_identifier(self):
        # за строкой в дескрипторе стоит байт следующего тега; 0x52 и 0x32 —
        # это 'R' и '2', проверка «целое слово» их бы отбросила
        for tail in (b"\x52\x0a", b"\x32\x05", b"B", b"2"):
            with self.subTest(tail=tail), mock.patch.object(p, "_RENAME_CONTEXT_ANCHORS", ()):
                self.assertEqual(self._accepted(DESC_NAME + tail), [2])

    def test_descriptor_layout_2380(self):
        # фрагмент дескриптора 2.38.0: одно поле даёт name и json_name,
        # следом идёт verification_required
        msg = (b"\x52\x08location\x12\x48" + DESC_NAME + b"\x18\x03\x20\x01\x28\x0b"
               b"\x32&.exa.language_server_pb.IneligibleInfo\x48\x00" + DESC_JSON
               + b"\x12\x63\x0a\x15verification_required")
        data = FAR + msg + FAR
        with mock.patch.object(p, "_RENAME_CONTEXT_ANCHORS", ()):
            self.assertEqual(self._accepted(data),
                             [word_at(data, DESC_NAME), word_at(data, DESC_JSON)])

    def test_natural_language_rejected(self):
        for text in (b"user is ineligible for this feature",
                     b"Account is ineligible.\n",
                     b"(ineligible)"):
            with self.subTest(text=text), mock.patch.object(p, "_RENAME_CONTEXT_ANCHORS", ()):
                self.assertEqual(self._accepted(FAR + text + FAR), [])

    def test_compound_identifiers_rejected(self):
        # служебные поля ineligible_reason / ineligible_tiers и т.п. — не целое слово
        data = (b"protobuf\x00ineligible_reason\x00ineligibleTiers\x00ccpa_ineligible_tier_id\x00"
                b'json:"ineligible_reason,omitempty"\x00name=ineligible_tiers,proto3\x00'
                + GO_JSON_TAG)
        self.assertEqual(self._accepted(data), [word_at(data, GO_JSON_TAG)])

    def test_anchor_fallback_kept(self):
        # целое слово без структурного признака, но рядом технический анкер
        data = FAR + b"ineligible\x00\x00protobuf\x00" + FAR
        self.assertEqual(self._accepted(data), [len(FAR)])
        # тот же текст без анкера не принимается
        self.assertEqual(self._accepted(FAR + b"ineligible\x00\x00" + FAR), [])

    def test_apply_changes_only_field_names(self):
        text = b"user is ineligible for this feature"
        data = FAR + DESC_NAME + FAR + text + b"\x00ineligible_reason\x00" + DESC_JSON
        pos_name = word_at(data, DESC_NAME)
        pos_json = word_at(data, DESC_JSON)
        with mock.patch.object(p, "_RENAME_CONTEXT_ANCHORS", ()):
            new, cnt = p._apply_rename(data)
        self.assertEqual(cnt, 2)
        self.assertEqual(len(new), len(data))
        self.assertEqual(new[pos_name:pos_name + len(W)], p.RENAME_TO)
        self.assertEqual(new[pos_json:pos_json + len(W)], p.RENAME_TO)
        self.assertIn(text, new)
        self.assertIn(b"\x00ineligible_reason\x00", new)
        self.assertEqual(sum(a != b for a, b in zip(new, data)), 2)
        self.assertEqual(p.rename_state(new), ("patched", 2))

    def test_rename_state_transitions(self):
        stock = FAR + DESC_NAME + DESC_JSON
        self.assertEqual(p.rename_state(stock), ("unpatched", 2))
        half = stock[:len(FAR)] + b"\x0a\x0a" + p.RENAME_TO + DESC_JSON
        self.assertEqual(p.rename_state(half), ("partial", 2))
        self.assertEqual(p.rename_state(FAR), ("unknown", 0))

    def test_edges_of_file(self):
        with mock.patch.object(p, "_RENAME_CONTEXT_ANCHORS", ()):
            self.assertEqual(self._accepted(b"\x0a\x0a" + W), [2])
            self.assertEqual(self._accepted(b"\x52\x0a" + W), [2])
            self.assertEqual(self._accepted(W), [])


if __name__ == "__main__":
    unittest.main()
