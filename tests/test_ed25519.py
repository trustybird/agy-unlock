"""Ed25519: RFC 8032 векторы + строгие негативные сценарии (задача §4).

Проверяется ОБЁРТКА p._ed25519_verify (её использует верификация релиза):
длины, каноничность кодировок, точки малого порядка, границы S, подмена
ключа. Криптография — только аудированная библиотека `cryptography`
(собственных примитивов в patcher.py нет, fallback запрещён и тестируется).
Все ключи в тестах генерируются ВНУТРИ тестов; production-ключа проект
не содержит (docs/release-verification.md).

Запуск: python -m unittest discover -s tests -v
"""
import hashlib
import importlib.util
import os
import pathlib
import random
import sys
import unittest
from unittest import mock

# cryptography — жёсткая зависимость теста: это и есть проверяемая
# аудированная реализация. Если её нет — тест падает, а не skip'ается.
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import rfc8032_ed25519_vectors as rfc

_PATCHER = pathlib.Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)


# --- арифметика кривой ТОЛЬКО для тестов: строит подделки и перевыводит
# константы, встроенные в production-код. Production её не содержит.
_P = 2 ** 255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_L = 2 ** 252 + 27742317777372353535851937790883648493


def _recover_x(y, sign):
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P:
        x = x * pow(2, (_P - 1) // 4, _P) % _P  # * sqrt(-1)
    if (x * x - xx) % _P:
        return None
    if x == 0 and sign:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _add(Pt, Qt):
    x1, y1 = Pt
    x2, y2 = Qt
    x3 = (x1 * y2 + x2 * y1) * pow(1 + _D * x1 * x2 * y1 * y2, _P - 2, _P)
    y3 = (y1 * y2 + x1 * x2) * pow(1 - _D * x1 * x2 * y1 * y2, _P - 2, _P)
    return (x3 % _P, y3 % _P)


def _mul(s, Pt):
    Qt = (0, 1)
    while s:
        if s & 1:
            Qt = _add(Qt, Pt)
        Pt = _add(Pt, Pt)
        s >>= 1
    return Qt


def _enc(Pt):
    x, y = Pt
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _dec(b):
    v = int.from_bytes(b, "little")
    y = v & ((1 << 255) - 1)
    sign = v >> 255
    x = _recover_x(y, sign)
    return None if x is None else (x, y)


_BY = 4 * pow(5, _P - 2, _P) % _P
_BASE = (_recover_x(_BY, 0), _BY)
assert _BASE is not None


def _full_order_point():
    """Точка общего положения (вне подгруппы простого порядка)."""
    for yv in range(2, 100):
        xv = _recover_x(yv, 0)
        if xv is not None and (xv, yv) != _BASE:
            return (xv, yv)
    raise AssertionError("no full-order point found")


def _y_only(yint, sign=0):
    return (yint | (sign << 255)).to_bytes(32, "little")


class Rfc8032Tests(unittest.TestCase):
    """Родные векторы RFC 8032 §7.1: sign библиотекой и verify обёрткой."""

    def test_vectors(self):
        for (name, seed_hex, pub_hex, _msgchunks, sig_hex), msg in zip(
                rfc.RFC8032_VECTORS, rfc.RFC8032_MESSAGES):
            seed = bytes.fromhex(seed_hex)
            pub = bytes.fromhex(pub_hex)
            sig = bytes.fromhex(sig_hex)
            priv = Ed25519PrivateKey.from_private_bytes(seed)
            self.assertEqual(priv.public_key().public_bytes_raw(), pub,
                             f"TEST {name}: public key mismatch")
            self.assertEqual(priv.sign(msg), sig,
                            f"TEST {name}: signature mismatch")
            # обёртка патчера обязана принять родную подпись
            p._ed25519_verify(pub_hex, sig, msg)


class _EdBase(unittest.TestCase):
    def _fresh(self, msg=b"message"):
        priv = Ed25519PrivateKey.from_private_bytes(os.urandom(32))
        return (priv.public_key().public_bytes_raw().hex(), priv.sign(msg),
                msg)

    def _reject(self, pub_hex, sig, msg, why):
        with self.assertRaises(ValueError, msg=why):
            p._ed25519_verify(pub_hex, sig, msg)


class TamperTests(_EdBase):
    def test_valid_roundtrip(self):
        pub, sig, msg = self._fresh()
        p._ed25519_verify(pub, sig, msg)  # не должно бросать

    def test_tampered_message(self):
        pub, sig, _ = self._fresh()
        self._reject(pub, sig, b"other message", "tampered message")

    def test_tampered_signature_byte(self):
        pub, sig, msg = self._fresh()
        bad = bytearray(sig)
        bad[0] ^= 1
        self._reject(pub, bytes(bad), msg, "tampered signature")

    def test_wrong_public_key(self):
        pub, sig, msg = self._fresh()
        other, _, _ = self._fresh()
        self._reject(other, sig, msg, "wrong public key")

    def test_signature_under_one_key_fails_under_another(self):
        k1 = Ed25519PrivateKey.from_private_bytes(os.urandom(32))
        k2 = Ed25519PrivateKey.from_private_bytes(os.urandom(32))
        msg = b"cross key"
        sig1 = k1.sign(msg)
        pub2 = k2.public_key().public_bytes_raw().hex()
        self._reject(pub2, sig1, msg, "signature under different key")


class LengthTests(_EdBase):
    def test_signature_len_63(self):
        pub, sig, msg = self._fresh()
        self._reject(pub, sig[:63], msg, "sig len 63")

    def test_signature_len_65(self):
        pub, sig, msg = self._fresh()
        self._reject(pub, sig + b"x", msg, "sig len 65")

    def test_signature_len_0(self):
        pub, _, msg = self._fresh()
        self._reject(pub, b"", msg, "sig len 0")

    def test_pub_len_31(self):
        pub, sig, msg = self._fresh()
        self._reject(pub[:62], sig, msg, "pub len 31")

    def test_pub_len_33(self):
        pub, sig, msg = self._fresh()
        self._reject(pub + "aa", sig, msg, "pub len 33")

    def test_pub_not_hex(self):
        _, sig, msg = self._fresh()
        self._reject("zz" * 32, sig, msg, "pub not hex")

    def test_pub_empty(self):
        _, sig, msg = self._fresh()
        self._reject("", sig, msg, "pub empty")


class SmallOrderKeyTests(_EdBase):
    """Публичный ключ — нейтральная точка / точка малого порядка.
    Подделка подписи под таким ключом тривиальна (тест строит НАСТОЯЩУЮ
    подделку), поэтому обёртка обязана отвергать сам ключ до библиотеки."""

    def test_neutral_point_keys_rejected(self):
        _, sig, msg = self._fresh()
        for enc in ("01" + "00" * 31,              # каноничная нейтральная
                    "01" + "00" * 30 + "80",       # знак при нулевом x
                    "00" * 32,                     # y=0, порядок 2
                    "00" * 31 + "80"):             # y=0, знак 1
            self._reject(enc, sig, msg, f"neutral/small key {enc[:8]}")

    def test_all_blocklisted_encodings_rejected(self):
        _, sig, msg = self._fresh()
        for enc in sorted(p._ED25519_SMALL_ORDER_HEX):
            self._reject(enc, sig, msg, f"blocklisted key {enc[:8]}")

    def _forge(self, a_enc, max_msgs=400):
        """Строит НАСТОЯЩУЮ подделку под ключом малого порядка:
        R = [S]B - [t]A при k=H(R|A|m) ≡ t (mod ord A). None = не вышло."""
        A = _dec(bytes.fromhex(a_enc))
        if A is None:
            return None
        rnd = random.Random(0xC0FFEE)
        for m0 in range(max_msgs):
            m = b"forged %d" % m0
            S = rnd.randrange(1, _L)
            SB = _mul(S, _BASE)
            for t in range(8):
                tA = _mul(t, A)
                R = _add(SB, (tA[0], (_P - tA[1]) % _P))
                k = int.from_bytes(hashlib.sha512(
                    _enc(R) + bytes.fromhex(a_enc) + m).digest(),
                    "little") % _L
                if (k - t) % 8 == 0:
                    return m, _enc(R) + S.to_bytes(32, "little")
        return None

    def test_forgery_under_identity_key_rejected(self):
        identity = "01" + "00" * 31
        forged = self._forge(identity)
        self.assertIsNotNone(forged, "forgery construction failed (test bug)")
        m, fsig = forged
        self._reject(identity, fsig, m,
                     "forgery under identity key must be rejected")

    def test_forgery_under_order8_key_rejected(self):
        a_enc = ("c7176a703d4dd84fba3c0b760d10670f2a2053fa"
                 "2c39ccc64ec7fd7792ac037a")
        forged = self._forge(a_enc)
        self.assertIsNotNone(forged, "forgery construction failed (test bug)")
        m, fsig = forged
        self._reject(a_enc, fsig, m,
                     "forgery under order-8 key must be rejected")

    def test_blocklist_matches_curve_definition(self):
        """Список _ED25519_SMALL_ORDER_HEX перевыводится из определения
        кривой и сверяется (защита от опечатки в константе)."""
        rnd = random.Random(2026)
        full = _full_order_point()
        derived = set()
        for _ in range(24):
            T = _mul(_L, _mul(rnd.randrange(1, _L), full))
            Q = T
            for _ in range(8):
                derived.add(_enc(Q).hex())
                Q = _add(Q, T)
                if Q == (0, 1):
                    break
        derived |= {"01" + "00" * 30 + "80",   # неканоничный знак при x=0
                    "ec" + "ff" * 30 + "ff"}
        self.assertTrue(
            derived <= set(p._ED25519_SMALL_ORDER_HEX),
            f"blocklist missing: {sorted(derived - set(p._ED25519_SMALL_ORDER_HEX))}")


class RPointTests(_EdBase):
    """R — нейтральная / малого порядка / неканоничная кодировка."""

    def test_r_neutral_rejected(self):
        pub, sig, msg = self._fresh()
        self._reject(pub, b"\x00" * 32 + sig[32:], msg, "R neutral (y=0)")

    def test_r_identity_rejected(self):
        pub, sig, msg = self._fresh()
        self._reject(pub, bytes.fromhex("01" + "00" * 31) + sig[32:], msg,
                    "R identity")

    def test_r_identity_sign_variant_rejected(self):
        pub, sig, msg = self._fresh()
        self._reject(pub, bytes.fromhex("01" + "00" * 30 + "80") + sig[32:],
                    msg, "R identity, sign bit at zero x")

    def test_r_small_order_rejected(self):
        pub, sig, msg = self._fresh()
        for enc in ("00" * 31 + "80",
                    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05"
                    "d3c63339b13802886d53fc05"):
            self._reject(pub, bytes.fromhex(enc) + sig[32:], msg,
                        "R small order")

    def test_r_noncanonical_rejected(self):
        pub, sig, msg = self._fresh()
        self._reject(pub, _y_only(_P + 3) + sig[32:], msg,
                     "R y>=p non-canonical")

    def test_pub_noncanonical_rejected(self):
        _, sig, msg = self._fresh()
        self._reject(_y_only(_P + 1).hex(), sig, msg, "pub y>=p")

    def test_pub_sign_bit_at_zero_x_rejected(self):
        _, sig, msg = self._fresh()
        self._reject("01" + "00" * 30 + "80", sig, msg,
                     "pub: sign bit at zero x")


class SBoundaryTests(_EdBase):
    """Граничные значения S: L-1, L, L+1; S+L (malleability)."""

    def _with_s(self, sig, s_value):
        return sig[:32] + s_value.to_bytes(32, "little")

    def test_s_equals_l_rejected(self):
        pub, sig, msg = self._fresh()
        self._reject(pub, self._with_s(sig, _L), msg, "S = L")

    def test_s_l_plus_one_rejected(self):
        pub, sig, msg = self._fresh()
        self._reject(pub, self._with_s(sig, _L + 1), msg, "S = L+1")

    def test_s_huge_rejected(self):
        pub, sig, msg = self._fresh()
        self._reject(pub, self._with_s(sig, 2 ** 255), msg, "S huge")

    def test_s_l_minus_one_fails_equation(self):
        # S=L-1 формально в допустимом диапазоне, но уравнение подписи
        # с подменённым S не сходится — обязана быть ошибка
        pub, sig, msg = self._fresh()
        self._reject(pub, self._with_s(sig, _L - 1), msg, "S = L-1")

    def test_malleated_s_plus_l_rejected(self):
        pub, sig, msg = self._fresh()
        s = int.from_bytes(sig[32:], "little")
        self._reject(pub, self._with_s(sig, (s + _L) % 2 ** 256), msg,
                     "S+L malleability")


class MissingLibraryTests(_EdBase):
    def test_no_cryptography_fails_closed(self):
        pub, sig, msg = self._fresh()
        poisoned = {name: None for name in (
            "cryptography", "cryptography.hazmat",
            "cryptography.hazmat.primitives",
            "cryptography.hazmat.primitives.asymmetric",
            "cryptography.hazmat.primitives.asymmetric.ed25519")}
        with mock.patch.dict(sys.modules, poisoned):
            with self.assertRaises(RuntimeError) as cm:
                p._ed25519_verify(pub, sig, msg)
        self.assertIn("cryptography", str(cm.exception))
        self.assertIn("fallback", str(cm.exception))


class RandomRoundTripTests(unittest.TestCase):
    def test_many_random_keys(self):
        for _ in range(8):
            priv = Ed25519PrivateKey.from_private_bytes(os.urandom(32))
            pub_hex = priv.public_key().public_bytes_raw().hex()
            msg = os.urandom(64)
            sig = priv.sign(msg)
            p._ed25519_verify(pub_hex, sig, msg)
            with self.assertRaises(ValueError):
                p._ed25519_verify(pub_hex, sig, msg + b"x")


if __name__ == "__main__":
    unittest.main()
