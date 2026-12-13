#!/usr/bin/env python3
"""
agy-unlock-analog v2 — открытый аналог Antigravity Unlock.

Покрывает три цели:
- manager (Antigravity 2.0, language_server): ДВА x64-гейта + ARM64
- cli (agy): x64 (v1/v2) + ARM64
- ide (Antigravity IDE, main.js): isGoogleInternal -> true

Почему старый Open_AG_Patcher V1.3.8 (2026-09-21) «не работает теперь»:
- он патчит только hasValidAuth-гейт менеджера (cmp byte[rax+8],0),
  а рядом в том же auth-флоу есть второй eligibility-гейт
  (test rax,rax + jne, смещение ~0x1F0), который V1.3.8 не трогает;
- CLI-гейт в новых сборках сменил хвост (spills +0xd8/+0xe0/+0xe8),
  короткий паттерн V1.3.8 либо не уникален, либо не совпадает;
- IDE main.js минифицируется заново каждой версией — жёсткий паттерн
  V1.3.8 не находит переименованное поле;
- часть проверок переехала на сервер — без DNS с подменой гео
  клиентского патча недостаточно (как честно пишет и xbox_dns/175).

Сигнатуры гейтов (байтовые паттерны, не смещения — переживают обновления
до пересборки функции):
- MGR_X64_AUTH (hasValidAuth, OAP/QNIX/vezlin, MIT):
    orig    80 78 08 00 74 . 48 8B . 24 . 48 89 . 60
    patched C6 40 08 01 90 90 + тот же хвост
    fix     C6 40 08 01 90 90 @+0  (mov byte[rax+8],1; nop nop)
- MGR_X64_AUTH_V2 (hasValidAuth, language_server 2.40): тот же cmp+je,
  но компилятор разнёс стек — mov rdx,[rsp+disp32] (48 8B 94 24 ....)
  вместо [rsp+disp8], хвост 48 89 50 60. Сигнатура v1 в 2.40 не матчится
  (0 вхождений в чистом бинаре); фикс первых 6 байт тот же.
- MGR_X64_ELIG (eligibility screen, xbox_dns/175, реверс 2.21.1):
    7F 0D 0F 1F 40 00 48 85 C0 0F 85 ?? ?? ?? ?? 4C 8B 94 24 98 ..
    4D 85 D2 74 06 4D 8B 52 08 EB 04 45 31 D2 90 4D 85 D2 75 ??
    fix1 @+9:  0F 85 .. .. .. .. -> 90 90 90 90 90 90 (jne -> nop*6)
    fix2 @+41: 75 -> EB (jne short -> jmp short, операнд цел)
- CLI_X64_V2 (QNIX, CLI 1.2.16+, MIT): test + je + cmp + jne + call + spills
    fix 48 85 C0 90 @+9
- CLI_X64_V1 (OAP V1.3.8, GPL-3.0): тот же префикс без spill-хвоста (старые CLI)
- ARM64 гейты: портированы из OAP V1.3.8 (GPL-3.0) / QNIX (MIT), локально
  проверить не на чем (нет ARM-бинарей) — помечены experimental.
- IDE JS (vezlin tolerant + QNIX single-replace):
    resetIsTierGCPTos()[ws][,;][ws](this|X.y...).isGoogleInternal -> true
- RENAME-гейт (подход confeden/Antigravity, 2026-11; код не копировался —
  переимплементация идеи из их публичного README):
    ineligible -> inexigible, одна длина, по всему файлу. Меняются и
    protobuf-дескриптор, и тег структуры Go — клиент больше не получает
    поле, по которому гейтится. Не зависит от раскладки кода и архитектуры,
    поэтому служит страховкой, когда байтовые гейты не совпали.
- ASAR (подход confeden): desktop >= 2.4 кладёт шелл в resources/app.asar.
  Читаем dist/main.js прямо из архива; если это модульный шелл v2.4+
  (./languageServer + ./ipcHandlers, без легаси auth-строк) — auth уже в
  language_server и JS-патч не нужен вовсе; если старый — распаковываем
  app.asar в resources/app (Electron предпочитает каталог) и архив
  переименовываем в .bak. Откат возвращает как было.
- Новые цели: language_server* с платформенными суффиксами в
  extensions/antigravity/bin; IDE 2.6.0 качает бэкенд в ~/.gemini/bin.

Не переносится из confeden намеренно: переименование https_proxy ->
AG_LS_PROXY нужно только их локальной прокси-службе (127.0.0.1:53129),
которой здесь нет — без неё переименование лишь ломало бы lowercase
https_proxy на Linux.

Атрибуция: байт-сигнатуры MGR/CLI/ARM/IDE — AvenCores Open AG Patcher
(GPL-3.0) / QNIX-Dev eligibility-antigravity-patcher (MIT) / vezlin1
antigravity-bypass-russia (MIT); подходы rename/asar/new-arch —
confeden/Antigravity (restricted license, идеи из README, без кода).
Каркас сканера секций/бэкапов — по мотивам QNIX manager.py (MIT).
Весь код здесь — заново, только stdlib, без телеметрии.
"""
from __future__ import annotations
import argparse
import hashlib
import ipaddress
import json
import os
import py_compile
import re
import shutil
import socket
import stat
import struct
import sys
import tempfile
import time
import traceback
import urllib.request
from pathlib import Path

VERSION = "2.4.7-analog"
TOOL_NAME = "agy-unlock-analog"
SIGPACK_FORMAT = 1

# ---------------------------------------------------------------- gates ---

class SigError(LookupError):
    pass


class SigAmbiguous(LookupError):
    pass


def _as_ranges(ranges):
    """Приводит диапазоны к ((start, end), ...). Мусор отбрасывается —
    сканер обязан вернуть unknown, а не уронить трейсбэк."""
    if not ranges:
        return ()
    if isinstance(ranges, (bytes, bytearray, str)):
        return ()
    try:
        items = list(ranges)
    except TypeError:
        return ()
    # плоская пара (start, end) вместо списка пар
    if len(items) == 2 and all(isinstance(x, int) and not isinstance(x, bool) for x in items):
        a, b = items
        return ((a, b),) if a < b else ()
    out = []
    for it in items:
        try:
            a, b = it
        except (TypeError, ValueError):
            continue
        if isinstance(a, bool) or isinstance(b, bool):
            continue
        if not isinstance(a, int) or not isinstance(b, int):
            continue
        if a < b:
            out.append((a, b))
    return tuple(out)


def _unique_search(pattern: re.Pattern, data: bytes, ranges, label: str):
    found = None
    for start, end in _as_ranges(ranges):
        pos = start
        while pos < end:
            m = pattern.search(data, pos, end)
            if not m:
                break
            if found is not None:
                raise SigAmbiguous(f"{label}: сигнатура не уникальна — отказываюсь гадать")
            found = m
            pos = max(m.end(), m.start() + 1)
    return found


class Gate:
    """Один бинарный гейт: orig/patched regex, список (delta, bytes) фиксов."""

    def __init__(self, sig, patched, fixes, desc="", arch=None):
        self.sig = re.compile(sig, re.S)
        self.patched = re.compile(patched, re.S)
        self.fixes = list(fixes)  # [(delta:int, bytes)]
        self.desc = desc
        self.arch = arch  # None = любая

    def state(self, data: bytes, ranges) -> tuple[str, int]:
        o = _unique_search(self.sig, data, ranges, self.desc or "gate")
        p = _unique_search(self.patched, data, ranges, (self.desc or "gate") + " [patched]")
        if o and p:
            raise SigAmbiguous(f"{self.desc}: есть и orig, и patched — каша, нужен чистый бэкап")
        if p:
            return ("patched", p.start())
        if o:
            return ("unpatched", o.start())
        raise SigError(f"{self.desc}: сигнатура не найдена (неподдерживаемая версия?)")


# -- manager x64 hasValidAuth (OAP V1.3.8 / QNIX / vezlin) --
MGR_X64_AUTH = Gate(
    rb"\x80\x78\x08\x00\x74.\x48\x8b.\x24.\x48\x89.\x60",
    rb"\xc6\x40\x08\x01\x90\x90\x48\x8b.\x24.\x48\x89.\x60",
    [(0, b"\xc6\x40\x08\x01\x90\x90")],
    desc="hasValidAuth=true (manager x64)",
    arch="x64",
)

# -- manager x64 hasValidAuth, раскладка 2.40: длинный disp32 spill хвоста --
MGR_X64_AUTH_V2 = Gate(
    rb"\x80\x78\x08\x00\x74.\x48\x8b\x94\x24....\x48\x89\x50\x60",
    rb"\xc6\x40\x08\x01\x90\x90\x48\x8b\x94\x24....\x48\x89\x50\x60",
    [(0, b"\xc6\x40\x08\x01\x90\x90")],
    desc="hasValidAuth=true (manager x64 v2)",
    arch="x64",
)

# -- manager x64 unified sign-in refusal, ЭКСПЕРИМЕНТАЛЬНО (2.40) --
# cmp dword [rdx+0x60],1 / nop / jne -> nop*6. НЕ входит в обычный unlock:
# применяется только явной подкомандой `plans` (тест на ПК с отказом).
PLANS_GATE = Gate(
    rb"\x83\x7a\x60\x01\x0f\x1f\x40\x00\x0f\x85....",
    rb"\x83\x7a\x60\x01\x0f\x1f\x40\x00\x90\x90\x90\x90\x90\x90",
    [(8, b"\x90" * 6)],
    desc="plans refusal jne (experimental)",
    arch="x64",
)

# -- manager x64 eligibility (xbox_dns/175, language_server 2.21.1+) --
# None = wildcard байт. Фиксов два, применяются атомарно.
# Две раскладки одного и того же кода:
#   v1 — 2.21: jg +0x0d перепрыгивает 4 выравнивающих NOP, хвост `eb 04 ... 90`;
#   v2 — 2.29: компилятор сжал выравнивание (jg +0x09, `eb 03`, без NOP).
# Смещения фиксов разные, поэтому раскладка определяется до применения.
ELIG_ORIG = [
    0x7F, 0x0D, 0x0F, 0x1F, 0x40, 0x00, 0x48, 0x85, 0xC0,
    0x0F, 0x85, None, None, None, None,
    0x4C, 0x8B, 0x94, 0x24, 0x98, 0x00, 0x00, 0x00,
    0x4D, 0x85, 0xD2, 0x74, 0x06, 0x4D, 0x8B, 0x52, 0x08,
    0xEB, 0x04, 0x45, 0x31, 0xD2, 0x90, 0x4D, 0x85, 0xD2,
    0x75, None,
]
ELIG_ORIG_V2 = [
    0x7F, 0x09, 0x48, 0x85, 0xC0,
    0x0F, 0x85, None, None, None, None,
    0x4C, 0x8B, 0x94, 0x24, 0x98, 0x00, 0x00, 0x00,
    0x4D, 0x85, 0xD2, 0x74, 0x06, 0x4D, 0x8B, 0x52, 0x08,
    0xEB, 0x03, 0x45, 0x31, 0xD2, 0x4D, 0x85, 0xD2,
    0x75, None,
]
ELIG_LEN1 = 6
ELIG_FIX1 = bytes([0x90] * 6)
ELIG_FIX2 = 0xEB
ELIG_ORIG_OP2 = 0x75
ELIG_LAYOUTS = (
    {"name": "v1", "orig": ELIG_ORIG, "off1": 9, "off2": 41},
    {"name": "v2", "orig": ELIG_ORIG_V2, "off1": 5, "off2": 36},
)


def elig_gate_start(data: bytes, anchor: int):
    """Начало гейта по якорю `48 85 C0` (anchor). None — неизвестная раскладка."""
    if anchor >= 2 and data[anchor - 2:anchor] == b"\x7f\x09":
        return anchor - 2
    if (anchor >= 6
            and data[anchor - 6:anchor] == b"\x7f\x0d\x0f\x1f\x40\x00"):
        return anchor - 6
    return None


def _elig_candidates(data: bytes, ranges, layout):
    """Кандидаты одной раскладки: префикс до первого wildcard + полная маска."""
    orig = layout["orig"]
    off1, off2 = layout["off1"], layout["off2"]
    wild = set(range(off1, off1 + ELIG_LEN1)) | {off2, off2 + 1}
    needle = bytes(orig[:off1])
    out = []
    for rs, re_ in _as_ranges(ranges):
        pos = data.find(needle, rs, re_)
        while pos != -1:
            if pos + len(orig) <= len(data):
                ok = True
                for j, pb in enumerate(orig):
                    if j in wild or pb is None:
                        continue
                    if data[pos + j] != pb:
                        ok = False
                        break
                if ok:
                    out.append(pos)
            pos = data.find(needle, pos + 1, re_)
    return out


def _elig_find(data: bytes, ranges):
    """Ищет гейт eligibility в кодовых секциях. Возвращает
    (kind, offset, layout). kind: patched|unpatched. Бросает SigError."""
    found = []
    for layout in ELIG_LAYOUTS:
        found += [(c, layout) for c in _elig_candidates(data, ranges, layout)]
    if not found:
        raise SigError("eligibility screen: сигнатура не найдена (неподдерживаемая версия?)")
    if len(found) > 1:
        raise SigAmbiguous(
            f"eligibility screen: кандидатов {len(found)} — отказываюсь гадать")
    c, layout = found[0]
    off1, off2 = layout["off1"], layout["off2"]
    b1 = data[c + off1: c + off1 + ELIG_LEN1]
    b2 = data[c + off2]
    if b1 == ELIG_FIX1 and b2 == ELIG_FIX2:
        return ("patched", c, layout["name"])
    if b1[:2] == b"\x0f\x85" and b2 == ELIG_ORIG_OP2:
        return ("unpatched", c, layout["name"])
    raise SigError("eligibility screen: неизвестное состояние джампов")


def elig_layout(name: str):
    for layout in ELIG_LAYOUTS:
        if layout["name"] == name:
            return layout
    return ELIG_LAYOUTS[0]


class EligGate:
    desc = "eligibility screen off (manager x64, xbox)"

    def state(self, data, ranges):
        return _elig_find(data, ranges)

    def apply(self, buf: bytearray, off: int, layout_name: str = "v1"):
        layout = elig_layout(layout_name)
        off1, off2 = layout["off1"], layout["off2"]
        buf[off + off1: off + off1 + ELIG_LEN1] = ELIG_FIX1
        buf[off + off2] = ELIG_FIX2


ELIG_GATE = EligGate()

# -- cli x64 v2 (QNIX, CLI 1.2.16+: со spill-хвостом) --
CLI_X64_V2 = Gate(
    rb"\x48\x85\xc0\x0f\x84....\x80\x78\x08\x00\x0f\x85...."
    rb"\xe8....\x48\x89\x84\x24\xd8\x00\x00\x00"
    rb"\x48\x89\x9c\x24\xe0\x00\x00\x00\x48\x89\x8c\x24\xe8\x00\x00\x00",
    rb"\x48\x85\xc0\x0f\x84....\x48\x85\xc0\x90\x0f\x85...."
    rb"\xe8....\x48\x89\x84\x24\xd8\x00\x00\x00"
    rb"\x48\x89\x9c\x24\xe0\x00\x00\x00\x48\x89\x8c\x24\xe8\x00\x00\x00",
    [(9, b"\x48\x85\xc0\x90")],
    desc="eligibility screen off (cli x64 v2)",
    arch="x64",
)

# -- cli x64 v1 (OAP V1.3.8, старые CLI без spill-хвоста) --
CLI_X64_V1 = Gate(
    rb"\x48\x85\xc0\x0f\x84....\x80\x78\x08\x00\x0f\x85....",
    rb"\x48\x85\xc0\x0f\x84....\x48\x85\xc0\x90\x0f\x85....",
    [(9, b"\x48\x85\xc0\x90")],
    desc="eligibility screen off (cli x64 v1)",
    arch="x64",
)

# -- manager arm64 (OAP/QNIX/vezlin; experimental — ARM-бинарей под рукой нет) --
MGR_ARM64 = Gate(
    rb"\x03\x20\x40\x39[\x03\x23\x43\x63\x83\xa3\xc3\xe3].."
    rb"\x36(?:....){1,2}\x03\x10\x06\xa9",
    rb"\x23\x00\x80\x52\x03\x20\x00\x39(?:....){1,2}\x03\x10\x06\xa9",
    [(0, b"\x23\x00\x80\x52\x03\x20\x00\x39")],
    desc="hasValidAuth=true (manager arm64, experimental)",
    arch="arm64",
)

# -- cli arm64 (OAP V1.3.8 + QNIX 1.2.16 контекст; experimental) --
CLI_ARM64 = Gate(
    rb"[\x01\x21\x41\x61\x81\xa1\xc1\xe1]..\xb5[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4"
    rb"\x02\x20\x40\x39[\x02\x22\x42\x62\x82\xa2\xc2\xe2].[\x00-\x07]\x37"
    rb"...[\x94-\x97]",
    rb"[\x01\x21\x41\x61\x81\xa1\xc1\xe1]..\xb5[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4"
    rb"\x22\x00\x80\x52[\x02\x22\x42\x62\x82\xa2\xc2\xe2].[\x00-\x07]\x37"
    rb"...[\x94-\x97]",
    [(8, b"\x22\x00\x80\x52")],
    desc="eligibility screen off (cli arm64, experimental)",
    arch="arm64",
)

# -- ide main.js (vezlin tolerant regex + QNIX single-replace) --
# Патчим main.js на уровне БАЙТОВ, а не текста: read_text() в Python
# незаметно преобразует CRLF -> LF по всему файлу (universal newlines).
# Сборки IDE 2.34 поставляют out/main.js с CRLF, и старый путь переписывал
# весь файл, меняя переводы строк и содержимое строковых литералов.
# Байтовый regex видит \r\n как есть и меняет только сам гейт.
_IDE_STOCK_PATTERN = (
    r"(resetIsTierGCPTos\(\)[ \t\r\n]*[,;][ \t\r\n]*)(?:this|[A-Za-z_$0-9]+)"
    r"(?:\.[A-Za-z_$0-9]+)*\.isGoogleInternal")
_IDE_PATCHED_PATTERN = r"resetIsTierGCPTos\(\)[ \t\r\n]*[,;][ \t\r\n]*true"
IDE_STOCK_RE = re.compile(_IDE_STOCK_PATTERN)
IDE_PATCHED_RE = re.compile(_IDE_PATCHED_PATTERN)
IDE_STOCK_BRE = re.compile(_IDE_STOCK_PATTERN.encode("ascii"))
IDE_PATCHED_BRE = re.compile(_IDE_PATCHED_PATTERN.encode("ascii"))


# -- desktop v2.4+: модульный шелл (подход confeden/Antigravity) --
# С 2.4 auth целиком в бинаре language_server, dist/main.js только заводит
# шелл. Проверка проверяется на desktop-целях (dist/main.js, app.asar) и
# честно говорит «JS-патч не нужен»: auth-гейты патчит бинарь.

def is_new_desktop_architecture(text: str) -> bool:
    modular = "./languageServer" in text and "./ipcHandlers" in text
    legacy = ("_handleAuthErrorResponse" in text or "getUserStatus" in text
              or '"AUTH_SUCCESS"' in text or '"SET_INELIGIBLE"' in text)
    return modular and not legacy


# -- asar (формат архива Electron; подход confeden/Antigravity) --
#
# Лимиты распаковки (docs/asar: реальные архивы Antigravity — десятки тысяч
# файлов, глубина < 20, суммарный объём = объёму payload без пересечений):
_ASAR_MAX_ENTRIES = 200_000        # файлов в дереве
_ASAR_MAX_DEPTH = 64               # вложенность каталогов
_ASAR_MAX_SEGMENT = 255            # длина одного имени (граница ФС)
_ASAR_TOTAL_FACTOR = 2             # суммарно извлекаем <= 2x payload...
_ASAR_TOTAL_FLOOR = 64 * 1024 * 1024   # ...и минимум 64 МБ запаса
# JSON-заголовок: верхняя граница ДО чтения. Худший случай для реальных
# архивов Antigravity — _ASAR_MAX_ENTRIES записей, это порядка ~8 МиБ JSON;
# 16 МиБ даёт двукратный запас, поэтому нормальные архивы не ломает.
# Проверяется ДО f.read(): гигантский json_size при чтении был бы
# allocation-DoS (read(n) аллоцирует под n байт до обнаружения EOF).
_ASAR_MAX_HEADER_BYTES = 16 * 1024 * 1024
# допустимые ключи записи asar (другие — отказ: строгая структура)
_ASAR_KEYS = frozenset(("files", "size", "offset", "unpacked", "executable"))
_ASAR_RESERVED = frozenset(
    ["CON", "PRN", "AUX", "NUL"]
    + [f"COM{i}" for i in range(1, 10)]
    + [f"LPT{i}" for i in range(1, 10)]
)
_O_BINARY = getattr(os, "O_BINARY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", None)
# Полный fd-обход доступен на POSIX (Linux/macOS): open/stat/mkdir с dir_fd
# и scandir(fd). На Windows dir_fd нет — используется handle-based обход с
# FILE_FLAG_OPEN_REPARSE_POINT (см. _asar_copy_unpacked_win).
_FD_TRAVERSAL = (
    _O_NOFOLLOW
    and os.open in getattr(os, "supports_dir_fd", frozenset())
    and os.stat in getattr(os, "supports_dir_fd", frozenset())
    and os.mkdir in getattr(os, "supports_dir_fd", frozenset())
    and os.scandir in getattr(os, "supports_fd", frozenset())
)


def _asar_check_name(name) -> str:
    """Имя записи asar: без разделителей, точек-суффиксов, reserved-имён."""
    if not isinstance(name, str) or not name:
        raise ValueError("empty entry name")
    if len(name) > _ASAR_MAX_SEGMENT:
        raise ValueError(f"entry name too long: {name[:32]!r}")
    if "/" in name or "\\" in name:
        raise ValueError(f"separator in entry name: {name!r}")
    if name in (".", ".."):
        raise ValueError(f"dot entry: {name!r}")
    if name.endswith(".") or name.endswith(" "):
        raise ValueError(f"bad entry name (trailing dot/space): {name!r}")
    if name.split(".")[0].upper() in _ASAR_RESERVED:
        raise ValueError(f"reserved device name: {name!r}")
    return name


def _asar_int(node: dict, key: str, path: str) -> int:
    """offset/size обязаны быть JSON-целым (bool/float/строки — отказ),
    неотрицательными и в пределах payload архива."""
    v = node.get(key)
    if isinstance(v, bool) or not isinstance(v, int):
        raise ValueError(f"{key} of {path!r} is not an integer")
    if v < 0:
        raise ValueError(f"negative {key} in {path!r}")
    return v


def _asar_parse_header(f, head: bytes) -> tuple[int, int]:
    """Общая проверка 16-байтового заголовка asar — ЕДИНАЯ для точечного
    чтения (asar_read_entry_ex) и распаковки (asar_extract).

    Возвращает (header_size, json_size). ValueError — отказ:
    - заголовок короче 16 байт;
    - json_size <= 0 (отрицательные/нулевые значения отбраковываются явно,
      хотя u32 из struct.unpack не может быть отрицательным) или
      json_size > _ASAR_MAX_HEADER_BYTES — ВСЁ ДО f.read(json_size);
    - header_size < json_size + 8 (несогласованная пара полей);
    - заявленный заголовок физически не помещается в архив
      (8 + header_size больше фактического размера файла) — тоже до чтения.
    """
    if len(head) != 16:
        raise ValueError("asar header too short")
    _u1, header_size, _u2, json_size = struct.unpack("<IIII", head)
    if json_size <= 0 or json_size > _ASAR_MAX_HEADER_BYTES:
        raise ValueError(f"asar header JSON size out of bounds: {json_size}")
    if header_size < json_size + 8:
        raise ValueError("bad asar header (header_size < json_size + 8)")
    try:
        fsize = os.fstat(f.fileno()).st_size
    except OSError:
        fsize = None
    if fsize is not None and 8 + header_size > fsize:
        raise ValueError(
            f"asar header does not fit the archive "
            f"(8 + header_size = {8 + header_size} > file {fsize})")
    return header_size, json_size


def asar_read_entry_ex(asar: Path, rel_path: str) -> tuple[bytes | None, str | None]:
    """Читает файл из app.asar без распаковки. rel_path — через '/'.

    Возвращает (data, error). error: None | locked | missing | read-error:* |
    bad-archive:* | entry-missing. Отличать locked от entry-missing важно:
    при запущенном Antigravity архив бывает занят и «main.js не найден» врёт.
    offset/size записи проверяются СТРОГО: целые, неотрицательные, в
    пределах фактического размера архива — до первого чтения."""
    import time
    last = None
    for attempt in range(3):
        try:
            import json as _json
            with asar.open("rb") as f:
                header_size, json_size = _asar_parse_header(f, f.read(16))
                js_data = f.read(json_size)
                if len(js_data) != json_size:
                    return None, "bad-archive: truncated header"
                tree = _json.loads(js_data.decode("utf-8"))
                node = tree
                for part in rel_path.split("/"):
                    if not isinstance(node, dict):
                        return None, "entry-missing"
                    files = node.get("files")
                    if not isinstance(files, dict):
                        return None, "entry-missing"
                    node = files.get(part)
                # каталогы полезной нагрузки не несут; unpacked лежат на диске рядом
                if not isinstance(node, dict) or "files" in node or node.get("unpacked"):
                    return None, "entry-missing"
                if "offset" not in node or "size" not in node:
                    return None, "entry-missing"
                offset = _asar_int(node, "offset", rel_path)
                size = _asar_int(node, "size", rel_path)
                payload_len = asar.stat().st_size - (8 + header_size)
                if offset + size > payload_len:
                    return None, "bad-archive: entry out of bounds"
                f.seek(8 + header_size + offset)
                data = f.read(size)
                if len(data) != size:
                    return None, "bad-archive: truncated entry"
                return data, None
        except PermissionError:
            last = "locked"
        except FileNotFoundError:
            last = "missing"
        except OSError as e:
            last = f"read-error: {e}"
        except (ValueError, KeyError, UnicodeError) as e:
            last = f"bad-archive: {e}"
        if last == "locked" and attempt < 2:
            time.sleep(0.25)
            continue
        return None, last
    return None, last


def asar_read_entry(asar: Path, rel_path: str) -> bytes | None:
    """Читает файл из app.asar без распаковки. rel_path — через '/'."""
    return asar_read_entry_ex(asar, rel_path)[0]


def _asar_validate_tree(tree, payload_len: int) -> list:
    """Статическая проверка ВСЕГО дерева ДО записи на диск.
    Возвращает [(offset, size, 'a/b/c'), ...]. Правила:
    - files — только dict; entry не может быть и файлом, и каталогом;
    - offset/size — целые >= 0, offset+size в пределах payload;
    - имена без разделителей/traversal/reserved-имён, длина <= 255;
    - конфликт имён без учёта регистра (цель — Windows);
    - лимиты: количество записей, глубина, суммарный объём."""
    entries = []

    if not isinstance(tree, dict) or not isinstance(tree.get("files"), dict):
        raise ValueError("asar root must be a directory")

    def walk(node, path, depth):
        if not isinstance(node, dict):
            raise ValueError(f"node {path!r} is not an object")
        unknown = set(node) - _ASAR_KEYS
        if unknown:
            raise ValueError(f"unknown keys {sorted(unknown)[:3]} in {path!r}")
        files = node.get("files")
        if files is not None:
            if "offset" in node or "size" in node:
                raise ValueError(f"{path!r} is both file and directory")
            if not isinstance(files, dict):
                raise ValueError(f"'files' of {path!r} is not an object")
            if depth >= _ASAR_MAX_DEPTH:
                raise ValueError("asar tree too deep")
            lowered = set()
            for name, child in files.items():
                _asar_check_name(name)
                if name.lower() in lowered:
                    raise ValueError(
                        f"case-insensitive name conflict: {name!r}")
                lowered.add(name.lower())
                walk(child, f"{path}/{name}" if path else name, depth + 1)
            return
        if node.get("unpacked"):
            return  # лежит рядом в app.asar.unpacked
        if "offset" not in node or "size" not in node:
            raise ValueError(f"entry {path!r} without offset/size")
        offset = _asar_int(node, "offset", path)
        size = _asar_int(node, "size", path)
        if offset + size > payload_len:
            raise ValueError(
                f"entry {path!r} exceeds payload "
                f"(offset+size={offset + size} > {payload_len})")
        if len(entries) >= _ASAR_MAX_ENTRIES:
            raise ValueError("too many entries")
        entries.append((offset, size, path))

    walk(tree, "", 0)
    total = sum(size for _o, size, _p in entries)
    limit = max(_ASAR_TOTAL_FLOOR, payload_len * _ASAR_TOTAL_FACTOR)
    if total > limit:
        raise ValueError(
            f"total extract size {total} exceeds limit {limit}")
    return entries


def _asar_check_unpacked_tree(unpacked: Path) -> str | None:
    """Рекурсивно проверяет `.asar.unpacked` ДО копирования. Возвращает
    None (чисто) или текст отказа. Это ТОЛЬКО fail-fast первая линия
    (быстрый отказ по явно видимой ссылке) — границей безопасности она
    НЕ является: безопасность копирования обеспечивает вторая линия,
    _asar_copy_unpacked (проверка по открытому дескриптору).

    Всё дерево (включая корень и каждый вложенный каталог/файл)
    проверяется lstat'ом, ни одна ссылка не разыменовывается и не
    читается:

    - symbolic links — stat.S_ISLNK по lstat;
    - Windows junctions и прочие reparse points (mount points и т.п.) —
      атрибут FILE_ATTRIBUTE_REPARSE_POINT из lstat; это покрывает ВСЕ
      типы reparse points, которые умает lstat на данной ФС. Если платформа
      не предоставляет st_file_attributes (не-Windows), проверка
      ограничивается symlink-обнаружением — junction'ов на POSIX нет, а
      прочие reparse-подобные объекты за пределами наших возможностей;
      полная защита от экзотических типов reparse points за пределами
      lstat НЕ заявляется.
    """
    reparse_attr = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", None)

    def _is_link(cur: Path, st) -> bool:
        if stat.S_ISLNK(st.st_mode):
            return True
        if reparse_attr is not None \
                and getattr(st, "st_file_attributes", 0) & reparse_attr:
            return True
        if hasattr(os.path, "isjunction") and os.path.isjunction(str(cur)):
            return True
        return False

    try:
        root_st = unpacked.lstat()
    except OSError as e:
        return f"cannot inspect .asar.unpacked: {e}"
    if _is_link(unpacked, root_st):
        return ".asar.unpacked itself is a link, refusing"
    for dirpath, dirnames, filenames in os.walk(unpacked, followlinks=False):
        for name in dirnames + filenames:
            cur = Path(dirpath) / name
            try:
                st = cur.lstat()
            except OSError as e:
                return f"cannot inspect {name!r} in .asar.unpacked: {e}"
            if _is_link(cur, st):
                return f"symbolic link / reparse point refused: {name!r}"
    return None


def _write_all(fd: int, data: bytes, what: str) -> int:
    """os.write МОЖЕТ записать меньше len(data) (частичная запись: сигналы,
    дисковые лимиты, прерывания). Пишем в цикле до полного опустошения
    буфера — ни один байт не теряется и не дублируется. Ноль, отрицательное
    или не-целое в возврате — контролируемая ошибка ValueError.
    Возвращает суммарно записанное количество байтов (== len(data))."""
    view = memoryview(data)
    total = 0
    while total < len(data):
        n = os.write(fd, view[total:])
        if isinstance(n, bool) or not isinstance(n, int) or n <= 0:
            raise ValueError(
                f"{what}: os.write returned {n!r} after {total} written "
                "bytes")
        total += n
    return total


def _asar_unpacked_is_link_stat(st) -> bool:
    """Link-признак по результату lstat/fstat: POSIX symlink (S_IFLNK) или
    Windows reparse point (junction, mount point, symlink) — атрибут
    FILE_ATTRIBUTE_REPARSE_POINT."""
    if stat.S_ISLNK(st.st_mode):
        return True
    if _REPARSE_ATTR is not None \
            and getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR:
        return True
    return False


def _asar_copy_unpacked_level_fd(src_fd: int, dst_dir: Path, rel: str):
    """Один уровень дерева .asar.unpacked; src_fd — ОТКРЫТЫЙ дескриптор
    каталога (O_DIRECTORY|O_NOFOLLOW), все обращения к детям — только
    относительно dir_fd. Возвращает None или текст отказа."""
    prefix = lambda name: f"{rel}/{name}" if rel else name  # noqa: E731
    with os.scandir(src_fd) as it:
        entries = [e.name for e in it]
    for name in entries:
        # lstat по dir_fd: тип объекта на момент проверки; подмена после
        # проверки ловится на открытии (O_NOFOLLOW => ELOOP) и на fstat
        st = os.stat(name, dir_fd=src_fd, follow_symlinks=False)
        if _asar_unpacked_is_link_stat(st):
            return f"symbolic link / reparse point refused: {prefix(name)!r}"
        if stat.S_ISDIR(st.st_mode):
            try:
                child_fd = os.open(name, os.O_RDONLY | _O_DIRECTORY
                                   | _O_NOFOLLOW | _O_CLOEXEC, dir_fd=src_fd)
            except OSError:
                return (f"symbolic link / reparse point refused: "
                        f"{prefix(name)!r} (open)")
            try:
                fst = os.fstat(child_fd)
                # тип объекта проверяется ПОСЛЕ открытия: открыт и прочитан
                # будет только настоящий каталог
                if not stat.S_ISDIR(fst.st_mode):
                    return f"refused non-directory entry: {prefix(name)!r}"
                ndst = dst_dir / name
                try:
                    os.mkdir(str(ndst))
                except FileExistsError:
                    # слияние каталогов — норма для Electron (часть файлов
                    # модуля unpacked, часть в payload): в свежем tmp_dir
                    # существовать может только созданный нами каталог
                    if ndst.is_symlink() or not ndst.is_dir():
                        return f"path conflict at {prefix(name)!r}"
                err = _asar_copy_unpacked_level_fd(child_fd, ndst,
                                                   prefix(name))
                if err:
                    return err
            finally:
                os.close(child_fd)
        elif stat.S_ISREG(st.st_mode):
            src = os.open(name, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK
                          | _O_CLOEXEC, dir_fd=src_fd)
            try:
                fst = os.fstat(src)
                if not stat.S_ISREG(fst.st_mode):
                    return f"refused non-regular entry: {prefix(name)!r}"
                dst = os.open(str(dst_dir / name),
                              os.O_WRONLY | os.O_CREAT | os.O_EXCL
                              | _O_BINARY | _O_CLOEXEC)
                try:
                    while True:
                        chunk = os.read(src, 1 << 20)
                        if not chunk:
                            break
                        _write_all(dst, chunk, prefix(name))
                finally:
                    os.close(dst)
            finally:
                os.close(src)
        else:
            # fifo/сокет/устройство — не копируем
            return f"refused non-regular entry: {prefix(name)!r}"
    return None


def _asar_copy_unpacked_fd(unpacked: Path, tmp_dir: Path):
    try:
        root_fd = os.open(str(unpacked), os.O_RDONLY | _O_DIRECTORY
                          | _O_NOFOLLOW | _O_CLOEXEC)
    except OSError:
        return ".asar.unpacked itself is a link, refusing"
    try:
        fst = os.fstat(root_fd)
        if _asar_unpacked_is_link_stat(fst) or not stat.S_ISDIR(fst.st_mode):
            return ".asar.unpacked itself is a link, refusing"
        return _asar_copy_unpacked_level_fd(root_fd, tmp_dir, "")
    except OSError as e:
        return f"cannot copy .asar.unpacked: {e}"
    finally:
        os.close(root_fd)


# -- Windows: handle-based работа с reparse points (Stage 3.2) --
#
# os.walk НЕ используется для обхода недоверенного дерева: его обход идёт
# по путям, и между проверкой компонента и входом в него объект может быть
# заменён (junction/reparse point). Вместо этого КАЖДЫЙ компонент — корень
# .asar.unpacked и каждая дочерняя запись — открывается CreateFileW с
# FILE_FLAG_OPEN_REPARSE_POINT (последний компонент не разыменовывается),
# а атрибуты и reparse tag читаются из ТОГО ЖЕ дескриптора
# (GetFileInformationByHandleEx / FileAttributeTagInfo): проверка типа
# атомарна открытию, «окна» между lstat и open нет вовсе.
_WIN_KERNEL32 = None
_WIN_GENERIC_READ = 0x80000000
_WIN_SHARE_READ_WRITE = 0x1 | 0x2      # БЕЗ FILE_SHARE_DELETE: пока наш
#                                       дескриптор открыт, объект нельзя
#                                       переименовать/удалить (пин объекта)
_WIN_OPEN_EXISTING = 3
_WIN_FLAG_BACKUP_SEMANTICS = 0x02000000        # разрешает открывать каталоги
_WIN_FLAG_OPEN_REPARSE_POINT = 0x00200000     # НЕ разыменовывать reparse
_WIN_FILE_ATTRIBUTE_TAG_INFO = 9
_WIN_FILE_ATTRIBUTE_DIRECTORY = 0x10
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def _win_kernel32():
    """kernel32 с выставленными сигнатурами (кэшируется). restype HANDLE
    обязателен: без него CreateFileW вернул бы усечённый 32-битный
    handle на 64-битной Windows."""
    global _WIN_KERNEL32
    if _WIN_KERNEL32 is not None:
        return _WIN_KERNEL32
    import ctypes
    from ctypes import wintypes
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateFileW.restype = wintypes.HANDLE
    k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD,
                              wintypes.DWORD, ctypes.c_void_p,
                              wintypes.DWORD, wintypes.DWORD,
                              ctypes.c_void_p]
    k.GetFileInformationByHandleEx.restype = wintypes.BOOL
    k.GetFileInformationByHandleEx.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
    k.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    k.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    k.CloseHandle.restype = wintypes.BOOL
    k.CloseHandle.argtypes = [wintypes.HANDLE]
    _WIN_KERNEL32 = k
    return k


def _win_open_no_reparse(path) -> tuple:
    """Открывает файл/каталог CreateFileW с FILE_FLAG_OPEN_REPARSE_POINT |
    FILE_FLAG_BACKUP_SEMANTICS: reparse point последнего компонента НЕ
    разыменовывается (это касается junctions, symlinks, mount points и
    cloud-placeholder'ов). Возвращает (handle, attributes, reparse_tag),
    где attributes/tag прочитаны из ОТКРЫТОГО дескриптора — проверка и
    открытие происходят как одна операция, гонки между ними нет.
    OSError при неудаче. Дескриптор закрывает вызывающий (_win_close) или
    передаёт в msvcrt.open_osfhandle (тогда закрывается через os.close)."""
    import ctypes
    from ctypes import wintypes
    k = _win_kernel32()
    h = k.CreateFileW(str(path), _WIN_GENERIC_READ, _WIN_SHARE_READ_WRITE,
                      None, _WIN_OPEN_EXISTING,
                      _WIN_FLAG_BACKUP_SEMANTICS
                      | _WIN_FLAG_OPEN_REPARSE_POINT, None)
    # last error снимается НЕМЕДЛЕННО: любой следующий вызов WinAPI
    # (в т.ч. CloseHandle) перезапишет его
    err = ctypes.get_last_error()
    # WinAPI при ошибке возвращает INVALID_HANDLE_VALUE, а НЕ NULL; ctypes
    # с restype=c_void_p/HANDLE отдаёт его как беззнаковый 64-битный int
    # (0xFFFFFFFFFFFFFFFF, truthy!) или как -1/None в других сборках —
    # отвергаем все представления, иначе недействительный handle уйдёт
    # в GetFileInformationByHandleEx
    invalid_handle = wintypes.HANDLE(-1).value  # INVALID_HANDLE_VALUE
    if h is None or h == 0 or h == invalid_handle or h == -1:
        # 4-аргументная форма: исходный код CreateFileW попадает в
        # e.winerror (3-аргументная оставляет winerror=None)
        raise OSError(err, "CreateFileW failed", str(path), err)

    class _FileAttributeTagInfo(ctypes.Structure):
        _fields_ = [("FileAttributes", wintypes.DWORD),
                    ("ReparseTag", wintypes.DWORD)]

    info = _FileAttributeTagInfo()
    if not k.GetFileInformationByHandleEx(
            h, _WIN_FILE_ATTRIBUTE_TAG_INFO, ctypes.byref(info),
            ctypes.sizeof(info)):
        # last error ДО CloseHandle — CloseHandle его перезапишет
        ex_err = ctypes.get_last_error()
        k.CloseHandle(h)
        raise OSError(ex_err, "GetFileInformationByHandleEx failed",
                      str(path), ex_err)
    return h, info.FileAttributes, info.ReparseTag


def _win_final_path(h) -> str:
    r"""Канонический путь (\\?\-префикс) ОТКРЫТОГО объекта по его
    дескриптору — GetFinalPathNameByHandleW. Пока дескриптор открыт (без
    FILE_SHARE_DELETE), объект нельзя переименовать или удалить, поэтому
    путь стабилен и перечисление детей по нему относится к проверенному
    объекту, даже если исходное имя подменено."""
    import ctypes
    k = _win_kernel32()
    size = 1024
    while True:
        buf = ctypes.create_unicode_buffer(size)
        n = k.GetFinalPathNameByHandleW(h, buf, size, 0)  # VOLUME_NAME_DOS
        if n == 0:
            raise OSError(ctypes.get_last_error(),
                          "GetFinalPathNameByHandleW failed")
        if n < size:
            return buf.value
        size = n + 1  # не влезло: n — требуемый размер


def _win_close(h) -> None:
    if h:
        _win_kernel32().CloseHandle(h)


def _asar_copy_unpacked_level_win(parent_final: str, dst_dir: Path,
                                  rel: str) -> str | None:
    """Один уровень дерева .asar.unpacked. Имена детей перечисляются по
    каноническому пути запиненного родителя, но КАЖДЫЙ ребёнок затем
    открывается с FILE_FLAG_OPEN_REPARSE_POINT и проверяется по его
    собственному дескриптору: замена записи junction'ом (в т.ч. между
    перечислением и открытием) даёт reparse tag != 0 и отказ — внешний
    объект не открывается и не читается. None — ок, иначе текст отказа."""
    with os.scandir(parent_final) as it:
        names = [e.name for e in it]
    for name in names:
        child_rel = f"{rel}/{name}" if rel else name
        h = None
        try:
            h, attrs, tag = _win_open_no_reparse(parent_final + "\\" + name)
            if tag != 0 or attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT:
                return (f"symbolic link / reparse point refused: "
                        f"{child_rel!r}")
            if attrs & _WIN_FILE_ATTRIBUTE_DIRECTORY:
                child_final = _win_final_path(h)
                ndst = dst_dir / name
                try:
                    os.mkdir(str(ndst))
                except FileExistsError:
                    # слияние каталогов payload + .unpacked — норма для
                    # Electron; в свежем tmp_dir существовать может только
                    # созданный нами каталог
                    if ndst.is_symlink() or not ndst.is_dir():
                        return f"path conflict at {child_rel!r}"
                # рекурсия с ОТКРЫТЫМ дескриптором ребёнка: объект запинен,
                # его нельзя подменить, пока мы копируем его содержимое
                err = _asar_copy_unpacked_level_win(child_final, ndst,
                                                    child_rel)
                if err:
                    return err
            else:
                # обычный файл: читаем из ТОГО ЖЕ дескриптора, у которого
                # проверили reparse tag — второй re-resolution пути нет
                import msvcrt
                fd = msvcrt.open_osfhandle(h, os.O_RDONLY | _O_BINARY)
                if fd == -1:
                    return (f"cannot open {child_rel!r} "
                            "in .asar.unpacked (osfhandle)")
                h = None  # дескриптор теперь принадлежит fd
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode):
                        return f"refused non-regular entry: {child_rel!r}"
                    dst = os.open(str(dst_dir / name),
                                  os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                  | _O_BINARY | _O_CLOEXEC)
                    try:
                        while True:
                            chunk = os.read(fd, 1 << 20)
                            if not chunk:
                                break
                            _write_all(dst, chunk, child_rel)
                    finally:
                        os.close(dst)
                finally:
                    os.close(fd)  # закрывает и Windows handle
        except OSError as e:
            return f"cannot copy .asar.unpacked: {e}"
        finally:
            _win_close(h)
    return None


def _asar_copy_unpacked_win(unpacked: Path, tmp_dir: Path) -> str | None:
    """Windows-ветка. Корень .asar.unpacked открывается и проверяется по
    дескриптору В МОМЕНТ начала копирования — гонка между предварительной
    проверкой (_asar_check_unpacked_tree) и копированием закрыта: если
    корень успели подменить junction'ом, его reparse tag виден из
    открытого дескриптора и копирование отказывает. Дальше — обход
    уровнями через _asar_copy_unpacked_level_win.

    ОСТАТОЧНЫЕ РИСКИ (честно, без имитации полноты):
    - перечисление детей идёт по каноническому пути (GetFinalPathNameBy-
      HandleW) уже открытого дескриптора; пин объекта и его предков
      опирается на документированное поведение Windows — переименование/
      удаление каталога запрещено, пока в его поддереве есть открытый
      дескриптор, а у нашего дескриптора нет FILE_SHARE_DELETE. Сетевые и
      нестандартные ФС могут эти гарантии не соблюдать;
    - cloud-placeholder'ы (OneDrive и т.п.) несут reparse tag и потому
      отвергаются — это fail-closed, не обходить."""
    try:
        h, attrs, tag = _win_open_no_reparse(str(unpacked))
    except OSError as e:
        return f"cannot open .asar.unpacked: {e}"
    if tag != 0 or not attrs & _WIN_FILE_ATTRIBUTE_DIRECTORY:
        _win_close(h)
        return ".asar.unpacked itself is a link, refusing"
    try:
        root_final = _win_final_path(h)
        return _asar_copy_unpacked_level_win(root_final, tmp_dir, "")
    except OSError as e:
        return f"cannot copy .asar.unpacked: {e}"
    finally:
        _win_close(h)


def _asar_copy_unpacked(unpacked: Path, tmp_dir: Path) -> str | None:
    """Копирует `.asar.unpacked` -> tmp_dir БЕЗ разыменования ссылок —
    вторая линия защиты после `_asar_check_unpacked_tree` (та — fail-fast
    до копирования, эта — безопасное копирование).

    POSIX (_FD_TRAVERSAL): обход целиком относительно открытых дескрипторов
    каталогов (dir_fd): файлы и подкаталоги открываются с O_NOFOLLOW,
    тип объекта проверяется fstat'ом ПОСЛЕ открытия. Подмена любого
    компонента между проверкой и открытием даёт ELOOP (symlink) или отказ
    по типу — внешний объект не читается.

    Windows: КАЖДЫЙ компонент (корень и каждая дочерняя запись) открывается
    CreateFileW с FILE_FLAG_OPEN_REPARSE_POINT, атрибуты и reparse tag
    читаются из ТОГО ЖЕ дескриптора — проверка типа атомарна открытию,
    разыменования reparse points нет; файлы читаются из проверенного
    дескриптора, каталоги перечисляются по каноническому пути запиненного
    дескриптора. Детали и остаточные риски — _asar_copy_unpacked_win.

    Прочие платформы (нет ни dir_fd, ни WinAPI): ОТКАЗ копировать
    недоверенное дерево без безопасного механизма — имитация безопасности
    повторным lstat не допускается.

    Возвращает None (ок) или текст отказа/ошибки; вызывающий
    (asar_extract) удаляет tmp_dir и ничего не публикует."""
    if _FD_TRAVERSAL:
        return _asar_copy_unpacked_fd(unpacked, tmp_dir)
    if os.name == "nt":
        return _asar_copy_unpacked_win(unpacked, tmp_dir)
    return ("this platform provides neither dir_fd traversal nor the "
            "Windows handle API; refusing to copy .asar.unpacked unsafely")


def asar_extract(asar: Path, app_dir: Path) -> str | None:
    """Распаковывает app.asar в resources/app и переименовывает архив в .bak.

    Electron предпочитает resources/app, если каталог есть, поэтому патчить
    можно распакованное, а .bak — исходное состояние. None — ок.

    Безопасность (см. tests/test_asar_security.py):
    - ВСЁ дерево проверяется до первой записи на диск: типы offset/size,
      их границы относительно фактического payload, структура, имена
      (traversal/reserved/длина/регистр), лимиты записей/глубины/объёма;
    - распаковка идёт во временный каталог рядом с архивом (mkdtemp),
      публикация — единым переименованием; отказ публикует НИЧЕГО;
    - файлы создаются только с O_CREAT|O_EXCL (никаких перезаписей и
      записи через уже существующие symlink), каталоги создаются только
      нами; app_dir-символическая ссылка отвергается;
    - `.asar.unpacked` копируется БЕЗ разыменования ссылок двумя линиями:
      (1) fail-fast lstat-обход всего дерева до копирования — symlinks,
      junctions и любые reparse points запрещаются целиком; (2) безопасное
      копирование, не полагающееся на предварительную проверку (TOCTOU):
      POSIX — обход относительно dir_fd с O_NOFOLLOW и проверкой типа по
      fstat открытого объекта; Windows — каждый компонент открывается с
      FILE_FLAG_OPEN_REPARSE_POINT и проверяется по открытому дескриптору
      (детали и остаточные риски — _asar_copy_unpacked_win). При отказе
      временный каталог удаляется, ничего не публикуется;
      _asar_copy_unpacked). При отказе временный каталог удаляется, ничего
      не публикуется;
    - JSON-заголовок валидируется общей `_asar_parse_header` ДО чтения
      (лимит размера и физическое размещение в архиве)."""
    if app_dir.is_symlink() or (hasattr(os.path, "isjunction")
                                and os.path.isjunction(str(app_dir))):
        return "asar-extract-error: app path is a symlink/junction, refusing"
    if app_dir.exists():
        return None
    tmp_dir = None
    try:
        import json as _json
        with asar.open("rb") as f:
            header_size, json_size = _asar_parse_header(f, f.read(16))
            js_data = f.read(json_size)
            if len(js_data) != json_size:
                raise ValueError("asar header truncated")
            tree = _json.loads(js_data.decode("utf-8"))
            base = 8 + header_size
            payload_len = asar.stat().st_size - base
            _asar_validate_tree(tree, payload_len)  # ВСЁ до записи на диск

            tmp_dir = Path(tempfile.mkdtemp(
                prefix=".asar-extract-", dir=str(asar.parent)))
            created_dirs = set()

            def ensure_dir(rel):
                cur = tmp_dir
                for seg in rel.split("/"):
                    cur = cur / seg
                    key = str(cur)
                    if key in created_dirs:
                        continue
                    try:
                        cur.mkdir()
                    except FileExistsError:
                        # в свежем tmp_dir ничего не должно существовать;
                        # если существует — это конфликт имён или атака
                        if cur.is_symlink() or not cur.is_dir():
                            raise ValueError(
                                f"path conflict at {seg!r}")
                    created_dirs.add(key)
                return cur

            def walk(node, rel):
                for name, child in node.get("files", {}).items():
                    if child.get("unpacked"):
                        continue  # лежат рядом в app.asar.unpacked
                    if isinstance(child.get("files"), dict):
                        walk(child, f"{rel}/{name}" if rel else name)
                        continue
                    offset = child["offset"]
                    size = child["size"]
                    target = ensure_dir(rel) / name
                    fd = os.open(str(target),
                                 os.O_WRONLY | os.O_CREAT | os.O_EXCL
                                 | _O_BINARY)
                    f.seek(base + offset)
                    remaining = size
                    try:
                        while remaining > 0:
                            chunk = f.read(min(remaining, 1 << 20))
                            if not chunk:
                                raise ValueError("asar truncated")
                            # os.write может записать часть буфера — пишем
                            # до полного опустошения (_write_all)
                            _write_all(fd, chunk, str(target.name))
                            remaining -= len(chunk)
                    finally:
                        os.close(fd)

            walk(tree, "")
    except (OSError, ValueError, KeyError, UnicodeError, TypeError) as e:
        if tmp_dir is not None:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        return f"asar-extract-error: {e}"
    unpacked = asar.with_name(asar.name + ".unpacked")
    if unpacked.is_dir():
        # 1-я линия: fail-fast lstat-обход ДО копирования
        link_err = _asar_check_unpacked_tree(unpacked)
        if link_err:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            return f"asar-unpacked-copy-error: {link_err}"
        # 2-я линия: копирование БЕЗ разыменования ссылок — не полагается
        # на предварительную проверку как на единственную защиту (TOCTOU):
        # POSIX — dir_fd/O_NOFOLLOW, тип проверяется при открытии; Windows —
        # проверка по открытому дескриптору с OPEN_REPARSE_POINT
        # (см. _asar_copy_unpacked)
        copy_err = _asar_copy_unpacked(unpacked, tmp_dir)
        if copy_err:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            return f"asar-unpacked-copy-error: {copy_err}"
    try:
        os.replace(str(tmp_dir), str(app_dir))
    except OSError as e:
        shutil.rmtree(tmp_dir, ignore_errors=True)
        return f"asar-publish-error: {e}"
    bak = asar.with_name(asar.name + ".bak")
    try:
        asar.rename(bak)
    except OSError as e:
        shutil.rmtree(app_dir, ignore_errors=True)
        return f"asar-rename-error: {e}"
    return None


def asar_restore(asar: Path) -> str:
    """Возврат desktop: убрать распакованное resources/app, вернуть .bak -> app.asar."""
    bak = asar.with_name(asar.name + ".bak")
    if not bak.exists():
        return "no-backup"
    app_dir = asar.parent / "app"
    try:
        if app_dir.exists():
            shutil.rmtree(app_dir)
        bak.rename(asar)
        return "restored-asar"
    except OSError as e:
        return f"restore-error: {e}"


# -- rename-гейт (подход confeden/Antigravity) --
# У слова-замены та же длина, что у исходного: смещения, релокации и размер
# PE не меняются, откат из .agybak байт-в-байт. Меняются и protobuf-дескриптор,
# и тег структуры Go — в JSON, который парсит клиент, поле больше не приходит.
# Независим от раскладки кода и архитектуры (x64/arm64), поэтому страхует
# байтовые гейты на сборках, где код уехал. Ищется по всему файлу: литералы
# живут и в кодовых, и в данных секциях.
RENAME_FROM = b"ineligible"
RENAME_TO = b"inexigible"

# Второй гейт того же типа (2.40): поле license_required/licenseRequired
# приходит от сервера и превращается в failure_kind=license_required.
# Замены равной длины, чтобы не сдвинуть смещения и не сломать откат.
LICENSE_RENAME_FROM = b"license_required"
LICENSE_RENAME_TO = b"licenxe_required"
LICENSE_JSON_FROM = b"licenseRequired"
LICENSE_JSON_TO = b"licenxeRequired"

# Структурные контексты: байты, которые в бинаре стоят непосредственно перед
# именем protobuf-поля. Это точный признак, он не зависит от того, какие
# строки случайно оказались рядом. В сборке 2.38.0 одно и то же поле даёт
# три вхождения: name и json_name в дескрипторе + тег структуры Go.
# Два первых — тег с байтом длины (слово всегда 10 байт), границы строки
# заданы точно; поэтому после неё может стоять любой байт следующего тега,
# включая похожий на букву или цифру (0x52 = 'R', 0x32 = '2').
_RENAME_DESC_KINDS = ("proto-name", "proto-json")
_RENAME_STRUCT_PREFIXES = (
    (b"\x0a\x0a", "proto-name"),    # FieldDescriptorProto.name: тег 1, длина 10
    (b"\x52\x0a", "proto-json"),    # FieldDescriptorProto.json_name: тег 10, длина 10
    (b"name=", "go-tag"),           # protobuf:"...,name=ineligible,proto3"
    (b"json=", "go-tag"),           # то же с явно заданным json-именем
    (b'json:"', "go-json-tag"),     # json:"ineligible,omitempty"
)
# У license_required другая длина: 16 name / 15 json_name. Тип
# LicenseRequiredInfo (с заглавной L) намеренно не трогается.
_LICENSE_RENAME_PREFIXES = (
    (b"\x0a\x10", "proto-name"),
    (b"name=", "go-tag"),
)
_LICENSE_JSON_PREFIXES = (
    (b"\x52\x0f", "proto-json"),
    (b"json=", "go-tag"),
)

# Запасной путь (эвристика): анкеры для проверки, что "ineligible" — это
# protobuf/Go-поле, а не случайная строка. Ищем в окне ±512 байт вокруг
# вхождения, у которого нет структурного признака.
# ВАЖНО: не используем подстроки самого слова (eligible, ineligible, Ineligible),
# иначе вхождение найдёт само себя.
# Также исключаем обычные английские слова (service, field, message, type, etc.)
# которые встречаются в любом тексте. Оставляем только явно технические термины.
_RENAME_CONTEXT_ANCHORS = (
    b"protobuf",      # в Go struct tags: protobuf:"...name=ineligible..."
    b"google",        # google.api, google.rpc — типичные protobuf-пакеты
    b"descriptor",    # protobuf descriptor
    b"uint32",        # тип поля
    b"int32",         # тип поля
    b"bytes",         # тип поля
    b"enum",          # enum type
    b"optional",      # optional field
    b"repeated",      # repeated field
    b"required",      # required field (proto2)
    b"oneof",         # oneof field
    b"map<",          # map field
    b"varint",        # wire type
    b"fixed32",       # wire type
    b"fixed64",       # wire type
    b"zigzag",        # zigzag encoding
    b"protoc",        # protoc compiler
    b"grpc",          # gRPC
    b"rpc",           # rpc method
    b"stream",        # streaming
    b"wiretype",      # wire type
    b"packed",        # packed field
    b"deprecated",    # deprecated field
)


def _is_disallowed_rename_adjacent(b: int) -> bool:
    """True, если байт может быть частью идентификатора (не разделитель)."""
    # допускаем: буквы, цифры, подчёркивание — это продолжение идентификатора
    return (0x30 <= b <= 0x39) or (0x41 <= b <= 0x5A) or (0x61 <= b <= 0x7A) or b == 0x5F


def _rename_struct_kind(data: bytes, pos: int, prefixes=_RENAME_STRUCT_PREFIXES) -> str:
    """Структурный контекст вхождения ('proto-name', 'go-tag', ...) или ''."""
    for prefix, kind in prefixes:
        start = pos - len(prefix)
        if start >= 0 and data[start:pos] == prefix:
            return kind
    return ""


def _filter_rename_offsets(data: bytes, raw_offsets: list[int],
                           pattern: bytes = RENAME_FROM,
                           prefixes=_RENAME_STRUCT_PREFIXES) -> list[int]:
    """Оставляет только вхождения, где `ineligible` — имя protobuf-поля.

    Слово должно быть целым. Дальше два независимых пути, достаточно любого:
    - структурный: перед словом стоит тег дескриптора или тег структуры Go
      (см. _RENAME_STRUCT_PREFIXES);
    - эвристика: в окне ±512 байт есть технический анкер.

    Одна эвристика ненадёжна: в Go-бинаре строки лежат вперемешку, и в 2.38.0
    оба вхождения дескриптора проходили только из-за случайно соседившегося
    `verification_required`. Исчезнет такой сосед в новой сборке — и гейт
    молча перестанет применяться."""
    if not raw_offsets:
        return []
    pattern_len = len(pattern)
    file_len = len(data)
    win_size = 512
    accepted = []
    seen = set()
    for pos in raw_offsets:
        if pos < 0 or pos + pattern_len > file_len:
            continue
        next_is_ident = (pos + pattern_len < file_len
                         and _is_disallowed_rename_adjacent(data[pos + pattern_len]))
        kind = _rename_struct_kind(data, pos, prefixes)
        if kind in _RENAME_DESC_KINDS:
            # границы строки заданы байтом длины, за ней — уже следующий тег
            ok = True
        elif kind:
            # в теге Go значение кончается запятой или кавычкой:
            # name=ineligible_tiers — другое поле, его не трогаем
            ok = not next_is_ident
        else:
            # вхождение должно быть целым словом
            prev_is_ident = pos > 0 and _is_disallowed_rename_adjacent(data[pos - 1])
            ok = False
            if not prev_is_ident and not next_is_ident:
                # Окно контекста ±512 байт: ищем хоть один технический анкер
                win_start = max(0, pos - win_size)
                win_end = min(file_len, pos + pattern_len + win_size)
                window = data[win_start:win_end]
                ok = any(anchor in window for anchor in _RENAME_CONTEXT_ANCHORS)
        if ok and pos not in seen:
            seen.add(pos)
            accepted.append(pos)
    return accepted


def _scan_rename_offsets(data: bytes, pattern: bytes = RENAME_FROM) -> list[int]:
    """Находит все вхождения шаблона в данных."""
    offsets = []
    start = 0
    while True:
        idx = data.find(pattern, start)
        if idx == -1:
            break
        offsets.append(idx)
        start = idx + 1
    return offsets


def rename_state(data: bytes, pattern: bytes = RENAME_FROM,
                 to: bytes = RENAME_TO,
                 prefixes=_RENAME_STRUCT_PREFIXES) -> tuple[str, int]:
    """('patched'|'unpatched'|'partial'|'unknown', сколько вхождений).

    unknown = ни того, ни другого слова: сборка, где поле переехало или
    названо иначе. Для байтовых гейтов это не приговор — считаем N/A.

    Учитываем только контекстно-подтверждённые вхождения."""
    raw_from = _scan_rename_offsets(data, pattern)
    n_to = data.count(to)
    filtered_from = _filter_rename_offsets(data, raw_from, pattern, prefixes)
    n_from = len(filtered_from)
    if n_from and n_to:
        return ("partial", n_from + n_to)
    if n_to:
        return ("patched", n_to)
    if n_from:
        return ("unpatched", n_from)
    return ("unknown", 0)


def _apply_rename(data: bytes, pattern: bytes = RENAME_FROM,
                  to: bytes = RENAME_TO,
                  prefixes=_RENAME_STRUCT_PREFIXES) -> tuple[bytes, int]:
    # Заменяем только контекстно-подтверждённые вхождения
    raw_offsets = _scan_rename_offsets(data, pattern)
    filtered = _filter_rename_offsets(data, raw_offsets, pattern, prefixes)
    if not filtered:
        return data, 0
    ba = bytearray(data)
    for off in filtered:
        ba[off:off + len(pattern)] = to
    return bytes(ba), len(filtered)


def license_rename_state(data: bytes) -> tuple[str, int]:
    s1, n1 = rename_state(data, LICENSE_RENAME_FROM, LICENSE_RENAME_TO,
                          _LICENSE_RENAME_PREFIXES)
    s2, n2 = rename_state(data, LICENSE_JSON_FROM, LICENSE_JSON_TO,
                          _LICENSE_JSON_PREFIXES)
    if s1 == "unknown" and s2 == "unknown":
        return ("unknown", 0)
    if s1 == "patched" and s2 == "patched":
        return ("patched", n1 + n2)
    if s1 == "unpatched" and s2 == "unpatched":
        return ("unpatched", n1 + n2)
    return ("partial", n1 + n2)


def _apply_license_rename(data: bytes) -> tuple[bytes, int]:
    new, n1 = _apply_rename(data, LICENSE_RENAME_FROM, LICENSE_RENAME_TO,
                            _LICENSE_RENAME_PREFIXES)
    new, n2 = _apply_rename(new, LICENSE_JSON_FROM, LICENSE_JSON_TO,
                            _LICENSE_JSON_PREFIXES)
    return new, n1 + n2


# --------------------------------------- signature packs + learn ---

def _hex_pack(b: bytes) -> str:
    return " ".join(f"{x:02x}" for x in b)


def _hex_parse(s: str) -> tuple[bytes, tuple[int, ...]]:
    """'80 78 ?? 00' -> (b'\x80\x78\x00\x00', (2,)) — маски wildcard."""
    fixed = bytearray()
    wild = []
    for i, tok in enumerate(s.split()):
        if tok in ("??", "?", "..", "."):
            fixed.append(0)
            wild.append(i)
        else:
            fixed.append(int(tok, 16))
    return bytes(fixed), tuple(wild)


def _state_dir() -> Path:
    """Каталог состояния: рядом со скриптом (один вид у Store- и Win32-процессов).
    Roaming у Microsoft Store Python виртуализируется — для learned-шаблонов
    это даёт рассинхрон вида между powershell и python, поэтому только fallback."""
    here = Path(__file__).resolve().parent
    probe = here / ".agy-write-test"
    try:
        probe.write_bytes(b"1")
        probe.unlink()
        return here
    except OSError:
        return daemon_dir()


def _state_path(name: str) -> Path:
    p = _state_dir() / name
    if not p.exists():
        # разовая миграция со старого места (Roaming): забираем уже выученное
        old = daemon_dir() / name
        try:
            if old.exists():
                p.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(old, p)
        except OSError:
            pass
    return p


def _local_pack_path() -> Path:
    return _state_path("signatures.local.json")


def _pack_template_for_gate(name: str):
    """Заводской шаблон гейта: (template_bytes, volatile_offsets)."""
    if name == "mgr_x64_auth":
        t = bytes([0x80, 0x78, 0x08, 0x00, 0x74, 0x00, 0x48, 0x8B, 0x00,
                   0x24, 0x00, 0x48, 0x89, 0x00, 0x60])
        return t, (5, 8, 10, 13)
    if name == "mgr_x64_elig":
        t = bytes(b if b is not None else 0 for b in ELIG_ORIG)
        vol = tuple(i for i, b in enumerate(ELIG_ORIG) if b is None)
        return t, vol
    if name == "cli_x64":
        t = bytes([0x48, 0x85, 0xC0, 0x0F, 0x84, 0, 0, 0, 0,
                   0x80, 0x78, 0x08, 0x00, 0x0F, 0x85, 0, 0, 0, 0])
        return t, (5, 6, 7, 8, 15, 16, 17, 18)
    return None, ()


def _load_local_templates() -> dict:
    try:
        import json
        p = _local_pack_path()
        if p.exists():
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict) and d.get("format") == SIGPACK_FORMAT:
                return d.get("gates", {})
    except (OSError, ValueError):
        pass
    return {}


def _save_local_templates(gates: dict) -> Path:
    import json
    p = _local_pack_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    prev = p.with_suffix(".prev.json")
    try:
        if p.exists():
            shutil.copy2(p, prev)
    except OSError:
        pass
    p.write_text(json.dumps({"format": SIGPACK_FORMAT, "gates": gates},
                            indent=1, sort_keys=True), encoding="utf-8")
    return p


def _score_window(window: bytes, template: bytes, volatile) -> float:
    """Доля совпавших фиксированных байтов (0..1)."""
    vol = set(volatile)
    n = den = 0
    for i in range(min(len(window), len(template))):
        if i in vol:
            continue
        den += 1
        if window[i] == template[i]:
            n += 1
    return (n / den) if den else 0.0


def _in_ranges(off: int, ln: int, ranges) -> bool:
    return any(rs <= off and off + ln <= re_ for rs, re_ in _as_ranges(ranges))


def learn_enum_mgr_auth(data: bytes, ranges):
    """Relaxed-кандидаты hasValidAuth: cmp byte[.+8],0 + short-jcc + mov-тейл."""
    out = []
    for rs, re_ in _as_ranges(ranges):
        pos = data.find(b"\x80\x78\x08\x00", rs, re_)
        while pos != -1:
            win = data[pos:pos + 28]
            if len(win) >= 6 and 0x70 <= win[4] <= 0x7F:
                tail = win[5:26]
                i1 = tail.find(b"\x48\x8b")
                if i1 != -1 and len(tail) > i1 + 4 and tail[i1 + 3] == 0x24:
                    rest = tail[i1 + 5:]
                    i2 = rest.find(b"\x48\x89")
                    # ModRM mod=01 rm=000 ([reg+disp8]), reg любое: (b & 0xC7) == 0x40
                    if i2 != -1 and len(rest) > i2 + 2 and (rest[i2 + 2] & 0xC7) == 0x40:
                        out.append(pos)
            pos = data.find(b"\x80\x78\x08\x00", pos + 1, re_)
    return out


def _enum_auth_patched_loose(data: bytes, ranges):
    """Кандидаты уже пропатченного AUTH (префикс фикса) с loose-хвостом learn."""
    out = []
    for rs, re_ in _as_ranges(ranges):
        pos = data.find(b"\xc6\x40\x08\x01\x90\x90", rs, re_)
        while pos != -1:
            win = data[pos:pos + 32]
            tail = win[6:27]
            i1 = tail.find(b"\x48\x8b")
            if i1 != -1 and len(tail) > i1 + 4 and tail[i1 + 3] == 0x24:
                rest = tail[i1 + 5:]
                i2 = rest.find(b"\x48\x89")
                if i2 != -1 and len(rest) > i2 + 2 and (rest[i2 + 2] & 0xC7) == 0x40:
                    out.append(pos)
            pos = data.find(b"\xc6\x40\x08\x01\x90\x90", pos + 1, re_)
    return out


def learn_enum_mgr_elig(data: bytes, ranges):
    """Relaxed-кандидаты eligibility: test rax,rax ... mov r10-стек ... test r10,r10."""
    out = []
    for rs, re_ in _as_ranges(ranges):
        pos = data.find(b"\x48\x85\xc0", rs, re_)
        while pos != -1:
            win = data[pos:pos + 64]
            for k in range(0, 48):
                if (win[k:k + 4] == b"\x4c\x8b\x94\x24" and len(win) > k + 7
                        and win[k + 5:k + 8] == b"\x00\x00\x00"
                        and b"\x4d\x85\xd2" in win[k:k + 32]):
                    out.append(pos)
                    break
            pos = data.find(b"\x48\x85\xc0", pos + 1, re_)
    return out


def learn_enum_cli_x64(data: bytes, ranges):
    out = []
    for rs, re_ in _as_ranges(ranges):
        pos = data.find(b"\x48\x85\xc0", rs, re_)
        while pos != -1:
            win = data[pos:pos + 24]
            if (len(win) >= 19 and win[3] == 0x0F and win[4] in (0x84, 0x85)
                    and win[9:13] == b"\x80\x78\x08\x00"
                    and len(win) > 14 and win[13] == 0x0F and win[14] in (0x84, 0x85)):
                out.append(pos)
            pos = data.find(b"\x48\x85\xc0", pos + 1, re_)
    return out


def learn_rank(data: bytes, cands, template: bytes, volatile, ctx=64):
    scored = []
    for c in cands:
        win = data[c:c + len(template)]
        if len(win) < len(template):
            continue
        scored.append((_score_window(win, template, volatile), c))
    scored.sort(reverse=True)
    return scored


def _ctx_hex(data: bytes, off: int, ln=43) -> str:
    return data[off:off + ln].hex(" ")


def cmd_learn(sel: str, explicit: str | None, apply: bool, auto: bool):
    import json
    targets: dict[str, Path] = {}
    if explicit:
        targets = {_detect_kind(Path(explicit)): Path(explicit)}
    else:
        t = find_all_targets()
        want = ("manager", "cli", "ide") if sel == "all" else (sel,)
        for k in want:
            p = t.get(k)
            if p is not None:
                targets[k] = p
    if not targets:
        print("[!] цели не найдены (попробуй --path PATH)")
        return 2
    stored = _load_local_templates()
    rc = 0
    for kind, path in targets.items():
        print(f"[*] learn {kind}: {path}")
        if kind == "ide":
            # Используем тот же байтовый regex, что и реальный патчер
            raw, err = _ide_bytes_for_ex(path)
            if raw is None:
                print(f"    read-error: {err}")
                rc = 1
                continue
            # IDE_STOCK_BRE — это байтовый паттерн: resetIsTierGCPTos()[ws][,;][ws](this|X.y...).isGoogleInternal
            matches = list(IDE_STOCK_BRE.finditer(raw))
            if not matches:
                print("    гейт не найден (pattern-not-found:ide-gate-missing)")
                print(f"    {_ide_gate_hint(path, raw)}")
                rc = 1
                continue
            print(f"    найдено гейтов: {len(matches)}")
            for i, m in enumerate(matches[:10]):
                ctx = raw[max(0, m.start() - 80):m.end() + 20].decode("utf-8", errors="replace").replace("\n", " ")
                print(f"    [{i}] @{m.start()}: ...{ctx[-100:]}")
            if len(matches) != 1:
                print("    [!] вхождений != 1 — авто-патч отказан, выбери вручную")
                rc = 1
                continue
            if apply or auto or _confirm("    применить замену этого вхождения на ',true'? [y/N] "):
                res = do_patch_ide(path)
                print(f"    -> {res}")
                if not patch_ok(res):
                    rc = 1
            continue
        # бинарные цели
        try:
            data = path.read_bytes()
            ranges, arch = exec_info(path)
        except OSError as e:
            print(f"    read-error: {e}")
            rc = 1
            continue
        if kind == "manager":
            jobs = [("mgr_x64_auth", learn_enum_mgr_auth),
                    ("mgr_x64_elig", learn_enum_mgr_elig)]
        else:
            jobs = [("cli_x64", learn_enum_cli_x64)]
        for gname, enum in jobs:
            cands = enum(data, ranges)
            if gname == "mgr_x64_elig":
                # enum отдаёт якорь test rax,rax — отступаем к началу гейта
                # (6 байт в старой раскладке, 2 в сжатой 2.29)
                cands = [s for s in (elig_gate_start(data, c) for c in cands)
                         if s is not None and _in_ranges(s, len(ELIG_ORIG), ranges)]
            if gname == "mgr_x64_elig":
                # Свой шаблон под раскладку кандидата: локальный пак может быть
                # от старой сборки и даёт 0% на сжатой 2.29.
                ranked = []
                for c in cands:
                    lay = elig_layout("v2" if data[c:c + 2] == b"\x7f\x09" else "v1")
                    tmpl = bytes(b if b is not None else 0 for b in lay["orig"])
                    vol = {i for i, b in enumerate(lay["orig"]) if b is None}
                    vol |= set(range(lay["off1"], lay["off1"] + ELIG_LEN1))
                    vol |= {lay["off2"], lay["off2"] + 1}
                    ranked.append((_score_window(data[c:c + len(tmpl)], tmpl, vol), c))
                ranked.sort(reverse=True)
                src = "builtin-layout"
            else:
                template, volatile, src = _effective_template(gname)
                ranked = learn_rank(data, cands, template, volatile)
            print(f"    gate {gname} [{src}]: кандидатов {len(ranked)}")
            for score, off in ranked[:6]:
                print(f"      {score:5.1%} @{hex(off)}: {_ctx_hex(data, off, 43)}")
            if not ranked:
                print("    [!] пусто — сборка сильно уехала, нужен разбор вручную")
                rc = 1
                continue
            best, second = ranked[0][0], (ranked[1][0] if len(ranked) > 1 else 0.0)
            if best < 0.80 or (len(ranked) > 1 and best - second < 0.10):
                print("    [!] нет уверенного лидера (нужно >=80% и отрыв >=10%) — применяю только вручную")
                rc = 1
                continue
            off = ranked[0][1]
            print(f"    [ok] лидер @{hex(off)} ({best:.1%})")
            do_it = apply or auto or _confirm("    записать шаблон и пропатчить отсюда? [y/N] ")
            if not do_it:
                continue
            _store_learned(gname, data, off)
            if kind == "manager":
                print(f"    -> {do_unlock(path)} (шаблон версии сохранён в {_local_pack_path()})")
            else:
                print(f"    -> {do_patch_cli(path)} (шаблон версии сохранён)")
    return rc


def _confirm(prompt: str) -> bool:
    try:
        return input(prompt).strip().lower() in ("y", "yes", "д", "да")
    except (EOFError, KeyboardInterrupt):
        print()
        return False


def cmd_sigs(op: str, url: str | None, infile: str | None, outfile: str | None):
    import json
    import urllib.request
    if op == "export":
        out = {"format": SIGPACK_FORMAT, "gates": {}}
        for gname in ("mgr_x64_auth", "mgr_x64_elig", "cli_x64"):
            t, vol = _pack_template_for_gate(gname)
            if t:
                out["gates"][gname] = {"template": _hex_pack(t), "volatile": list(vol)}
        text = json.dumps(out, indent=1, sort_keys=True)
        if outfile:
            Path(outfile).write_text(text, encoding="utf-8")
            print(f"[+] записано: {outfile}")
        else:
            print(text)
        return 0
    if op == "import":
        if not infile:
            print("[!] нужен --file pack.json")
            return 2
        d = json.loads(Path(infile).read_text(encoding="utf-8"))
        if d.get("format") != SIGPACK_FORMAT or "gates" not in d:
            print("[!] плохой формат пака")
            return 2
        for gname, e in d["gates"].items():
            _hex_parse(e["template"])
        _save_local_templates(d["gates"])
        print(f"[+] активировано гейтов: {len(d['gates'])} -> {_local_pack_path()}")
        return 0
    if op == "update":
        if not url:
            print("[!] нужен --url https://.../signatures.json")
            return 2
        with urllib.request.urlopen(url, timeout=30) as r:
            d = json.loads(r.read().decode("utf-8"))
        if d.get("format") != SIGPACK_FORMAT or "gates" not in d:
            print("[!] плохой формат пака")
            return 2
        _save_local_templates(d["gates"])
        print(f"[+] обновлено гейтов: {len(d['gates'])}")
        cmd_status(None)
        return 0
    print("[!] sigs: export|import|update")
    return 2


# Покрытие фиксов по индексам шаблона (для скелетной проверки patched).
GATE_COVER = {
    "mgr_x64_auth": frozenset(range(0, 6)),
    "mgr_x64_elig": frozenset(list(range(9, 15)) + [41]),
    "cli_x64": frozenset(range(9, 13)),
}
TMPL_THRESH = 0.85
TMPL_MARGIN = 0.10
AUTH_FIX = b"\xc6\x40\x08\x01\x90\x90"


def _effective_template(gname: str):
    stored = _load_local_templates().get(gname)
    if stored:
        t, _ = _hex_parse(stored["template"])
        return t, tuple(stored.get("volatile", ())), "local"
    t, vol = _pack_template_for_gate(gname)
    return t, vol, "builtin"


def _resolve_by_template(data: bytes, ranges, gname: str, enum_fn):
    """Template-fallback: лучший relaxed-кандидат по скелету >= THRESH с отрывом."""
    tmpl, vol, src = _effective_template(gname)
    if not tmpl:
        return None
    cands = enum_fn(data, ranges)
    if gname == "mgr_x64_elig":
        cands = [s for s in (elig_gate_start(data, c) for c in cands)
                 if s is not None and _in_ranges(s, len(tmpl), ranges)]
    ranked = learn_rank(data, cands, tmpl, vol)
    if not ranked:
        return None
    best, second = ranked[0][0], (ranked[1][0] if len(ranked) > 1 else 0.0)
    if best >= TMPL_THRESH and (len(ranked) == 1 or best - second >= TMPL_MARGIN):
        return ranked[0][1], f"template-{src}"
    return None


def _skeleton_ok(data: bytes, off: int, tmpl: bytes, vol, cover) -> bool:
    skip = set(vol) | set(cover)
    n = den = 0
    for i in range(len(tmpl)):
        if i in skip or off + i >= len(data):
            continue
        den += 1
        if data[off + i] == tmpl[i]:
            n += 1
    return den > 0 and (n / den) >= TMPL_THRESH


def _state_at_template(data: bytes, off: int, gname: str) -> str:
    """Состояние гейта в позиции template-кандидата: сначала фиксы, потом скелет."""
    if gname == "mgr_x64_auth":
        if data[off:off + 6] == AUTH_FIX:
            return "patched"
    elif gname == "mgr_x64_elig":
        layout = elig_layout("v2" if data[off:off + 2] == b"\x7f\x09" else "v1")
        off1, off2 = layout["off1"], layout["off2"]
        if data[off + off1:off + off1 + ELIG_LEN1] == ELIG_FIX1 \
                and data[off + off2] == ELIG_FIX2:
            return "patched"
    tmpl, vol, _ = _effective_template(gname)
    if _skeleton_ok(data, off, tmpl, vol, GATE_COVER[gname]):
        return "unpatched"
    return "unknown"


def resolve_manager_gates(data: bytes, ranges, arch):
    """{gate: (state, off, via)}. strict в приоритете, дальше local/builtin-template."""
    out = {}
    if arch in (None, "x64"):
        try:
            st, off = MGR_X64_AUTH.state(data, ranges)
            out["auth"] = (st, off, "strict")
        except SigAmbiguous as e:
            out["auth"] = (f"ambiguous:{e}", None, "strict")
        except SigError:
            try:
                st, off = MGR_X64_AUTH_V2.state(data, ranges)
                out["auth"] = (st, off, "strict-v2")
            except SigAmbiguous as e:
                out["auth"] = (f"ambiguous:{e}", None, "strict-v2")
            except SigError:
                r = _resolve_by_template(data, ranges, "mgr_x64_auth", learn_enum_mgr_auth)
                if r:
                    off, via = r
                    out["auth"] = (_state_at_template(data, off, "mgr_x64_auth"), off, via)
                else:
                    # Loose-fallback (как короткий префикс у agpatch): хвост кадра
                    # неизвестен ни v1, ни v2 — берём кандидата learn, только если он один.
                    cands = learn_enum_mgr_auth(data, ranges)
                    if len(cands) == 1:
                        out["auth"] = ("unpatched", cands[0], "loose")
                    else:
                        pcands = _enum_auth_patched_loose(data, ranges)
                        if len(pcands) == 1:
                            out["auth"] = ("patched", pcands[0], "loose")
        try:
            st, off, layout = ELIG_GATE.state(data, ranges)
            out["elig"] = (st, off, "strict-" + layout)
        except SigAmbiguous as e:
            out["elig"] = (f"ambiguous:{e}", None, "strict")
        except SigError:
            r = _resolve_by_template(data, ranges, "mgr_x64_elig", learn_enum_mgr_elig)
            if r:
                off, via = r
                out["elig"] = (_state_at_template(data, off, "mgr_x64_elig"), off, via)
    if "auth" not in out and arch in (None, "arm64"):
        try:
            st, off = MGR_ARM64.state(data, ranges)
            out["auth"] = (st, off, "strict-arm64")
        except (SigError, SigAmbiguous):
            pass
    return out


def _store_learned(gname: str, data: bytes, off: int) -> Path:
    """Сохраняет фактические байты одобренного гейта + расширенный volatile."""
    if gname == "mgr_x64_elig":
        lay = elig_layout("v2" if data[off:off + 2] == b"\x7f\x09" else "v1")
        base = bytes(b if b is not None else 0 for b in lay["orig"])
        base_vol = {i for i, b in enumerate(lay["orig"]) if b is None}
        base_vol |= set(range(lay["off1"], lay["off1"] + ELIG_LEN1))
        base_vol |= {lay["off2"], lay["off2"] + 1}
    else:
        base, base_vol = _pack_template_for_gate(gname)
    win = data[off:off + len(base)]
    extra = {i for i in range(len(base))
             if i not in base_vol and i < len(win) and win[i] != base[i]}
    stored = _load_local_templates()
    stored[gname] = {"template": _hex_pack(win), "volatile": sorted(set(base_vol) | extra),
                     "at": hex(off), "sha8": hashlib.sha256(data).hexdigest()[:8]}
    return _save_local_templates(stored)


def _fixes_for(gname: str, via: str | None = None):
    if gname == "mgr_x64_auth":
        return MGR_X64_AUTH.fixes
    if gname == "mgr_x64_elig":
        layout = elig_layout((via or "v1").rsplit("-", 1)[-1])
        return [(layout["off1"], ELIG_FIX1), (layout["off2"], bytes([ELIG_FIX2]))]
    raise KeyError(gname)


# ------------------------------------------------- exec sections ---

def _read_exact(f, offset, size):
    f.seek(offset)
    data = f.read(size)
    if len(data) != size:
        raise ValueError("truncated executable header")
    return data


def _norm_ranges(ranges, fsize):
    clean = []
    for s, e in ranges:
        s, e = max(0, s), min(fsize, e)
        if s < e:
            clean.append((s, e))
    out = []
    for s, e in sorted(clean):
        if out and s <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return tuple(out)


def _arch_name(machine: int):
    return {0x8664: "x64", 0xAA64: "arm64", 0x3E: "x64", 0xB7: "arm64",
            0x01000007: "x64", 0x0100000C: "arm64"}.get(machine)


def _pe_info(f, fsize):
    pe = struct.unpack("<I", _read_exact(f, 0x3C, 4))[0]
    if _read_exact(f, pe, 4) != b"PE\0\0":
        raise ValueError("invalid PE signature")
    coff = _read_exact(f, pe + 4, 20)
    arch = _arch_name(struct.unpack_from("<H", coff, 0)[0])
    nsec = struct.unpack_from("<H", coff, 2)[0]
    optsz = struct.unpack_from("<H", coff, 16)[0]
    stab = pe + 24 + optsz
    ranges = []
    for i in range(nsec):
        sec = _read_exact(f, stab + i * 40, 40)
        rsz, roff = struct.unpack_from("<II", sec, 16)
        ch = struct.unpack_from("<I", sec, 36)[0]
        if ch & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            ranges.append((roff, roff + rsz))
    return _norm_ranges(ranges, fsize), arch


def _elf_info(f, fsize):
    ident = _read_exact(f, 0, 16)
    cls, order = ident[4], ident[5]
    endian = "<" if order == 1 else ">" if order == 2 else None
    if endian is None:
        raise ValueError("unknown ELF byte order")
    machine = struct.unpack(endian + "H", _read_exact(f, 18, 2))[0]
    if cls == 2:
        hdr = _read_exact(f, 0, 64)
        phoff = struct.unpack_from(endian + "Q", hdr, 32)[0]
        phesz, phnum = struct.unpack_from(endian + "HH", hdr, 54)
        lay = (0, 4, 8, 32, "I", "I", "Q", "Q")
    elif cls == 1:
        hdr = _read_exact(f, 0, 52)
        phoff = struct.unpack_from(endian + "I", hdr, 28)[0]
        phesz, phnum = struct.unpack_from(endian + "HH", hdr, 42)
        lay = (0, 24, 4, 16, "I", "I", "I", "I")
    else:
        raise ValueError("unknown ELF class")
    to, fo, oo, so, tf, ff, of, sf = lay
    ranges = []
    for i in range(phnum):
        e = _read_exact(f, phoff + i * phesz, phesz)
        t = struct.unpack_from(endian + tf, e, to)[0]
        fl = struct.unpack_from(endian + ff, e, fo)[0]
        off = struct.unpack_from(endian + of, e, oo)[0]
        sz = struct.unpack_from(endian + sf, e, so)[0]
        if t == 1 and fl & 1:  # PT_LOAD + X
            ranges.append((off, off + sz))
    return _norm_ranges(ranges, fsize), _arch_name(machine)


def _macho_slice_info(f, fsize, base, slice_size):
    magic = _read_exact(f, base, 4)
    if magic == b"\xcf\xfa\xed\xfe":
        endian = "<"
    elif magic == b"\xfe\xed\xfa\xcf":
        endian = ">"
    else:
        raise ValueError("unsupported Mach-O slice")
    header = _read_exact(f, base, 32)
    arch = _arch_name(struct.unpack_from(endian + "I", header, 4)[0])
    ncmds = struct.unpack_from(endian + "I", header, 16)[0]
    pos, ranges = base + 32, []
    for _ in range(ncmds):
        cmd, cmdsz = struct.unpack(endian + "II", _read_exact(f, pos, 8))
        if cmdsz < 8 or pos + cmdsz > base + slice_size:
            raise ValueError("invalid Mach-O load command")
        if cmd == 0x19:  # LC_SEGMENT_64
            seg = _read_exact(f, pos, cmdsz)
            nsec = struct.unpack_from(endian + "I", seg, 64)[0]
            if 72 + nsec * 80 > cmdsz:
                raise ValueError("invalid Mach-O section table")
            sp = 72
            for _ in range(nsec):
                sec = seg[sp:sp + 80]
                sname = sec[:16].split(b"\0", 1)[0]
                gname = sec[16:32].split(b"\0", 1)[0]
                size = struct.unpack_from(endian + "Q", sec, 40)[0]
                off = struct.unpack_from(endian + "I", sec, 48)[0]
                flags = struct.unpack_from(endian + "I", sec, 64)[0]
                is_code = ((gname, sname) == (b"__TEXT", b"__text")
                           or flags & (0x80000000 | 0x00000400))
                if is_code:
                    ranges.append((base + off, base + off + size))
                sp += 80
        pos += cmdsz
    return _norm_ranges(ranges, fsize), arch


def _macho_executable_info(f, fsize):
    magic = _read_exact(f, 0, 4)
    if magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"):
        return _macho_slice_info(f, fsize, 0, fsize)
    fat = {b"\xca\xfe\xba\xbe": (">", False), b"\xbe\xba\xfe\xca": ("<", False),
           b"\xca\xfe\xba\xbf": (">", True), b"\xbf\xba\xfe\xca": ("<", True)}.get(magic)
    if not fat:
        raise ValueError("unsupported Mach-O header")
    endian, is64 = fat
    count = struct.unpack(endian + "I", _read_exact(f, 4, 4))[0]
    esz = 32 if is64 else 20
    ranges, arches = [], []
    for i in range(count):
        e = _read_exact(f, 8 + i * esz, esz)
        if is64:
            off, sz = struct.unpack_from(endian + "QQ", e, 8)
        else:
            off, sz = struct.unpack_from(endian + "II", e, 8)
        sr, sa = _macho_slice_info(f, fsize, off, sz)
        ranges += sr
        arches.append(sa)
    arch = arches[0] if arches and arches[0] and all(a == arches[0] for a in arches) else None
    return _norm_ranges(ranges, fsize), arch


def exec_info(path: Path):
    """(ranges, arch) кодовых секций PE/ELF/Mach-O. При неудаче — весь файл, arch None."""
    try:
        with path.open("rb") as f:
            fsize = os.fstat(f.fileno()).st_size
            magic = _read_exact(f, 0, min(4, fsize))
            if magic[:2] == b"MZ":
                return _pe_info(f, fsize)
            if magic == b"\x7fELF":
                return _elf_info(f, fsize)
            if magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                         b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                         b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"):
                return _macho_executable_info(f, fsize)
    except (OSError, ValueError, struct.error):
        pass
    try:
        return ((0, path.stat().st_size), None)
    except OSError:
        return ((0, 0), None)


# --------------------------------------------------- discovery ---

def _is_junk_name(p: Path) -> bool:
    """Бэкапы и темпы патчей не считаются целями ни под каким именем."""
    n = p.name.lower()
    return (n.endswith((".agybak", ".agybak.prev", ".ag_backup", ".agtmp",
                        ".asar.bak"))
            or ".agtmp." in n)


def _dedup(paths):
    seen, out = set(), []
    for p in paths:
        if not p or not p.exists() or _is_junk_name(p):
            continue
        try:
            k = os.path.normcase(str(p.resolve()))
        except OSError:
            k = str(p)
        if k not in seen:
            seen.add(k)
            out.append(p)
    out.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)
    return out


def _win_roots():
    out = []
    for v in ("LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "ProgramData", "APPDATA"):
        p = os.environ.get(v)
        if not p:
            continue
        out.append(Path(p))
        if (Path(p) / "Programs").is_dir():
            out.append(Path(p) / "Programs")
    up = os.environ.get("USERPROFILE", "")
    if up:
        out.append(Path(up) / "scoop" / "apps")
    sc = os.environ.get("SCOOP", "")
    if sc:
        out.append(Path(sc) / "apps")
    if sys.platform.startswith("win"):
        try:
            import winreg
            for hive, sub in (
                (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            ):
                try:
                    with winreg.OpenKey(hive, sub) as key:
                        n = winreg.QueryInfoKey(key)[0]
                        for i in range(n):
                            try:
                                with winreg.OpenKey(key, winreg.EnumKey(key, i)) as s:
                                    try:
                                        disp, _ = winreg.QueryValueEx(s, "DisplayName")
                                    except OSError:
                                        continue
                                    if disp and "antigravity" in str(disp).lower():
                                        try:
                                            loc, _ = winreg.QueryValueEx(s, "InstallLocation")
                                            if loc:
                                                out.append(Path(loc))
                                        except OSError:
                                            pass
                            except OSError:
                                pass
                except OSError:
                    pass
        except ImportError:
            pass
    return [p for p in out if p.is_dir()]


def _ls_glob_patterns(root: Path, os_name: str) -> list[str]:
    """Glob-паттерны language_server* для одного корня. Звёздочный хвост
    ловит платформенные суффиксы (language_server_windows_x64.exe и т.п.),
    которые меняются между сборками, — решает всё равно сигнатурный скан."""
    import glob as _g
    rel_bin = Path("resources") / "bin"
    ext_bin = Path("resources") / "app" / "extensions" / "antigravity" / "bin"
    pats = []
    if os_name == "nt":
        for rel in (rel_bin, ext_bin):
            pats.append(str(root / "*ntigravity*" / rel / "language_server*"))
            pats.append(str(root / "*ntigravity*" / "*" / rel / "language_server*"))
    elif os_name == "darwin":
        # Корень бандла уже указывает на Contents/Resources — вложенный
        # resources/ внутри него лишний. Раньше здесь клеились
        # Contents/Resources + resources/bin, то есть искался путь
        # Contents/Resources/resources/bin/..., которого не бывает: все
        # четыре паттерна молча не находили ничего, и language_server из
        # расширения IDE (Contents/Resources/app/extensions/antigravity/bin)
        # на macOS не патчился никогда.
        for res in ("Resources", "resources"):
            base = root / "*ntigravity*.app" / "Contents" / res
            pats.append(str(base / "bin" / "language_server*"))
            pats.append(str(base / "app" / "extensions" / "antigravity" / "bin" / "language_server*"))
    else:
        for rel in (rel_bin, ext_bin):
            pats.append(str(root / "*ntigravity*" / rel / "language_server*"))
    return pats


def find_manager_bins() -> list[Path]:
    rel = Path("resources") / "bin" / ("language_server.exe" if os.name == "nt" else "language_server")
    cands: list[Path] = []
    w = shutil.which("language_server")
    if w:
        cands.append(Path(w))
    if os.name == "nt":
        for root in _win_roots():
            cands += [Path(p) for p in __import__("glob").glob(str(root / "*ntigravity*" / rel))]
            cands += [Path(p) for p in __import__("glob").glob(str(root / "*ntigravity*" / "*" / rel))]
            d = root / rel
            if d.is_file():
                cands.append(d)
        for root in _win_roots():
            for pat in _ls_glob_patterns(root, "nt"):
                cands += [Path(p) for p in __import__("glob").glob(pat)]
    else:
        home = Path.home()
        roots = [Path("/opt"), Path("/usr/share"), Path("/usr/lib"),
                 Path("/usr/local/share"), home / ".local" / "share"]
        if sys.platform == "darwin":
            roots += [Path("/Applications"), home / "Applications"]
            mac_rel = Path("Contents") / "Resources" / "bin" / "language_server"
            mac_rel2 = Path("Contents") / "resources" / "bin" / "language_server"
            for root in roots:
                if not root.is_dir():
                    continue
                cands += [Path(p) for p in __import__("glob").glob(str(root / "*ntigravity*.app" / mac_rel))]
                cands += [Path(p) for p in __import__("glob").glob(str(root / "*ntigravity*.app" / mac_rel2))]
                for pat in _ls_glob_patterns(root, "darwin"):
                    cands += [Path(p) for p in __import__("glob").glob(pat)]
        for root in roots:
            if not root.is_dir():
                continue
            cands += [Path(p) for p in __import__("glob").glob(str(root / "*ntigravity*" / rel))]
            for pat in _ls_glob_patterns(root, "posix"):
                cands += [Path(p) for p in __import__("glob").glob(pat)]
    return _dedup(cands)


def find_cli_bins() -> list[Path]:
    name = "agy.exe" if os.name == "nt" else "agy"
    cands: list[Path] = []
    w = shutil.which("agy")
    if w:
        cands.append(Path(w))
    # IDE 2.6.0 не несёт language_server: расширение agy скачивает бэкенд
    # в ~/.gemini/bin при первом старте — этот файл тоже цель (confeden).
    gem = Path.home() / ".gemini" / "bin"
    for nm in ("agy.exe", "agy"):
        p = gem / nm
        if p.is_file():
            cands.append(p)
    if os.name == "nt":
        for root in _win_roots():
            import glob as _g
            cands += [Path(p) for p in _g.glob(str(root / "agy" / "bin" / "agy.exe"))]
            cands += [Path(p) for p in _g.glob(str(root / "agy" / "*" / "bin" / "agy.exe"))]
            cands += [Path(p) for p in _g.glob(str(root / "agy*" / "agy.exe"))]
    else:
        home = Path.home()
        # Apple Silicon: Homebrew живёт в /opt/homebrew, а не /usr/local.
        # Без него CLI (agy), поставленный через brew, не находился и
        # оставался незапатченным.
        for d in (home / ".local" / "bin", home / "bin",
                  Path("/usr/local/bin"), Path("/opt/homebrew/bin"),
                  Path("/usr/bin"), Path("/opt/antigravity/bin")):
            if (d / "agy").is_file():
                cands.append(d / "agy")
        loc = Path.cwd() / "agy"
        if loc.is_file():
            cands.append(loc)
    return _dedup(cands)


def find_ide_mains() -> list[Path]:
    rel = (Path("resources") / "app" / "out" / "main.js" if os.name == "nt"
           else Path("Contents") / "Resources" / "app" / "out" / "main.js"
           if sys.platform == "darwin"
           else Path("resources") / "app" / "out" / "main.js")
    desktop_rel = (Path("resources") / "app" / "dist" / "main.js" if os.name != "darwin"
                   else Path("Contents") / "Resources" / "app" / "dist" / "main.js")
    asar_rel = Path("resources") / "app.asar" if os.name != "darwin" \
        else Path("Contents") / "Resources" / "app.asar"
    cands: list[Path] = []
    if os.name == "nt":
        for root in _win_roots():
            import glob as _g
            cands += [Path(p) for p in _g.glob(str(root / "*ntigravity*" / rel))]
            cands += [Path(p) for p in _g.glob(str(root / "*ntigravity*" / "*" / rel))]
            cands += [Path(p) for p in _g.glob(str(root / "*ntigravity*" / desktop_rel))]
            cands += [Path(p) for p in _g.glob(str(root / "*ntigravity*" / "*" / desktop_rel))]
            cands += [Path(p) for p in _g.glob(str(root / "*ntigravity*" / asar_rel))]
            cands += [Path(p) for p in _g.glob(str(root / "*ntigravity*" / "*" / asar_rel))]
    else:
        home = Path.home()
        roots = [Path("/opt"), Path("/usr/share"), Path("/usr/lib"), home / ".local" / "share"]
        if sys.platform == "darwin":
            roots += [Path("/Applications"), home / "Applications"]
        for root in roots:
            if not root.is_dir():
                continue
            import glob as _g
            cands += [Path(p) for p in _g.glob(str(root / "*ntigravity*" / rel))]
            cands += [Path(p) for p in _g.glob(str(root / "*ntigravity*" / desktop_rel))]
            cands += [Path(p) for p in _g.glob(str(root / "*ntigravity*" / asar_rel))]
            if sys.platform == "darwin":
                cands += [Path(p) for p in _g.glob(
                    str(root / "*ntigravity*.app" / "Contents" / "Resources" / "app" / "out" / "main.js"))]
                cands += [Path(p) for p in _g.glob(
                    str(root / "*ntigravity*.app" / "Contents" / "resources" / "app" / "out" / "main.js"))]
                cands += [Path(p) for p in _g.glob(
                    str(root / "*ntigravity*.app" / "Contents" / "Resources" / "app.asar"))]
                cands += [Path(p) for p in _g.glob(
                    str(root / "*ntigravity*.app" / "Contents" / "resources" / "app.asar"))]
    # приоритет: распакованный main.js проще патчить, asar — крайний случай
    out = _dedup(cands)

    def _rank(p: Path) -> int:
        if p.suffix == ".asar":
            return 2
        if p.parent.name == "dist":
            return 1
        return 0

    return sorted(out, key=_rank)


def find_all_targets():
    mgr = find_manager_bins()
    cli = find_cli_bins()
    ide = find_ide_mains()
    return {
        "manager": mgr[0] if mgr else None,
        "cli": cli[0] if cli else None,
        "ide": ide[0] if ide else None,
        # алиас из v1
        "app": mgr[0] if mgr else None,
    }


# ----------------------------------------------------- scan ---

def scan_manager(path: Path):
    """Статус менеджера по байтовым гейтам + rename: patched|unpatched|partial-*|unknown.
    rename в состоянии patched засчитывается как самостоятельный механизм: если
    байтовые гейты в сборке не нашлись, а rename на месте — сборка разблокирована."""
    try:
        data = path.read_bytes()
    except OSError:
        return ("not-found", {}, {})
    try:
        ranges, arch = exec_info(path)
    except (OSError, ValueError):
        return ("unknown", {}, {})
    if not ranges or ranges == ((0, 0),):
        return ("unknown", {}, {})
    resolved = resolve_manager_gates(data, ranges, arch)
    results = {k: (v[0], v[1]) for k, v in resolved.items()}
    rst, _n = rename_state(data)
    if rst != "unknown":
        results["rename"] = (rst, None)
    lst, _ln = license_rename_state(data)
    if lst != "unknown":
        results["license-rename"] = (lst, None)
    if not results:
        return ("unknown", {}, {})
    states = {v[0] for v in results.values()}
    if states == {"patched"}:
        return ("patched", results, {})
    if states == {"unpatched"}:
        return ("unpatched", results, {})
    if "patched" in states or "unpatched" in states:
        return ("partial-" + "+".join(f"{k}={v[0]}" for k, v in sorted(results.items())),
                results, {})
    return ("unknown", {}, {})


def scan_cli(path: Path):
    try:
        data = path.read_bytes()
    except OSError:
        return ("not-found", {}, {})
    try:
        ranges, arch = exec_info(path)
    except (OSError, ValueError):
        return ("unknown", {}, {})
    cands = [CLI_X64_V2, CLI_X64_V1, CLI_ARM64] if arch in (None, "x64") else [CLI_ARM64]
    if arch == "arm64":
        cands = [CLI_ARM64]
    results = {}
    for g in cands:
        if g.arch is not None and arch is not None and g.arch != arch:
            continue
        try:
            st, off = g.state(data, ranges)
            results["cli"] = (st, off)
            break
        except (SigError, SigAmbiguous):
            continue
    rst, _n = rename_state(data)
    if rst != "unknown":
        results["rename"] = (rst, None)
    if not results:
        return ("unknown", {}, {})
    states = {v[0] for v in results.values()}
    if states == {"patched"}:
        return ("patched", results, {})
    if states == {"unpatched"}:
        return ("unpatched", results, {})
    if "patched" in states or "unpatched" in states:
        return ("partial-" + "+".join(f"{k}={v[0]}" for k, v in sorted(results.items())),
                results, {})
    return ("unknown", {}, {})


def _ide_bytes_for_ex(path: Path) -> tuple[bytes | None, str | None]:
    """(байты, error) для IDE/desktop-цели. error: locked|entry-missing|read-error:*.

    Читаем сырые байты: переводы строк (CRLF в IDE 2.34) должны дожить
    до патча без изменений — патч меняет только гейт, а не весь файл.
    """
    if path.suffix == ".asar":
        last = "entry-missing"
        for rel in ("dist/main.js", "out/main.js"):
            raw, err = asar_read_entry_ex(path, rel)
            if raw is not None:
                return raw, None
            if err == "locked":
                return None, "locked"
            if err:
                last = err
        return None, last
    try:
        return path.read_bytes(), None
    except OSError as e:
        return None, f"read-error: {e}"


def _ide_text_for_ex(path: Path) -> tuple[str | None, str | None]:
    """(текст, error) для IDE/desktop-цели (только для чтения/логирования)."""
    raw, err = _ide_bytes_for_ex(path)
    if raw is None:
        return None, err
    return raw.decode("utf-8", errors="replace"), None


def _ide_text_for(path: Path) -> str | None:
    """Текст main.js для IDE/desktop-цели: с диска или прямо из app.asar."""
    return _ide_text_for_ex(path)[0]


def _newline_kind(raw: bytes) -> str:
    """Какие переводы строк в файле — для диагностики CRLF-сборок."""
    crlf = raw.count(b"\r\n")
    lf = raw.count(b"\n") - crlf
    cr = raw.count(b"\r") - crlf
    if crlf and not lf and not cr:
        return f"CRLF ({crlf})"
    if lf and not crlf and not cr:
        return f"LF ({lf})"
    if cr and not crlf and not lf:
        return f"CR ({cr})"
    return f"mixed: CRLF={crlf} LF={lf} CR={cr}"


def _ide_version(path: Path) -> tuple[tuple[int, ...] | None, str | None]:
    """Версия IDE из <resources>/app/package.json (или product.json).

    Нужна только для диагностики: по номеру сборки отличаем 2.34+,
    где auth ушёл в language_server и JS-патч main.js не требуется.
    """
    import json
    for base in list(path.parents)[:6]:
        for name in ("package.json", "product.json"):
            meta = base / name
            if not meta.is_file():
                continue
            try:
                obj = json.loads(meta.read_text(encoding="utf-8", errors="replace"))
            except (OSError, ValueError):
                continue
            v = obj.get("version")
            if isinstance(v, str):
                nums = tuple(int(x) for x in re.findall(r"\d+", v)[:3])
                return (nums or None), v
    # Desktop держит версию в PE-ресурсах exe (package.json внутри asar).
    for base in list(path.parents)[:6]:
        for exe in (base / "Antigravity.exe",
                    base / "resources" / "bin" / "language_server.exe"):
            v = _pe_product_version(exe)
            if v:
                return v[:3], ".".join(str(x) for x in v[:3])
    return None, None


def _ide_gate_hint(path: Path, raw: bytes) -> str:
    """Человекочитаемая подсказка вместо голого ide-gate-missing."""
    sites = len(list(re.finditer(rb"\.isGoogleInternal", raw)))
    modular = (b"./languageServer" in raw and b"./ipcHandlers" in raw)
    nums, ver = _ide_version(path)
    bits = [f"переводы строк: {_newline_kind(raw)}",
            f".isGoogleInternal: {sites}"]
    if modular:
        bits.append("модульный шелл (languageServer/ipcHandlers)")
    if nums and nums >= (2, 34):
        bits.append(f"сборка {ver or '.'.join(map(str, nums))}: "
                    "auth в language_server — JS-патч не нужен, "
                    "запусти unlock manager/cli")
    elif nums:
        bits.append(f"сборка {ver}: обнови патчер или запусти `learn ide`")
    else:
        bits.append("обнови патчер (старые версии не понимают CRLF в main.js) "
                    "или запусти `learn ide`")
    return "; ".join(bits)


def _pe_product_version(path: Path):
    """ProductVersion из PE-ресурсов без открытия файла на запись (работает и у занятого exe)."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class VS_FIXEDFILEINFO(ctypes.Structure):
            _fields_ = [
                ("dwSignature", wintypes.DWORD),
                ("dwStrucVersion", wintypes.DWORD),
                ("dwFileVersionMS", wintypes.DWORD),
                ("dwFileVersionLS", wintypes.DWORD),
                ("dwProductVersionMS", wintypes.DWORD),
                ("dwProductVersionLS", wintypes.DWORD),
                ("dwFileFlagsMask", wintypes.DWORD),
                ("dwFileFlags", wintypes.DWORD),
                ("dwFileOS", wintypes.DWORD),
                ("dwFileType", wintypes.DWORD),
                ("dwFileSubtype", wintypes.DWORD),
                ("dwFileDateMS", wintypes.DWORD),
                ("dwFileDateLS", wintypes.DWORD),
            ]

        ver = ctypes.WinDLL("version")
        size = ver.GetFileVersionInfoSizeW(str(path), None)
        if not size:
            return None
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(str(path), 0, size, buf):
            return None
        ptr = ctypes.c_void_p()
        ln = wintypes.UINT()
        if not ver.VerQueryValueW(buf, "\\", ctypes.byref(ptr), ctypes.byref(ln)):
            return None
        info = ctypes.cast(ptr, ctypes.POINTER(VS_FIXEDFILEINFO)).contents
        return (info.dwProductVersionMS >> 16, info.dwProductVersionMS & 0xFFFF,
                info.dwProductVersionLS >> 16, info.dwProductVersionLS & 0xFFFF)
    except (OSError, AttributeError, ValueError):
        return None


def _desktop_is_new_arch(path: Path):
    """Desktop >= 2.4 по версии Antigravity.exe (когда main.js из app.asar не читается)."""
    for parent in list(path.parents)[:5]:
        for exe in (parent / "Antigravity.exe", parent / "resources" / "bin" / "language_server.exe"):
            v = _pe_product_version(exe)
            if v and v[:2] >= (2, 4):
                return True
    return False


def _is_desktop_target(path: Path) -> bool:
    """Desktop-шелл (dist/main.js, app.asar), а не IDE out/main.js.
    Проверку новой архитектуры применяем только здесь: у IDE main.js
    модульный каркас и без auth-кода — ложное «new-arch» недопустим."""
    return path.suffix == ".asar" or path.parent.name == "dist"


def scan_ide(path: Path):
    if not path.exists() and path.suffix != ".asar":
        return ("not-found", {}, {})
    raw, err = _ide_bytes_for_ex(path)
    if raw is None:
        if path.suffix == ".asar" and _desktop_is_new_arch(path):
            return ("new-arch", {"ide": ("new-arch", None)}, {})
        return ("not-found", {}, {})
    if _is_desktop_target(path) and is_new_desktop_architecture(
            raw.decode("utf-8", errors="replace")):
        return ("new-arch", {"ide": ("new-arch", None)}, {})
    o = list(IDE_STOCK_BRE.finditer(raw))
    p = list(IDE_PATCHED_BRE.finditer(raw))
    if o and p:
        return ("partial-stock+patched", {}, {})
    if o and not p:
        return ("unpatched", {"ide": ("unpatched", o[0].start())}, {})
    if p and not o:
        return ("patched", {"ide": ("patched", p[0].start())}, {})
    return ("unknown", {}, {})


def scan_file(path: Path):
    """Совместимость с v1: для language_server — scan_manager, иначе unknown."""
    if not path.exists():
        return ("not-found", [], [])
    n = path.name.lower()
    if "language_server" in n:
        st, res, _ = scan_manager(path)
        if st == "patched":
            return ("patched", [], [1])
        if st == "unpatched":
            return ("unpatched", [1], [])
        return (st, [], [])
    return ("unknown", [], [])


# -------------------------------------------------- patch ---

def sha8(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:8]


def backup_path_for(target: Path) -> Path:
    return target.with_name(target.name + ".agybak")


def _ensure_backup(target: Path) -> str | None:
    """Создаёт/обновляет .agybak. Возвращает None или текст ошибки."""
    bp = backup_path_for(target)
    try:
        if bp.exists():
            a = sha8(bp)
            b = sha8(target)
            if a == b:
                return None
            prev = target.with_name(target.name + ".agybak.prev")
            try:
                if prev.exists():
                    prev.unlink()
            except OSError:
                pass
            try:
                bp.rename(prev)
            except OSError:
                pass
            shutil.copy2(target, bp)
            return None
        shutil.copy2(target, bp)
        return None
    except OSError as e:
        import errno as _errno
        if sys.platform == "darwin" and getattr(e, "errno", None) in (_errno.EPERM, _errno.EACCES):
            if _mac_ensure_writable(target):
                try:
                    shutil.copy2(target, bp)
                    return None
                except OSError as e2:
                    print(f"    [macos] {_mac_sudo_hint(target)}")
                    return f"backup-error: {e2}"
            print(f"    [macos] {_mac_sudo_hint(target)}")
        return f"backup-error: {e}"


def _locked_win(path: Path) -> bool:
    """True, если файл занят другим процессом (только Windows; на POSIX замена атомарна)."""
    if not sys.platform.startswith("win"):
        return False
    try:
        with path.open("r+b"):
            return False
    except OSError:
        return True


def _mac_run(cmd: list[str]) -> tuple[int, str]:
    import subprocess
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=120)
        return r.returncode, ((r.stdout or "") + (r.stderr or ""))[-1000:]
    except (OSError, ValueError) as e:
        return 127, str(e)


def _mac_app_bundle(path: Path):
    """Ближайший *.app выше файла (или None)."""
    try:
        cur = path.resolve().parent
    except OSError:
        return None
    while True:
        if cur.name.endswith(".app") and (cur / "Contents").is_dir():
            return cur
        parent = cur.parent
        if parent == cur:
            return None
        cur = parent


def _mac_ensure_writable(path: Path) -> bool:
    """Снимает uchg-флаг (причина EPERM внутри .app). True если теперь пишется."""
    rc, _ = _mac_run(["chflags", "nouchg", str(path)])
    if rc != 0:
        return False
    try:
        with path.open("r+b"):
            return True
    except OSError:
        return False


def _mac_sudo_hint(path: Path) -> str:
    bundle = _mac_app_bundle(path) or path
    return (
        f"macOS blocked writing {path}.\n"
        f"    1. Close Antigravity completely.\n"
        f"    2. Try running with sudo: sudo agy-unlock-analog unlock all\n"
        f"    3. On macOS 13+ (Ventura/Sonoma/Sequoia): System Settings -> Privacy & Security -> "
        f"App Management -> enable Terminal, then retry.\n"
        f"    4. If flags are locked: sudo chflags -R nouchg {bundle}"
    )


def _mac_is_macho_data(data: bytes) -> bool:
    return len(data) >= 4 and data[:4] in (
        b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
        b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca"
    )


def _mac_resign_binary(path: Path) -> str | None:
    """Signs Mach-O path ad hoc, keeping identifier if present.
    Does NOT carry over hardened runtime or restricted entitlements,
    which cause AMFI on Apple Silicon to SIGKILL ad-hoc binaries."""
    rc, out = _mac_run(["codesign", "--force", "--sign", "-", "--preserve-metadata=identifier", str(path)])
    if rc == 0:
        return None
    rc2, out2 = _mac_run(["codesign", "--force", "--sign", "-", str(path)])
    if rc2 == 0:
        return None
    return f"codesign failed: {out2.strip() or out.strip()}"


def _mac_strip_quarantine(path: Path) -> None:
    """Takes the quarantine flag off path (best-effort)."""
    _mac_run(["xattr", "-dr", "com.apple.quarantine", str(path)])


def _write_atomic_posix(path: Path, data: bytes) -> str | None:
    """Atomic write via sibling temp file and rename.
    On macOS: Mach-O binaries are re-signed ad hoc and quarantine is stripped
    BEFORE rename, so target path always points to a valid executable and
    gets a fresh vnode."""
    import errno as _errno
    tmp = path.with_name(f"{path.name}.{os.getpid()}.agtmp")

    def _prepare_temp() -> str | None:
        try:
            with open(tmp, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            try:
                os.chmod(tmp, path.stat().st_mode & 0o7777)
            except OSError:
                pass
            if sys.platform == "darwin" and _mac_is_macho_data(data):
                err = _mac_resign_binary(tmp)
                if err:
                    return err
                _mac_strip_quarantine(tmp)
            return None
        except OSError as e:
            return f"write-error: {e}"

    err = _prepare_temp()
    if err:
        try:
            tmp.unlink()
        except OSError:
            pass
        return err

    try:
        os.replace(tmp, path)
        if sys.platform == "darwin":
            bundle = _mac_app_bundle(path)
            if bundle:
                _mac_strip_quarantine(bundle)
        return None
    except OSError as e:
        try:
            tmp.unlink()
        except OSError:
            pass
        if getattr(e, "errno", None) in (_errno.EPERM, _errno.EACCES):
            if sys.platform == "darwin":
                _mac_run(["chflags", "-R", "nouchg", str(path.parent)])
                if _mac_ensure_writable(path):
                    err2 = _prepare_temp()
                    if not err2:
                        try:
                            os.replace(tmp, path)
                            bundle = _mac_app_bundle(path)
                            if bundle:
                                _mac_strip_quarantine(bundle)
                            return None
                        except OSError as e3:
                            print(f"    [macos] {_mac_sudo_hint(path)}")
                            return f"write-error: {e3}"
                        finally:
                            try:
                                tmp.unlink()
                            except OSError:
                                pass
                print(f"    [macos] {_mac_sudo_hint(path)}")
        return f"write-error: {e}"


def _mac_write(path: Path, data: bytes):
    """Запись бинаря. None — ок, иначе текст ошибки.

    На POSIX — атомарно (temp + rename), см. _write_atomic_posix. На
    Windows запись по месту: переименование поверх запущенного exe
    запрещено, а занятость файла проверяется отдельно (_locked_win)."""
    if os.name != "nt":
        return _write_atomic_posix(path, data)
    try:
        path.write_bytes(data)
        return None
    except OSError as e:
        return f"write-error: {e}"


def _mac_is_macho(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            magic = f.read(4)
            return magic in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf",
                             b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",
                             b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca")
    except OSError:
        return False


def _mac_signature_ok(path: Path) -> bool:
    rc, _ = _mac_run(["codesign", "--verify", "--strict", str(path)])
    return rc == 0


def _mac_finalize(path: Path):
    """Переподпись после патча на macOS. None — ок, иначе текст ошибки.

    Переподписываем ТОЛЬКО сам изменённый бинарь (language_server / agy) ad-hoc
    с сохранением identifier (без hardened runtime и без entitlements, которые
    на Apple Silicon приводят к AMFI SIGKILL).

    Бандл Antigravity.app и вложенные Electron Framework НЕ трогаем:
    language_server запускается как отдельный дочерний процесс (spawn),
    а переподпись бандла ad-hoc ломает валидную подпись Google, Library
    Validation в Electron, Keychain и триггерит блокировку Gatekeeper."""
    if sys.platform != "darwin":
        return None
    if _mac_is_macho(path):
        err = _mac_resign_binary(path)
        if err:
            return f"sign-error: {err}"
        _mac_strip_quarantine(path)
    bundle = _mac_app_bundle(path)
    if bundle:
        _mac_strip_quarantine(bundle)
    return None


def _already_patched(path: Path) -> str:
    """Уже пропатчено. Подпись здесь НЕ трогаем: полная переподпись бандла —
      дорогая операция, и на фоне daemon-поллинга недопустимая; протухшую
      или несогласованную подпись чинит отдельная команда `sign`."""
    return "already-patched"


def patch_ok(res: str) -> bool:
    """Успех патча/проверки, но не «пропатчено, а подпись сломана»."""
    return (res.startswith(("patched", "already-patched", "new-arch"))
            and "sign-error" not in res)


def _apply_fixes(data: bytes, off: int, fixes) -> bytes:
    ba = bytearray(data)
    for delta, blob in fixes:
        ba[off + delta: off + delta + len(blob)] = blob
    return bytes(ba)


def _unlock_plans_after(target_path: Path, base: str) -> str:
    """Донакладывает plans-гейт 2.40 поверх успешного unlock.

    Сигнатура есть только в 2.40: её отсутствие — нормальный пропуск, не ошибка.
    Результат сохраняет префикс base, чтобы patch_ok() по-прежнему видел успех.
    """
    try:
        status, _off = _patch_plans_refusal(target_path)
    except OSError as e:
        return f"{base};plans-error:{e}"
    if status == "patched":
        return f"{base};plans"
    if status == "already":
        return f"{base};plans-already"
    if status == "ambiguous":
        return f"{base};plans-ambiguous"
    return base


def do_unlock(target_path: Path, if_needed: bool = False, plans: bool = True) -> str:
    st, res, _ = scan_manager(target_path)
    if st == "not-found":
        return "not-found"
    if st == "patched":
        base = _already_patched(target_path)
        return _unlock_plans_after(target_path, base) if plans else base
    if st.startswith(("ambiguous", "unknown")):
        return f"pattern-not-found:{st}"
    # partial или unpatched — патчим все unpatched-гейты
    if st not in ("unpatched",) and not st.startswith("partial"):
        return f"pattern-not-found:{st}"
    try:
        data = target_path.read_bytes()
        ranges, arch = exec_info(target_path)
    except OSError as e:
        return f"read-error: {e}"
    resolved = resolve_manager_gates(data, ranges, arch)
    # «каша» в байтовых гейтах (и orig, и patched / неизвестный скелет) —
    # отказываемся целиком, как и раньше; rename поверх такого не пишем
    bad = [k for k, v in resolved.items()
           if str(v[0]).startswith(("ambiguous", "unknown"))]
    if bad:
        return f"pattern-not-found:ambiguous:{'+'.join(bad)}"
    jobs = []
    arm_fixes = None
    if "auth" in resolved and resolved["auth"][0] == "unpatched":
        off = resolved["auth"][1]
        via = resolved["auth"][2]
        if "arm64" in str(via):
            arm_fixes = MGR_ARM64.fixes
            jobs.append((off, arm_fixes, "hasValidAuth (arm64)"))
        else:
            jobs += [(off, [(d, b)], f"hasValidAuth ({via})") for d, b in _fixes_for("mgr_x64_auth")]
    if "elig" in resolved and resolved["elig"][0] == "unpatched":
        off = resolved["elig"][1]
        jobs += [(off, [(d, b)], f"eligibility ({resolved['elig'][2]})")
                 for d, b in _fixes_for("mgr_x64_elig", resolved["elig"][2])]
    rename_needed = rename_state(data)[0] in ("unpatched", "partial")
    license_needed = license_rename_state(data)[0] in ("unpatched", "partial")
    if not jobs and not rename_needed and not license_needed:
        if if_needed:
            base = _already_patched(target_path)
            return _unlock_plans_after(target_path, base) if plans else base
        return "pattern-not-found:no-unpatched-gates"
    if _locked_win(target_path):
        return "locked: close Antigravity first (file is busy), then retry"
    err = _ensure_backup(target_path)
    if err:
        return err
    new = data
    for off, fixes, _d in jobs:
        for delta, blob in fixes:
            ba = bytearray(new)
            ba[off + delta: off + delta + len(blob)] = blob
            new = bytes(ba)
    if rename_needed:
        new, _cnt = _apply_rename(new)
    if license_needed:
        new, _cnt = _apply_license_rename(new)
    werr = _mac_write(target_path, new)
    if werr:
        return werr
    st2, _, _ = scan_manager(target_path)
    if st2 != "patched":
        return f"verify-failed:{st2}"
    serr = _mac_finalize(target_path)
    base = "patched" if not serr else f"patched:{serr}"
    return _unlock_plans_after(target_path, base) if plans else base


def do_patch_cli(target_path: Path) -> str:
    try:
        data = target_path.read_bytes()
        ranges, arch = exec_info(target_path)
    except OSError as e:
        return f"read-error: {e}"
    cands = [CLI_X64_V2, CLI_X64_V1, CLI_ARM64] if arch in (None, "x64") else [CLI_ARM64]
    if arch == "arm64":
        cands = [CLI_ARM64]
    chosen = None
    last = "no-gate-matched"
    for g in cands:
        if g.arch is not None and arch is not None and g.arch != arch:
            continue
        try:
            st, off = g.state(data, ranges)
        except (SigError, SigAmbiguous) as e:
            last = str(e)
            continue
        chosen = (g, st, off)
        break
    rename_needed = rename_state(data)[0] in ("unpatched", "partial")
    if chosen is None:
        if rename_needed:
            # rename-гейт самодостаточен (confeden): если байтовых гейтов в
            # этой сборке нет, переименование поля снимает блокировку одно.
            if _locked_win(target_path):
                return "locked: close Antigravity CLI first (file is busy), then retry"
            err = _ensure_backup(target_path)
            if err:
                return err
            new, _cnt = _apply_rename(data)
            werr = _mac_write(target_path, new)
            if werr:
                return werr
            if scan_cli(target_path)[0] != "patched":
                return "verify-failed"
            serr = _mac_finalize(target_path)
            return ("patched (rename)" if not serr
                    else f"patched (rename):{serr}")
        return f"pattern-not-found:{last}"
    g, st, off = chosen
    if st == "patched" and not rename_needed:
        return _already_patched(target_path)
    if _locked_win(target_path):
        return "locked: close Antigravity CLI first (file is busy), then retry"
    err = _ensure_backup(target_path)
    if err:
        return err
    new = _apply_fixes(data, off, g.fixes)
    if rename_needed:
        new, _cnt = _apply_rename(new)
    werr = _mac_write(target_path, new)
    if werr:
        return werr
    st2 = scan_cli(target_path)[0]
    if st2 != "patched":
        return f"verify-failed:{st2}"
    serr = _mac_finalize(target_path)
    return "patched" if not serr else f"patched:{serr}"


def _ide_cache_dirs():
    home = Path.home()
    if os.name == "nt":
        bases = [Path(os.path.expandvars(r"%USERPROFILE%\scoop\persist\antigravity-ide\data\user-data")),
                 Path(os.path.expandvars(r"%APPDATA%\Antigravity IDE"))]
    elif sys.platform == "darwin":
        bases = [home / "Library" / "Application Support" / "Antigravity IDE"]
    else:
        cfg = os.environ.get("XDG_CONFIG_HOME") or str(home / ".config")
        bases = [Path(cfg) / "Antigravity IDE"]
    out = []
    for b in bases:
        out += [b / "CachedData", b / "Code Cache" / "js"]
    return out


def do_patch_ide(target_path: Path) -> str:
    if target_path.suffix == ".asar":
        # Desktop в app.asar: читаем dist/main.js прямо из архива. Новая
        # архитектура — JS-патч не нужен, бинарь уже патчится отдельно.
        # Старая — распаковываем (Electron предпочтёт каталог) и патчим.
        raw, rerr = _ide_bytes_for_ex(target_path)
        if raw is None:
            if rerr == "locked":
                return "locked: close Antigravity first (app.asar is busy), then retry"
            if _desktop_is_new_arch(target_path):
                # Архив не прочитан (нет dist/main.js или он занят), но версия
                # >= 2.4: auth всё равно в language_server, JS-патч не нужен.
                return ("new-arch: auth в language_server — JS-патч не нужен, "
                        "запусти unlock manager/cli")
            if rerr and rerr not in ("entry-missing", "missing"):
                return f"read-error: {rerr}"
            return "pattern-not-found:asar-mainjs-missing"
        if is_new_desktop_architecture(raw.decode("utf-8", errors="replace")):
            return ("new-arch: auth в language_server — JS-патч не нужен, "
                    "запусти unlock manager/cli")
        app_dir = target_path.parent / "app"
        if app_dir.is_dir():
            for rel in ("out/main.js", "dist/main.js"):
                p = app_dir / rel
                if p.is_file():
                    return do_patch_ide(p)
        err = asar_extract(target_path, app_dir)
        if err:
            return err
        for rel in ("out/main.js", "dist/main.js"):
            p = app_dir / rel
            if p.is_file():
                return do_patch_ide(p)
        return "pattern-not-found:asar-extract-no-mainjs"
    raw, rerr = _ide_bytes_for_ex(target_path)
    if raw is None:
        return f"read-error: {rerr}"
    if _is_desktop_target(target_path) and is_new_desktop_architecture(
            raw.decode("utf-8", errors="replace")):
        return ("new-arch: auth в language_server — JS-патч не нужен, "
                "запусти unlock manager/cli")
    o = list(IDE_STOCK_BRE.finditer(raw))
    p = list(IDE_PATCHED_BRE.finditer(raw))
    if p and not o:
        return _already_patched(target_path)
    if not o:
        # CRLF сам по себе не проблема (байтовый regex понимает \r\n),
        # поэтому показываем, что именно не совпало, и версию сборки.
        return ("pattern-not-found:ide-gate-missing "
                f"({_ide_gate_hint(target_path, raw)})")
    if len(o) != 1:
        return f"pattern-not-found:ide-gate-count={len(o)}-refusing"
    if _locked_win(target_path):
        return "locked: close Antigravity IDE first (file is busy), then retry"
    err = _ensure_backup(target_path)
    if err:
        return err
    # Меняем только найденный гейт: остальные байты (включая CRLF и
    # строковые литералы) остаются нетронутыми.
    m = o[0]
    new = raw[:m.start()] + m.group(1) + b"true" + raw[m.end():]
    werr = _mac_write(target_path, new)
    if werr:
        return werr
    for c in _ide_cache_dirs():
        try:
            if c.is_dir():
                shutil.rmtree(c, ignore_errors=True)
        except OSError:
            pass
    if scan_ide(target_path)[0] != "patched":
        return "verify-failed"
    serr = _mac_finalize(target_path)
    return "patched" if not serr else f"patched:{serr}"


def do_restore(target_path: Path) -> str:
    if target_path.suffix == ".asar":
        return asar_restore(target_path)
    bp = backup_path_for(target_path)
    if not bp.exists():
        if sys.platform.startswith("win"):
            try:
                alt = Path(os.environ.get("LOCALAPPDATA", "")) / "agy-unlock" / "backups"
                if alt.is_dir():
                    cands = list(alt.glob(f"*-{target_path.name}.agybak"))
                    if cands:
                        cands.sort(key=lambda p: p.stat().st_mtime, reverse=True)
                        shutil.copy2(cands[0], target_path)
                        return f"restored-from-alt:{cands[0].name}"
            except OSError as e:
                return f"restore-error: {e}"
        return "no-backup"
    try:
        shutil.copy2(bp, target_path)
        if sys.platform == "darwin":
            _mac_strip_quarantine(target_path)
            bundle = _mac_app_bundle(target_path)
            if bundle:
                _mac_strip_quarantine(bundle)
    except OSError as e:
        return f"restore-error: {e}"
    return "restored"


# --------------------------------------------------- cli ---

def human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n:.1f} GB"


def _detect_kind(p: Path) -> str:
    """Определяет тип цели по содержимому, а не по имени (копии/кастомные пути).

    rename-гейт есть в любом Go-бинаре проекта, поэтому тип решают только
    байтовые гейты; один rename тип не назначает — иначе agy попадает в manager."""
    n = p.name.lower()
    if n.endswith(".js"):
        return "ide"
    if n.endswith(".asar"):
        return "ide"
    try:
        st, res, _ = scan_manager(p)
    except (OSError, ValueError):
        st, res = "unknown", {}
    if st not in ("unknown", "not-found") and any(k in res for k in ("auth", "elig")):
        return "manager"
    try:
        stc, resc, _ = scan_cli(p)
    except (OSError, ValueError):
        stc, resc = "unknown", {}
    if stc not in ("unknown", "not-found") and "cli" in resc:
        return "cli"
    # эвристика по имени как fallback (rename-only сборки тоже сюда)
    if "language_server" in n:
        return "manager"
    if "main.js" in n:
        return "ide"
    if n in ("agy", "agy.exe"):
        return "cli"
    # последний шанс: JS-текст
    try:
        t = p.read_text(encoding="utf-8", errors="strict")[:200000]
        if "resetIsTierGCPTos" in t:
            return "ide"
    except (OSError, UnicodeError):
        pass
    return "manager" if p.stat().st_size > 10_000_000 else "cli"


def _arch_of(path: Path) -> str | None:
    """Архитектура бинаря ('x64'/'arm64') или None, если не определилась."""
    try:
        _ranges, arch = exec_info(path)
    except (OSError, ValueError):
        return None
    return arch


def cmd_status(explicit: str | None = None):
    if explicit:
        p = Path(explicit)
        kind = _detect_kind(p)
        if kind == "ide":
            st, res, _ = scan_ide(p)
        elif kind == "cli":
            st, res, _ = scan_cli(p)
            res = res[1] if isinstance(res, tuple) else res
        else:
            st, res, _ = scan_manager(p)
        size = p.stat().st_size if p.exists() else 0
        print(f"[{TOOL_NAME}] {p}")
        print(f"  статус: {st}  размер: {human_size(size) if size else '-'}")
        if isinstance(res, dict):
            for k, v in res.items():
                print(f"  gate {k}: {v[0]} @ {hex(v[1]) if v[1] is not None else '-'}")
        bp = backup_path_for(p)
        print(f"  бэкап: {'есть' if bp.exists() else 'нет'} ({bp})")
        return
    print(f"{TOOL_NAME} {VERSION}  ({sys.platform})")
    print()
    t = find_all_targets()
    labels = {"manager": "Antigravity 2.0 (language_server)", "cli": "Antigravity CLI (agy)",
              "ide": "Antigravity IDE (main.js)", "app": None}
    for name in ("manager", "cli", "ide"):
        p = t.get(name)
        if p is None:
            print(f"— {labels[name]}: не найдено")
            continue
        if name == "manager":
            st, res, _ = scan_manager(p)
        elif name == "cli":
            st, res, _ = scan_cli(p)
            res = res[1] if isinstance(res, tuple) else res
        else:
            st, res, _ = scan_ide(p)
        size = p.stat().st_size if p.exists() else 0
        bp = backup_path_for(p)
        print(f"— {labels[name]}:")
        print(f"  путь:   {p}")
        print(f"  статус: {st}")
        if isinstance(res, dict):
            for k, v in sorted(res.items()):
                off = v[1] if len(v) > 1 else None
                print(f"    gate {k}: {v[0]}" + (f" @ {hex(off)}" if off is not None else ""))
        if name in ("manager", "cli"):
            arch = _arch_of(p)
            print(f"  arch:   {arch or '?'}")
            if arch == "arm64":
                # Байтовые гейты написаны под x86-64 и на arm64 не совпадут
                # никогда — работает только rename-гейт (архитектуронезависимый).
                print("    (байтовые гейты x64 на arm64 не применимы; "
                      "работает rename-гейт)")
        if name == "ide":
            raw, _err = _ide_bytes_for_ex(p)
            _nums, ver = _ide_version(p)
            print(f"  версия: {ver or '?'}  newlines: "
                  f"{_newline_kind(raw) if raw is not None else '?'}")
            if st == "unknown" and raw is not None:
                print(f"  [!] гейт не найден: {_ide_gate_hint(p, raw)}")
        print(f"  размер: {human_size(size)}  бэкап: {'есть' if bp.exists() else 'нет'}")
    print()
    print("Подсказка: клиентский патч недостаточен без DNS с подменой гео.")


def resolve_targets(sel: str, explicit: str | None) -> dict[str, Path]:
    if explicit:
        return {"custom": Path(explicit)}
    all_t = {k: v for k, v in find_all_targets().items() if v is not None and k != "app"}
    if sel == "all":
        return all_t
    if sel == "app":
        m = find_all_targets().get("manager")
        return {"manager": m} if m else {}
    if sel in all_t:
        return {sel: all_t[sel]}
    return {}


def cmd_unlock(sel: str, if_needed: bool, explicit: str | None, plans: bool = True):
    tmap = resolve_targets(sel, explicit)
    if explicit:
        p = Path(explicit)
        kind = _detect_kind(p)
        if kind == "ide":
            res = do_patch_ide(p)
        elif kind == "cli":
            res = do_patch_cli(p)
        else:
            res = do_unlock(p, if_needed, plans=plans)
        print(f"[*] {kind}: {p}\n    -> {res}")
        return 0 if patch_ok(res) else 1
    if not tmap:
        print(f"[!] цель не найдена: {sel} (попробуй --path PATH)")
        return 2
    rc = 0
    for name, path in tmap.items():
        print(f"[*] {name}: {path}")
        if name == "manager":
            res = do_unlock(path, if_needed=if_needed, plans=plans)
        elif name == "cli":
            res = do_patch_cli(path)
        else:
            res = do_patch_ide(path)
        print(f"    -> {res}")
        if not patch_ok(res):
            rc = 1
    return rc


def cmd_restore(sel: str, explicit: str | None):
    if explicit:
        print(f"[*] custom: {explicit}\n    -> {do_restore(Path(explicit))}")
        return 0
    tmap = resolve_targets(sel, explicit)
    if not tmap:
        print(f"[!] цель не найдена: {sel}")
        return 2
    rc = 0
    for name, path in tmap.items():
        print(f"[*] {name}: {path}")
        res = do_restore(path)
        print(f"    -> {res}")
        if not res.startswith(("restored", "restored-from-alt")):
            rc = 1
    return rc


def cmd_sign(sel: str = "all", explicit: str | None = None):
    """macOS: переподписать пропатченные бинарники (лечит SIGKILL при старте)."""
    if sys.platform != "darwin":
        print("[!] sign: только macOS")
        return 0
    if explicit:
        p = Path(explicit)
        tmap = {_detect_kind(p): p}
    else:
        tmap = resolve_targets(sel, None)
    if not tmap:
        print(f"[!] цель не найдена: {sel}")
        return 2
    rc = 0
    seen = set()
    for name, path in tmap.items():
        if not path or not path.exists():
            continue
        try:
            key = path.resolve()
        except OSError:
            key = path
        if key in seen:
            continue
        seen.add(key)
        if not _mac_is_macho(path):
            continue
        print(f"[*] {name}: {path}")
        err = _mac_finalize(path)
        print(f"    -> {'signed' if err is None else err}")
        if err:
            rc = 1
    return rc


# -------------------------------------------------- doctor ---

DOCTOR_DOMAINS = (
    "aicode.googleapis.com",
    "businessaicode.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "oauth2.googleapis.com",
    "accounts.google.com",
    "www.googleapis.com",
)
DOCTOR_AUTH_DOMAINS = frozenset({
    "oauth2.googleapis.com", "accounts.google.com", "www.googleapis.com",
})
# Публичные диапазоны фронтендов Google. Если домен резолвится сюда — geo-DNS
# его не покрывает, и трафик уходит в Google напрямую с реальным регионом.
_GOOGLE_V4_NETS = tuple(ipaddress.ip_network(n) for n in (
    "142.250.0.0/15", "172.217.0.0/16", "172.253.0.0/16", "216.58.192.0/19",
    "74.125.0.0/16", "64.233.160.0/19", "209.85.128.0/17", "108.177.0.0/17",
    "173.194.0.0/16",
))


def _ls_log_paths() -> list[Path]:
    """Все возможные логи language_server/CLI, а не один выдуманный путь.

    Раскладка продуктов разная (замерено на живых логах):
      - Desktop: <profile>/Antigravity/logs/language_server.log
      - IDE (форк VS Code): <profile>/Antigravity/logs/<сессия>/ls-main.log —
        по папке на каждый запуск, берём последнюю
      - CLI: ~/.gemini/{antigravity-cli,antigravity}/log/cli-<stamp>.log
    На macOS профиль лежит в ~/Library/Application Support, на Windows в
    %APPDATA%, на Linux в ~/.config. Раньше был один жёсткий путь
    .../Antigravity/logs/language_server.log, поэтому на IDE и CLI лог не
    находился вообще, и doctor рапортовал «лог не найден» именно там, где
    чинить было нужно."""
    if sys.platform == "darwin":
        profiles = [Path.home() / "Library" / "Application Support" / "Antigravity"]
    elif os.name == "nt":
        profiles = [Path(os.environ.get("APPDATA", "")) / "Antigravity"]
    else:
        profiles = [Path.home() / ".config" / "Antigravity"]
    out: list[Path] = []
    for prof in profiles:
        logs = prof / "logs"
        out.append(logs / "language_server.log")
        # IDE: папка на каждый запуск, берём самую свежую.
        try:
            sessions = [d for d in logs.iterdir() if d.is_dir()]
        except OSError:
            sessions = []
        if sessions:
            try:
                newest = max(sessions, key=lambda d: d.stat().st_mtime)
            except OSError:
                newest = None
            if newest is not None:
                out.append(newest / "ls-main.log")
    # CLI: ~/.gemini/<продукт>/log/cli-<stamp>.log
    gem = Path.home() / ".gemini"
    for sub in ("antigravity-cli", "antigravity"):
        try:
            cands = sorted((gem / sub / "log").glob("cli-*.log"),
                           key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError:
            cands = []
        if cands:
            out.append(cands[0])
    return [p for p in out if p.is_file()]


def _ip_kind(ip: str) -> str:
    """'google' | 'custom' | 'other'. custom = вне публичных диапазонов
    Google — так обычно выглядит IP geo-DNS/прокси."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "other"
    if a.version != 4 or any(a in n for n in _GOOGLE_V4_NETS):
        return "google"
    return "custom"


# Реальный отказ региона в логе language_server (замерено на живых логах
# Desktop и IDE, обёртка у них разная, но хвост строки один):
#   FAILED_PRECONDITION (code 400): User location is not supported for the API use.
# Или при авторизации (onboardUser) в 403 PERMISSION_DENIED:
#   "reason": "UNSUPPORTED_LOCATION" (account is not currently available in your location)
_LS_REFUSAL_RE = re.compile(r"user location is not supported|unsupported_location", re.I)
# Отказ планов 2.40: формулировка из plans.go:332 и дубль из login_telemetry.
# В отличие от UNSUPPORTED_LOCATION, здесь нет кода страны — только refusal и
# failure_kind=license_required. Две строки = одно событие, считаем один раз.
_LS_PLANS_REFUSAL_RE = re.compile(
    r'refusal\s*=\s*"[^"\n]*not eligible|failure_kind\s*=\s*license_required', re.I)
_LS_DETECTED_RE = re.compile(r'detected_location\\?":\s*\\?"([A-Z]{2})')


def _scan_ls_log(text: str):
    """(verdict, detail, count, last_ts) по тексту language_server.log.
    verdict 'location-block' = сервер ответил отказом по региону."""
    verdict = detail = last_ts = None
    count = 0
    plans_seen = False
    m = _LS_DETECTED_RE.search(text)
    if m:
        verdict = "location-block"
        detail = m.group(1)
    for line in text.splitlines():
        low = line.lower()
        if _LS_PLANS_REFUSAL_RE.search(line):
            tm = re.search(r'([EWI])(\d{4}) (\d{2}:\d{2}:\d{2})', line)
            if tm:
                last_ts = f"{tm.group(2)} {tm.group(3)}"
            verdict = "location-block"
            if detail is None:
                detail = "plans-refusal"
            if not plans_seen:
                count += 1
                plans_seen = True
            continue
        refused = bool(_LS_REFUSAL_RE.search(line)) or "LOCATION_NOT_ELIGIBLE" in line
        denied = "PERMISSION_DENIED" in line and "403" in line
        if not (refused or denied):
            continue
        # Штамп гlog есть только на строке «API Error: … UNSUPPORTED_LOCATION»,
        # а в JSON-блоке («reason»/«message») его нет. Берём дату отовсюду,
        # в том числе с дубля, иначе doctor печатает «последняя: None».
        tm = re.search(r'([EWI])(\d{4}) (\d{2}:\d{2}:\d{2})', line)
        if tm:
            last_ts = f"{tm.group(2)} {tm.group(3)}"
        # Если блок 403 дублирует API Error: {Reason:UNSUPPORTED_LOCATION} сразу после JSON,
        # не завышаем счётчик
        if "api error:" in low and "unsupported_location" in low:
            if verdict != "location-block":
                verdict = "location-block"
            if detail is None:
                detail = "403 UNSUPPORTED_LOCATION"
            continue
        count += 1
        if refused:
            verdict = "location-block"
            if detail is None and "unsupported_location" in low:
                detail = "403 UNSUPPORTED_LOCATION"
    return verdict, detail, count, last_ts


def _read_log_tail(path: Path, limit: int = 512 * 1024) -> str | None:
    try:
        size = path.stat().st_size
        with path.open("rb") as f:
            if size > limit:
                f.seek(size - limit)
            return f.read().decode("utf-8", errors="replace")
    except OSError:
        return None


def cmd_doctor() -> int:
    """Диагностика «пропатчено, но ineligible»: клиент, лог LS, DNS-покрытие."""
    rc = 0
    print(f"{TOOL_NAME} doctor  ({sys.platform})")

    print("\n[1/3] клиент")
    t = find_all_targets()
    p = t.get("manager")
    if p is None:
        print("  manager: не найден (Antigravity установлен?)")
        rc = 1
    else:
        st, res, _ = scan_manager(p)
        gates = ", ".join(f"{k}={v[0]}" for k, v in sorted(res.items())) \
            if isinstance(res, dict) else ""
        print(f"  manager: {st}  {gates}")
        print(f"  путь: {p}")
        if st != "patched":
            print("  [!] не пропатчен — сначала: agy-unlock-analog unlock all")
            rc = 1
    ip = t.get("ide")
    if ip is None:
        print("  ide: не найден (это ок, если установлен только desktop)")
    else:
        ist = scan_ide(ip)[0]
        _nums, ver = _ide_version(ip)
        raw, _err = _ide_bytes_for_ex(ip)
        print(f"  ide: {ist}  версия: {ver or '?'}  "
              f"newlines: {_newline_kind(raw) if raw is not None else '?'}")
        if ist == "unknown" and raw is not None:
            print(f"  [!] {_ide_gate_hint(ip, raw)}")
        elif ist == "unpatched":
            print("  [!] IDE не пропатчен — сначала: agy-unlock-analog unlock ide")

    print("\n[2/3] лог language_server")
    logs = _ls_log_paths()
    verdict = detail = last_ts = None
    count = 0
    for lp in logs:
        text = _read_log_tail(lp)
        if not text:
            continue
        v, d, c, ts = _scan_ls_log(text)
        count += c
        if v == "location-block":
            verdict = "location-block"
            detail = detail or d
        if ts and (last_ts is None or ts > last_ts):
            last_ts = ts
    if not logs:
        print("  логи не найдены (запусти Antigravity и повтори)")
    elif verdict == "location-block":
        where = f" (detected: {detail})" if detail else ""
        print(f"  [!] сервер отказал по региону{where}, повторов: {count}, "
              f"последняя: {last_ts}")
        for lp in logs:
            print(f"      лог: {lp}")
    elif count:
        print(f"  ошибки доступа к API: {count} (последняя: {last_ts})")
        for lp in logs:
            print(f"      лог: {lp}")
    else:
        print(f"  ошибок региона/доступа в хвостах логов нет ({len(logs)} шт.)")
        for lp in logs:
            print(f"      лог: {lp}")

    print("\n[3/3] DNS-покрытие geo-провайдера")
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(4.0)
    resolved = []
    for host in DOCTOR_DOMAINS:
        ip = None
        try:
            ai = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
            if ai:
                ip = ai[0][4][0]
        except OSError:
            pass
        resolved.append((host, ip))
    socket.setdefaulttimeout(old_timeout)
    kind_of = {}
    for host, ip in resolved:
        kind = _ip_kind(ip) if ip else "fail"
        kind_of[host] = kind
        mark = {"google": "напрямую (geo-DNS не покрывает!)", "custom": "geo/прокси",
                "other": "неопознанный IP", "fail": "не резолвится"}[kind]
        warn = "  [!]" if kind in ("google", "fail") and host in DOCTOR_AUTH_DOMAINS else ""
        print(f"  {host:35} -> {ip or '-':16} {mark}{warn}")

    auth_direct = [h for h in DOCTOR_AUTH_DOMAINS if kind_of.get(h) in ("google", "fail")]
    api_custom = any(kind_of.get(h) == "custom" for h in DOCTOR_DOMAINS
                     if h not in DOCTOR_AUTH_DOMAINS)

    print("\nИтог:")
    if verdict == "location-block":
        if auth_direct:
            print("  [!] Geo-DNS покрывает API-домены, но домены входа "
                  f"({', '.join(sorted(auth_direct))}) идут напрямую — Google видит "
                  "реальный регион в токенах/входе и блокирует аккаунт.")
            print("      Варианты: попросить провайдера geo-DNS покрыть эти домены, "
                  "либо включить VPN на всю систему (или https_proxy для LS).")
        elif api_custom:
            print("  [!] Все домены покрыты geo-DNS, но сервер всё равно видит "
                  f"регион {detail or '?'}: вероятно, Google определяет выходной IP "
                  "прокси как запрещённый регион или смотрит на страну аккаунта.")
            print("      Сообщи провайдеру geo-DNS (вердыкт: detected_location="
                  f"{detail or '?'}); попробуй другой аккаунт или VPN с чистым IP.")
        else:
            print("  [!] Сервер отказал по региону, хотя DNS покрытие выглядит "
                  "нормальным: нужен VPN на всю систему или https_proxy для LS.")
        rc = 1
    elif not logs:
        print("  Лога нет — запусти Antigravity, воспроизведи проблему и повтори doctor.")
    elif rc == 0:
        print("  Проблем не видно: клиент пропатчен, в логе ошибок региона нет, "
              "DNS настроен.")
    return rc


# -------------------------------------------------- daemon ---

def daemon_dir() -> Path:
    if sys.platform.startswith("win"):
        base = os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming"))
        return Path(base) / TOOL_NAME
    return Path.home() / f".{TOOL_NAME}"


def daemon_run(poll: float = 5.0, once: bool = False):
    print(f"[*] {TOOL_NAME} daemon: слежу за целями, интервал {poll}с (Ctrl+C — выход)")
    last: dict[str, str] = {}
    while True:
        try:
            t = find_all_targets()
            for name in ("manager", "cli"):
                p = t.get(name)
                if p is None or not p.exists():
                    continue
                try:
                    st = scan_manager(p)[0] if name == "manager" else scan_cli(p)[0]
                except OSError:
                    st = "read-error"
                key = f"{name}:{str(p).lower()}"
                if st in ("unpatched",) or st.startswith("partial"):
                    if last.get(key) != st:
                        print(f"[!] {name} {st}: {p} — патчу…")
                        res = do_unlock(p, True) if name == "manager" else do_patch_cli(p)
                        print(f"    -> {res}")
                elif st.startswith(("unknown", "ambiguous", "pattern")):
                    if last.get(key) != st:
                        print(f"[!] {name}: сигнатуры протухли ({st}) — "
                              f"запусти `{TOOL_NAME} learn {name}`; "
                              f"sha8={sha8(p)} size={p.stat().st_size}")
                last[key] = st
            if once:
                break
            time.sleep(poll)
        except KeyboardInterrupt:
            print("\n[*] daemon остановлен")
            break


def _run_win(cmd: list[str]):
    import subprocess
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace")


def _pythonw() -> str:
    py = sys.executable
    if py.lower().endswith("\\python.exe") or py.lower().endswith("/python.exe"):
        pyw = py[: -len("python.exe")] + "pythonw.exe"
        try:
            if Path(pyw).exists():
                return pyw
        except OSError:
            pass
    elif py.lower().endswith(".exe"):
        cand = py[:-4] + "w.exe"
        try:
            if Path(cand).exists():
                return cand
        except OSError:
            pass
    return py


def daemon_install():
    d = daemon_dir()
    d.mkdir(parents=True, exist_ok=True)
    script = Path(__file__).resolve()
    py = sys.executable
    frozen = bool(getattr(sys, "frozen", False))
    if sys.platform.startswith("win"):
        task = TOOL_NAME
        if frozen:
            cmd_run = f'"{py}" daemon run'
            cmd_once = f'"{py}" daemon refresh'
        else:
            pyw = _pythonw()
            cmd_run = f'"{pyw}" "{script}" daemon run'
            cmd_once = f'"{pyw}" "{script}" daemon refresh'
        try:
            _run_win(["schtasks", "/delete", "/tn", task, "/f"])
            r = _run_win(["schtasks", "/create", "/tn", task, "/tr", cmd_run, "/sc", "ONLOGON", "/f"])
            print((r.stdout or "")[-2000:])
            if (r.stderr or "").strip():
                print((r.stderr or "")[-2000:], file=sys.stderr)
            if r.returncode != 0:
                print("[i] ONLOGON не дали, ставлю refresh каждые 30 мин")
                r2 = _run_win(["schtasks", "/create", "/tn", task, "/tr", cmd_once,
                               "/sc", "MINUTE", "/mo", "30", "/f"])
                print((r2.stdout or "")[-2000:])
                return r2.returncode
            print(f"[+] демон установлен: schtasks /tn {task}")
            return 0
        except FileNotFoundError:
            print("[!] schtasks не найден")
            return 1
    elif sys.platform == "darwin":
        plist = Path.home() / "Library" / "LaunchAgents" / f"com.{TOOL_NAME}.plist"
        plist.parent.mkdir(parents=True, exist_ok=True)
        plist.write_text(f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.{TOOL_NAME}</string>
<key>ProgramArguments</key><array><string>{py}</string><string>{script}</string><string>daemon</string><string>run</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>{d}/daemon.log</string>
<key>StandardErrorPath</key><string>{d}/daemon.log</string>
</dict></plist>
""", encoding="utf-8")
        try:
            import subprocess
            subprocess.run(["launchctl", "unload", str(plist)], capture_output=True)
            subprocess.run(["launchctl", "load", str(plist)], capture_output=True)
        except Exception:
            pass
        print(f"[+] launchd агент установлен и запущен: {plist}")
        return 0
    unit = Path.home() / ".config" / "systemd" / "user" / f"{TOOL_NAME}.service"
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text(f"""[Unit]
Description={TOOL_NAME} resident auto re-patch
After=network.target
[Service]
ExecStart={py} {script} daemon run
Restart=always
RestartSec=5
[Install]
WantedBy=default.target
""", encoding="utf-8")
    print(f"[+] systemd unit: {unit}\n    запуск: systemctl --user enable --now {TOOL_NAME}.service")
    return 0


def daemon_uninstall():
    if sys.platform.startswith("win"):
        r = _run_win(["schtasks", "/delete", "/tn", TOOL_NAME, "/f"])
        print(((r.stdout or "") + (r.stderr or ""))[-2000:])
        return r.returncode
    if sys.platform == "darwin":
        plist = Path.home() / "Library" / "LaunchAgents" / f"com.{TOOL_NAME}.plist"
        try:
            import subprocess
            subprocess.run(["launchctl", "unload", str(plist)], capture_output=True)
        except Exception:
            pass
        try:
            plist.unlink()
            print(f"[-] удалён {plist}")
        except FileNotFoundError:
            print("[i] агент не найден")
        return 0
    unit = Path.home() / ".config" / "systemd" / "user" / f"{TOOL_NAME}.service"
    try:
        unit.unlink()
        print(f"[-] удалён {unit}")
    except FileNotFoundError:
        print("[i] unit не найден")
    return 0


def daemon_status():
    if sys.platform.startswith("win"):
        r = _run_win(["schtasks", "/query", "/tn", TOOL_NAME, "/fo", "LIST", "/v"])
        if r.returncode == 0:
            print("[*] демон: установлен (schtasks)")
            print(((r.stdout or "") + (r.stderr or ""))[-3000:])
        else:
            print("[*] демон: не установлен\n    установка: agy-unlock-analog daemon install")
    elif sys.platform == "darwin":
        plist = Path.home() / "Library" / "LaunchAgents" / f"com.{TOOL_NAME}.plist"
        print(f"[*] демон: {'установлен' if plist.exists() else 'не установлен'} ({plist})")
    else:
        unit = Path.home() / ".config" / "systemd" / "user" / f"{TOOL_NAME}.service"
        print(f"[*] демон: {'установлен' if unit.exists() else 'не установлен'} ({unit})")


# --------------------------------------------------- tui ---

_C = {"cyan": 36, "green": 32, "yellow": 33, "red": 31, "dim": 90, "bold": 1, "white": 37}


_VT_OK = None


def _ensure_vt() -> bool:
    """Включает Virtual Terminal Processing в conhost (иначе коды видны как текст).
    Возвращает True, если цвета можно использовать."""
    global _VT_OK
    if _VT_OK is not None:
        return _VT_OK
    _VT_OK = True
    if os.name == "nt":
        try:
            import ctypes
            k32 = ctypes.windll.kernel32
            h = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_ulong()
            if k32.GetConsoleMode(h, ctypes.byref(mode)):
                k32.SetConsoleMode(h, mode.value | 0x0004)  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
            else:
                _VT_OK = False
        except Exception:
            _VT_OK = False
    return _VT_OK


def _use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    try:
        if not sys.stdout.isatty():
            return False
    except Exception:
        return False
    return _ensure_vt()


def _c(text: str, *names: str) -> str:
    if not _use_color() or not names:
        return text
    codes = ";".join(str(_C[n]) for n in names if n in _C)
    return f"\x1b[{codes}m{text}\x1b[0m"


def _kv(label: str, value: str, color: str = ""):
    print(f"      {label:<9}{_c(value, color) if color else value}")


def _banner():
    print(_c("Region bypass for Antigravity", "green", "bold"))
    print(_c("Clean - No keys - No telemetry", "green"))
    print(_c(f"{TOOL_NAME} {VERSION}", "white"))
    print("+------------------------------+-------------------------------------+")
    print("| " + _c("Repo", "yellow") + "    " +
          _c("github.com/Ivan-Mor/agy-unlock", "white") + "          |")
    print("+------------------------------+-------------------------------------+")


def _clear():
    if not _use_color():
        print()
        return
    os.system("cls" if os.name == "nt" else "clear")


def _read_asar_version(asar: Path):
    """Версия из package.json внутри app.asar (рядом с language_server)."""
    import json as _json
    raw = asar_read_entry(asar, "package.json")
    if raw is None:
        return None
    try:
        return _json.loads(raw.decode("utf-8")).get("version")
    except (ValueError, UnicodeError):
        return None


def _asar_for_manager(manager_path: Path):
    parent = manager_path.parent
    for _ in range(4):
        for sub in ("resources/app.asar", "app.asar"):
            p = parent / sub
            if p.is_file():
                return p
        if parent == parent.parent:
            break
        parent = parent.parent
    return None


def _menu_state():
    """Снимок целей для меню: {name: (path|None, status)}."""
    t = find_all_targets()
    out = {}
    for name in ("manager", "cli", "ide"):
        p = t.get(name)
        if p is None:
            out[name] = (None, "not found")
            continue
        if name == "manager":
            st = scan_manager(p)[0]
        elif name == "cli":
            st = scan_cli(p)[0]
        else:
            st = scan_ide(p)[0]
        out[name] = (p, st)
    return out


def _print_menu_panel(state):
    _banner()
    print()
    print("[*] Searching for installations...")
    print("--- ANTIGRAVITY IDE " + "-" * 40)
    p, st = state["ide"]
    _kv("Target:", str(p) if p else "Not found", "cyan" if p else "red")
    _kv("Status:", "found" if p else "not found", "green" if p else "red")
    if p is not None:
        _kv("Patch:", st, "yellow" if st == "patched" else "green")
    print()
    print("--- ANTIGRAVITY 2.0 " + "-" * 40)
    p, st = state["manager"]
    _kv("Target:", str(p) if p else "Not found", "cyan" if p else "red")
    if p is None:
        _kv("Status:", "not found", "red")
    else:
        _kv("Status:", "found", "green")
        _kv("Patch:", st, "yellow" if "patched" in st else "green")
        asar = _asar_for_manager(p)
        ver = _read_asar_version(asar) if asar else None
        _kv("Version:", ver if ver else "not detected", "green" if ver else "yellow")
        try:
            size = p.stat().st_size
        except OSError:
            size = 0
        _kv("Size:", human_size(size), "green" if size else "yellow")
    print()
    print("--- ANTIGRAVITY CLI " + "-" * 40)
    p, st = state["cli"]
    _kv("Target:", str(p) if p else "Not found", "cyan" if p else "yellow")
    _kv("Status:", "found" if p else "not found", "green" if p else "yellow")
    if p is not None:
        _kv("Patch:", st, "yellow" if "patched" in st else "green")
        try:
            size = p.stat().st_size
        except OSError:
            size = 0
        _kv("Size:", human_size(size), "green" if size else "yellow")
    print()


def _pause():
    try:
        input("  Press Enter to return to menu...")
    except (EOFError, KeyboardInterrupt):
        print()


def _antigravity_exe(ls_path):
    """Antigravity.exe по пути language_server: <root>/resources/bin/<ls>."""
    if not ls_path:
        return None
    root = Path(ls_path).parent.parent.parent
    for name in ("Antigravity.exe", "Antigravity", "antigravity"):
        cand = root / name
        if cand.exists():
            return cand
    return None


def _antigravity_logs_dir() -> Path:
    paths = _ls_log_paths()
    if paths:
        return paths[0].parent
    return Path(os.environ.get("APPDATA", "")) / "Antigravity" / "logs"


def _tail_new_lines(f, label, offsets, out) -> None:
    try:
        size = f.stat().st_size
    except OSError:
        return
    off = offsets.get(f, 0)
    if size < off:
        off = 0
    if size == off:
        offsets[f] = off
        return
    try:
        with open(f, "rb") as fh:
            fh.seek(off)
            data = fh.read(size - off)
    except OSError:
        return
    offsets[f] = size
    for line in data.decode("utf-8", errors="replace").splitlines():
        out.write(f"[{label}] {line}\n")
    out.flush()


def _launch_antigravity(exe_path, logs_dir, launch_log, poll_interval=0.5) -> int:
    """Запуск Antigravity с живым хвостом main/language_server логов (отладка)."""
    import subprocess

    exe_path = Path(exe_path)
    logs_dir = Path(logs_dir)
    launch_log = Path(launch_log)
    watch = [(logs_dir / "main.log", "main"),
             (logs_dir / "language_server.log", "ls")]
    offsets = {}
    for f, _label in watch:
        try:
            offsets[f] = f.stat().st_size
        except OSError:
            offsets[f] = 0
    try:
        log_fh = open(launch_log, "a", encoding="utf-8", errors="replace")
    except OSError as e:
        try:
            fb = _state_path("launch-error.log")
        except Exception:
            fb = Path("launch-error.log")
        _write_error_log(fb, [f"не открыть лог запуска {launch_log}: {e!r}"])
        print(f"[*] ошибка запуска, подробности: {fb}")
        return 1
    try:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        log_fh.write(f"\n=== Antigravity debug launch {stamp}: {exe_path} ===\n")
        log_fh.flush()
        try:
            proc = subprocess.Popen([str(exe_path)], stdout=log_fh,
                                    stderr=subprocess.STDOUT)
        except Exception as e:
            _write_error_log(launch_log,
                             [f"не удалось запустить {exe_path}: {e!r}"])
            print(f"[*] ошибка запуска, подробности: {launch_log}")
            return 1
        print(f"[*] логи: {launch_log}")
        try:
            while True:
                for f, label in watch:
                    _tail_new_lines(f, label, offsets, log_fh)
                rc = proc.poll()
                if rc is not None:
                    for f, label in watch:
                        _tail_new_lines(f, label, offsets, log_fh)
                    print(f"[*] Antigravity завершилась (код {rc}), логи: {launch_log}")
                    return rc
                time.sleep(poll_interval)
        except KeyboardInterrupt:
            print(f"[*] отписка от логов, логи: {launch_log}")
            return -1
    finally:
        try:
            log_fh.close()
        except Exception:
            pass


def interactive(custom=None):
    state = _menu_state()
    if custom:
        for k, v in custom.items():
            if v is not None:
                state[k] = (v, "custom")
    while True:
        _print_menu_panel(state)
        print("--- PATCH " + "-" * 50)
        print("[1]  Antigravity IDE patch   bypass region lock (isGoogleInternal)")
        print("[2]  Antigravity 2.0 patch   patch language_server binary")
        print("[3]  Antigravity CLI patch   unlock agy tool")
        print("[4]  Patch all               everything found")
        print("--- RESTORE " + "-" * 48)
        print("[5]  Antigravity IDE         from backup")
        print("[6]  Antigravity 2.0         from backup")
        print("[7]  Antigravity CLI         from backup")
        print("--- CHECK " + "-" * 50)
        print("[8]  DNS check (doctor)      patch, LS log and geo-DNS diagnosis")
        print("[9]  Запустить Antigravity   запуск, логи в файл (отладка)")
        print()
        print("[0]  Exit                    quit the patcher")
        print(_c("Tip: patches are reversible - use RESTORE any time.", "dim"))
        try:
            ch = input("\n  Select option > ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        print()
        if ch == "0" or ch.lower() in ("q", "quit", "exit"):
            break
        if ch == "":
            continue
        if ch not in {str(i) for i in range(1, 10)}:
            print("[!] Invalid choice")
            _pause()
            continue
        if ch in ("1", "2", "3", "4"):
            if ch == "4":
                cmd_unlock("all", False, None)
            else:
                name = {"1": "ide", "2": "manager", "3": "cli"}[ch]
                p, _ = state.get(name, (None, None))
                if p is None:
                    print(f"[!] {name} not found")
                elif name == "manager":
                    print(f"[*] {p}\n    -> {do_unlock(p, False)}")
                elif name == "cli":
                    print(f"[*] {p}\n    -> {do_patch_cli(p)}")
                else:
                    print(f"[*] {p}\n    -> {do_patch_ide(p)}")
            state = _menu_state()
            _pause()
            _clear()
        elif ch in ("5", "6", "7"):
            name = {"5": "ide", "6": "manager", "7": "cli"}[ch]
            p, _ = state.get(name, (None, None))
            if p is None:
                print(f"[!] {name} not found")
            else:
                print(f"[*] {p}\n    -> {do_restore(p)}")
            state = _menu_state()
            _pause()
            _clear()
        elif ch == "8":
            cmd_doctor()
            state = _menu_state()
            _pause()
            _clear()
        elif ch == "9":
            p, _ = state.get("manager", (None, None))
            exe = _antigravity_exe(p) if p else None
            launch_log = _state_path("antigravity-launch.log")
            if exe is None:
                _write_error_log(launch_log,
                                 [f"Antigravity.exe not found (manager={p})"])
                print(f"[*] ошибка запуска, подробности: {launch_log}")
            else:
                _launch_antigravity(exe, _antigravity_logs_dir(), launch_log)
            state = _menu_state()
            _pause()
            _clear()


def _patch_plans_refusal(path, check_only=False, ranges=None):
    """Экспериментальный патч отказа unified sign-in. Возвращает (статус, offset)."""
    path = Path(path)
    data = path.read_bytes()
    if ranges is None:
        try:
            ranges, _arch = exec_info(path)
        except Exception:
            ranges = [(0, len(data))]
    try:
        st, off = PLANS_GATE.state(data, ranges)
    except SigAmbiguous:
        return ("ambiguous", None)
    except SigError:
        return ("not-found", None)
    if st == "patched":
        return ("already", off)
    if check_only:
        return ("patchable", off)
    bak = path.with_name(path.name + ".preplansbak")
    if not bak.exists():
        shutil.copy2(path, bak)
    with open(path, "r+b") as fh:
        for delta, fix in PLANS_GATE.fixes:
            fh.seek(off + delta)
            fh.write(fix)
        fh.flush()
    return ("patched", off)


def cmd_plans(path=None, check_only=False) -> int:
    if path is None:
        path = find_all_targets().get("manager")
        if path is None:
            print("[!] language_server не найден")
            return 1
    try:
        status, off = _patch_plans_refusal(path, check_only=check_only)
    except OSError as e:
        print(f"[!] не удалось открыть файл (приложение запущено?): {e}")
        return 1
    if status == "patched":
        print(f"[+] plans jne -> nop*6 @{hex(off + 8)} (эксперимент)")
        print("[+] откат: копия .preplansbak поверх language_server.exe при закрытом приложении")
        return 0
    if status == "already":
        print("[*] plans-патч уже применён")
        return 0
    if status == "patchable":
        print(f"[*] применимо @{hex(off + 8)} (запусти без --check для записи)")
        return 0
    if status == "ambiguous":
        print("[-] сигнатура неоднозначна, отказываюсь гадать")
        return 1
    print("[-] сигнатура не найдена: нужен language_server 2.40.0 x64, сначала обычный unlock")
    return 1


# ------------------------------------------------- autoupdate ---
UPDATE_REPO = "Ivan-Mor/agy-unlock"
UPDATE_CHECK_INTERVAL = 24 * 3600
UPDATE_ENV = "AGY_UNLOCK_NO_UPDATE"
_DOWNLOAD_TOTAL_TIMEOUT = 180


# =============================== release integrity ========================
# Строгие версии, Ed25519-верификация манифеста релиза и хэши артефактов.
#
# Нормативная спецификация формата манифеста и границ: docs/release-verification.md.
# Правила продублированы в tools/verify_release.py (встраивается в install.ps1 и
# install.sh) — эквивалентность двух реализаций гарантируется не текстом, а
# тестами: tests/test_manifest.py прогоняет ОДНИ И ТЕ ЖЕ fixtures через обе.
#
# КРИПТОГРАФИЯ: проверка подписи — только аудированная библиотека `cryptography`
# (OpenSSL). Собственных реализаций кривой Ed25519 в этом файле НЕТ и fallback'а
# на них НЕ ПРЕДУСМОТРЕНО: если библиотека не установлена — верификация
# невозможна, установка/обновление отказывает (fail-closed).

# ЗАГЛУШКА публичного ключа подписи релизов: 64 нуля. Это ЗАРЕЗЕРВИРОВАННОЕ
# НЕВАЛИДНОЕ production-значение, а НЕ кодировка нейтральной точки Ed25519
# (такие значения отвергаются и проверкой точки, но отказ от заглушки
# обеспечивается ЯВНОЙ проверкой на placeholder ДО проверки подписи —
# см. _release_verify). Пока ключ не заменён, установка и обновление
# артефактов невозможны (fail-closed, fallback «для разработки» отсутствует
# намеренно). Процедура замены —
# docs/release-verification.md («Provisioning»). Ключ обязан быть заменён
# ОДНОВРЕМЕННО здесь, в tools/verify_release.py, install.ps1 и install.sh;
# tests/test_installer_scripts.py проверяет, что все копии совпадают.
# Формат — литерал из 64 hex-символов, чтобы tools/sign_release.py мог
# сверять все копии текстово.
_RELEASE_PUBKEY_HEX = "0000000000000000000000000000000000000000000000000000000000000000"
_RELEASE_PUBKEY_PLACEHOLDER_HEX = "00" * 32

# Границы сети: манифест/подпись крошечные, артефакты — с запасом от
# реальных размеров (patcher.py ~0.2 МБ, exe ~25 МБ). Значения — в spec.
_RELEASE_MANIFEST_MAX_BYTES = 64 * 1024
_RELEASE_SIG_MAX_BYTES = 1024
_RELEASE_PY_MAX_BYTES = 8 * 1024 * 1024
_RELEASE_EXE_MAX_BYTES = 256 * 1024 * 1024

# Версии. Единый допустимый формат (см. spec):
#   release tag:  vMAJOR.MINOR.PATCH          (например v2.4.6)
#   VERSION:      MAJOR.MINOR.PATCH-analog    (внутренняя константа выше)
# Компоненты — десятичные, без ведущих нулей, каждый <= 2^31-1 (переносимая
# граница int32). Всё прочее (v1.2, v1.2.3-beta, v1.2.3+build, v1..3,
# v1.x.3, пусто, пробелы, гигантские числа, ведущие нули) — ValueError,
# а НЕ молчаливый ноль, как раньше.
_VER_COMPONENT_MAX = 2 ** 31 - 1
_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-analog)?$")
_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")


def _ver_core(v) -> tuple:
    """Строгое разбиение версии на (major, minor, patch).
    'v' — опциональна, единственный допустимый суффикс — литерал '-analog'.
    Некорректная версия — ValueError (раньше молча превращалась в 0)."""
    s = str(v or "")
    if not s or s != s.strip():
        raise ValueError(f"invalid version: {v!r}")
    m = _VERSION_RE.match(s)
    if not m:
        raise ValueError(f"invalid version: {v!r}")
    parts = []
    for g in m.groups()[:3]:
        if len(g) > 1 and g[0] == "0":
            raise ValueError(f"invalid version (leading zero): {v!r}")
        n = int(g)
        if n > _VER_COMPONENT_MAX:
            raise ValueError(f"invalid version (component too large): {v!r}")
        parts.append(n)
    return tuple(parts)


def _tag_core(tag) -> tuple:
    """Строгий разбор release tag: ТОЛЬКО 'vMAJOR.MINOR.PATCH' (формат тегов
    этого проекта, см. git tag upstream). Для манифеста версия обязана быть
    ровно таким тегом и совпадать с тегом релиза байт-в-байт."""
    s = str(tag or "")
    if not _TAG_RE.match(s):
        raise ValueError(f"invalid release tag: {tag!r}")
    return _ver_core(s)


def _is_newer(latest, current) -> bool:
    """latest строго больше current по (major, minor, patch).
    Любая некорректная версия — ValueError (не «не новее»)."""
    a, b = _ver_core(latest), _ver_core(current)
    return a > b


# -- Ed25519 (только проверка; подписывание — офлайн-инструмент maintainer'а) --

_ED25519_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED25519_P = 2 ** 255 - 19

# Все кодировки точек малого порядка (порядок | 8), каноничные и известные
# неканоничные варианты нейтральной точки. Подделка подписи под таким
# «ключом» тривиальна (tests/test_ed25519.py реально строит подделку),
# поэтому ключ отвергается ЦЕЛИКОМ ДО передачи в библиотеку. Список
# выведен из определения кривой (см. derivation-тест в tests/test_ed25519.py).
_ED25519_SMALL_ORDER_HEX = frozenset((
    # нейтральная (0,1): каноничная и вариант с битом знака (некорректная
    # sign bit при нулевом x)
    "01" + "00" * 31,
    "01" + "00" * 30 + "80",
    # точки порядка 2: y=0 (обе каноничные) и y=p-1 (плюс вариант со знаком)
    "00" * 32,
    "00" * 31 + "80",
    "ec" + "ff" * 30 + "7f",
    "ec" + "ff" * 30 + "ff",
    # порядок 4 и порядок 8
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
))


def _ed25519_point_strict(enc: bytes, what: str) -> None:
    """Кодировка точки Ed25519 обязана быть каноничной, а для ключа — ещё и
    не малого порядка. Чисто целочисленные проверки без арифметики кривой."""
    if len(enc) != 32:
        raise ValueError(f"ed25519: {what}: bad length {len(enc)}")
    h = enc.hex()
    if h in _ED25519_SMALL_ORDER_HEX:
        raise ValueError(f"ed25519: {what}: small-order/neutral point")
    y = int.from_bytes(enc, "little") & ((1 << 255) - 1)
    if y >= _ED25519_P:
        raise ValueError(f"ed25519: {what}: non-canonical encoding")


def _ed25519_verify(pub_hex: str, sig: bytes, msg: bytes) -> None:
    """Строгая верификация Ed25519 (RFC 8032) через аудированную `cryptography`.
    Любой дефект — ValueError; при отсутствии библиотеки — RuntimeError
    (fail-closed, никаких собственных реализаций криптографии)."""
    if not isinstance(pub_hex, str):
        raise ValueError("ed25519: public key must be hex string")
    try:
        key = bytes.fromhex(pub_hex)
    except ValueError:
        raise ValueError("ed25519: public key is not valid hex") from None
    if len(key) != 32:
        raise ValueError(f"ed25519: public key length {len(key)} != 32")
    if len(sig) != 64:
        raise ValueError(f"ed25519: signature length {len(sig)} != 64")
    _ed25519_point_strict(key, "public key")
    _ed25519_point_strict(sig[:32], "R")
    s = int.from_bytes(sig[32:], "little")
    if s >= _ED25519_L:
        raise ValueError("ed25519: S >= L")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
    except ImportError as e:
        raise RuntimeError(
            "release verification requires the `cryptography` library "
            "(pip install cryptography); no fallback is permitted") from e
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(sig, msg)
    except Exception as e:
        raise ValueError(f"ed25519: signature invalid: {type(e).__name__}") from e


# -- манифест релиза (формат v1, спецификация docs/release-verification.md) --

_MANIFEST_HEADER = "AGY-UNLOCK-MANIFEST v1"
_MANIFEST_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_MANIFEST_SHA_RE = re.compile(r"^[0-9a-f]{64}$")
_MANIFEST_MAX_PATH_SEGS = 8
_WIN_RESERVED = frozenset(
    ["CON", "PRN", "AUX", "NUL"]
    + [f"COM{i}" for i in range(1, 10)]
    + [f"LPT{i}" for i in range(1, 10)]
)


def _manifest_check_name(name: str) -> None:
    if len(name) > 255:
        raise ValueError(f"manifest: name too long: {name!r}")
    if "\\" in name:
        raise ValueError(f"manifest: backslash in name {name!r}")
    segs = name.split("/")
    if len(segs) > _MANIFEST_MAX_PATH_SEGS:
        raise ValueError(f"manifest: path too deep: {name!r}")
    for seg in segs:
        if not _MANIFEST_NAME_RE.match(seg):
            raise ValueError(f"manifest: bad path segment {seg!r}")
        if seg.endswith(".") or seg.endswith(" "):
            raise ValueError(f"manifest: bad path segment {seg!r}")
        if seg.split(".")[0].upper() in _WIN_RESERVED:
            raise ValueError(f"manifest: reserved device name {seg!r}")


def _manifest_parse(data: bytes, expected_tag=None) -> dict:
    """Строгий разбор манифеста релиза. Возвращает
    {'version': 'vX.Y.Z', 'files': {name: 'sha256:<hex64>'}}.
    Никакого permissive parsing: любое нарушение — ValueError. Правила
    идентичны tools/verify_release.py (эквивалентность — tests/test_manifest.py)."""
    if len(data) > _RELEASE_MANIFEST_MAX_BYTES:
        raise ValueError("manifest: too large")
    if b"\x00" in data:
        raise ValueError("manifest: NUL byte")
    if data.startswith(b"\xef\xbb\xbf"):
        raise ValueError("manifest: UTF-8 BOM")
    if b"\r" in data:
        raise ValueError("manifest: CR byte")
    if not data.endswith(b"\n"):
        raise ValueError("manifest: missing final LF")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError(f"manifest: invalid UTF-8: {e}") from None
    lines = text.split("\n")[:-1]
    if not lines:
        raise ValueError("manifest: empty")
    if lines[0] != _MANIFEST_HEADER:
        raise ValueError("manifest: bad header line")
    version = None
    files = {}
    seen_lower = set()
    for line in lines[1:]:
        if not line:
            raise ValueError("manifest: empty line")
        if line != line.strip():
            raise ValueError("manifest: whitespace padding on line")
        if line.startswith("version: "):
            if version is not None:
                raise ValueError("manifest: duplicate version line")
            version = line[len("version: "):]
            _tag_core(version)  # строгая проверка формата тега
        elif line.startswith("file: "):
            rest = line[len("file: "):]
            parts = rest.split(" ")
            if len(parts) != 2:
                raise ValueError(f"manifest: malformed file line: {rest!r}")
            name, digest = parts
            _manifest_check_name(name)
            if name in files:
                raise ValueError(f"manifest: duplicate file {name!r}")
            if name.lower() in seen_lower:
                raise ValueError(f"manifest: case-insensitive conflict {name!r}")
            seen_lower.add(name.lower())
            if not digest.startswith("sha256:"):
                raise ValueError(f"manifest: bad digest prefix: {digest[:12]!r}")
            if not _MANIFEST_SHA_RE.match(digest[len("sha256:"):]):
                raise ValueError(f"manifest: bad sha256 for {name!r}")
            files[name] = digest[len("sha256:"):]
        else:
            raise ValueError(f"manifest: unknown line: {line[:40]!r}")
    if version is None:
        raise ValueError("manifest: missing version line")
    if not files:
        raise ValueError("manifest: no file lines")
    if expected_tag is not None and version != expected_tag:
        raise ValueError(
            f"manifest: version {version!r} != release tag {expected_tag!r}")
    return {"version": version, "files": files}


def _release_pubkey() -> str:
    """Ключ, применяемый при проверке. Заглушка => fail-closed."""
    if _RELEASE_PUBKEY_HEX == _RELEASE_PUBKEY_PLACEHOLDER_HEX:
        raise RuntimeError(
            "release signing public key is not provisioned "
            "(see docs/release-verification.md); refusing unsigned artifacts")
    return _RELEASE_PUBKEY_HEX


def _release_verify(manifest_bytes: bytes, sig_bytes: bytes, expected_tag: str,
                    provided: dict, required: list) -> dict:
    """Полная проверка релиза: подпись манифеста Ed25519, строгий формат,
    точное совпадение версии с тегом релиза, наличие required-записей и
    совпадение SHA256 всех переданных файлов. Любое нарушение — ValueError.
    Возвращает разобранный манифест. Сначала вызывайте с provided={} ДО
    скачивания артефактов (подпись+формат+тег), затем сверяйте байты
    через _release_verify_artifact."""
    if len(sig_bytes) != 64:
        raise ValueError(f"signature file: bad length {len(sig_bytes)}")
    _ed25519_verify(_release_pubkey(), sig_bytes, manifest_bytes)
    manifest = _manifest_parse(manifest_bytes, expected_tag=expected_tag)
    for name in required:
        if name not in manifest["files"]:
            raise ValueError(f"manifest: required entry {name!r} missing")
    for name, data in (provided or {}).items():
        if name not in manifest["files"]:
            raise ValueError(f"manifest: unexpected entry {name!r}")
        digest = hashlib.sha256(data).hexdigest()
        if digest != manifest["files"][name]:
            raise ValueError(f"{name}: sha256 mismatch")
    return manifest


def _release_verify_artifact(manifest: dict, name: str, data: bytes) -> None:
    """Сверка СКАЧАННОГО артефакта с (уже проверенной) записью манифеста."""
    if name not in manifest["files"]:
        raise ValueError(f"manifest: unexpected entry {name!r}")
    digest = hashlib.sha256(data).hexdigest()
    if digest != manifest["files"][name]:
        raise ValueError(f"{name}: sha256 mismatch")



def _update_due(state, now) -> bool:
    try:
        last = float(state.get("last_check") or 0)
    except (TypeError, ValueError):
        return True
    return now - last >= UPDATE_CHECK_INTERVAL


def _update_state_load() -> dict:
    try:
        pth = _state_path("autoupdate.json")
        if pth.exists():
            d = json.loads(pth.read_text(encoding="utf-8"))
            if isinstance(d, dict):
                return d
    except Exception:
        pass
    return {}


def _update_state_stamp(now) -> None:
    try:
        pth = _state_path("autoupdate.json")
        pth.parent.mkdir(parents=True, exist_ok=True)
        pth.write_text(json.dumps({"last_check": now}), encoding="utf-8")
    except Exception:
        pass


def _autoupdate_error_path() -> Path:
    try:
        return _state_path("autoupdate-error.log")
    except Exception:
        return Path("autoupdate-error.log")


def _write_error_log(path, lines) -> Path:
    """Детали ошибок — только в файл; в консоль идёт лишь путь (см. вызовы)."""
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with open(path, "a", encoding="utf-8", errors="replace") as fh:
            fh.write(f"\n=== {stamp} ===\n")
            for ln in lines:
                fh.write(f"{ln}\n")
    except Exception:
        pass
    return path


def _read_with_deadline(resp, total) -> bytes:
    deadline = time.monotonic() + total
    chunks = []
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("read deadline exceeded")
        chunk = resp.read(65536)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def _fetch_latest_release(timeout=5, _open=None, _errlog=None):
    def _note(msg):
        if _errlog is not None:
            _errlog.append(msg)

    opener = _open or urllib.request.urlopen
    url = f"https://api.github.com/repos/{UPDATE_REPO}/releases/latest"
    req = urllib.request.Request(url, headers={
        "User-Agent": TOOL_NAME,
        "Accept": "application/vnd.github+json",
    })
    try:
        with opener(req, timeout=timeout) as resp:
            data = _read_with_deadline(resp, timeout)
        rel = json.loads(data.decode("utf-8", errors="replace"))
        if isinstance(rel, dict) and rel.get("tag_name"):
            return rel
        _note("api: response without tag_name")
    except Exception as e:
        _note(f"api: {e!r}")
    # Фолбэк без API-квоты: /releases/latest редиректит на /tag/<tag>.
    # Нужен пользователям за общими geo-прокси, где api.github.com ловит 403.
    try:
        req2 = urllib.request.Request(
            f"https://github.com/{UPDATE_REPO}/releases/latest",
            headers={"User-Agent": TOOL_NAME})
        with opener(req2, timeout=timeout) as resp:
            final = resp.geturl() or ""
        tag = final.rstrip("/").rsplit("/tag/", 1)[-1]
        if tag and tag != "latest":
            return {"tag_name": tag, "assets": [{
                "name": "agy-unlock-analog.exe",
                "browser_download_url":
                    f"https://github.com/{UPDATE_REPO}/releases/download/{tag}/agy-unlock-analog.exe",
            }]}
    except Exception as e:
        _note(f"fallback: {e!r}")
    return None


def _release_asset(release, name):
    if not isinstance(release, dict):
        return None
    for a in release.get("assets") or []:
        if isinstance(a, dict) and a.get("name") == name:
            return a
    return None


def _sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _download(url, dest, timeout=30, _open=None) -> bool:
    dest = Path(dest)
    opener = _open or urllib.request.urlopen
    try:
        req = urllib.request.Request(url, headers={"User-Agent": TOOL_NAME})
        with opener(req, timeout=timeout) as resp, open(dest, "wb") as fh:
            deadline = time.monotonic() + _DOWNLOAD_TOTAL_TIMEOUT
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError("download deadline exceeded")
                chunk = resp.read(65536)
                if not chunk:
                    break
                fh.write(chunk)
        return True
    except Exception:
        try:
            dest.unlink(missing_ok=True)
        except Exception:
            pass
        return False


def _download_bytes(url, max_bytes, timeout=30, _open=None) -> bytes:
    """Скачивание в память С ОГРАНИЧЕНИЕМ РАЗМЕРА и общим дедлайном.
    Нарушение любого лимита — исключение (вызов ставит install в отказ).
    Пустой ответ — тоже исключение: манифест/подпись не бывают пустыми."""
    opener = _open or urllib.request.urlopen
    req = urllib.request.Request(url, headers={"User-Agent": TOOL_NAME})
    chunks = []
    total = 0
    with opener(req, timeout=timeout) as resp:
        deadline = time.monotonic() + _DOWNLOAD_TOTAL_TIMEOUT
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("download deadline exceeded")
            chunk = resp.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(
                    f"download exceeds size limit ({total} > {max_bytes} bytes)")
            chunks.append(chunk)
    data = b"".join(chunks)
    if not data:
        raise ValueError("download: empty response")
    return data


def _install_py_update(data: bytes, dest, expected_core: str) -> bool:
    dest = Path(dest)
    try:
        text = data.decode("utf-8")
    except Exception:
        return False
    if f'VERSION = "{expected_core}-analog"' not in text:
        return False
    tmp = dest.with_name(dest.name + ".new" + str(os.getpid()))
    pyc = dest.with_name(tmp.name + ".pyc")
    try:
        tmp.write_bytes(data)
        py_compile.compile(str(tmp), cfile=str(pyc), doraise=True)
        if dest.exists():
            shutil.copy2(dest, dest.with_name(dest.name + ".bak"))
        os.replace(tmp, dest)
        return True
    except Exception:
        return False
    finally:
        for f in (tmp, pyc):
            try:
                f.unlink(missing_ok=True)
            except Exception:
                pass


def _install_exe_update(new_file, dest_exe) -> bool:
    dest_exe = Path(dest_exe)
    new_file = Path(new_file)
    old = dest_exe.with_name(dest_exe.name + ".old")
    try:
        if old.exists():
            old.unlink()
    except Exception:
        pass
    try:
        os.replace(dest_exe, old)
    except Exception:
        return False
    try:
        os.replace(new_file, dest_exe)
        return True
    except Exception:
        try:
            os.replace(old, dest_exe)
        except Exception:
            pass
        return False


def _self_path() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable)
    return Path(__file__)


def _cleanup_old_exe() -> None:
    if not getattr(sys, "frozen", False):
        return
    try:
        exe = Path(sys.executable)
        old = exe.with_name(exe.name + ".old")
        if old.exists():
            old.unlink()
    except Exception:
        pass


def _install_update(release, _open=None, _errlog=None) -> bool:
    """Установка обновления ТОЛЬКО после полной проверки релиза:
    подписанный манифест (Ed25519, ключ прошит в код), строгий формат,
    точное совпадание версии манифеста с тегом релиза, отказ даунгрейда,
    SHA256 артефакта из подписанного манифеста. Манифест и подпись лежат
    в git-дереве тега (raw.githubusercontent), поэтому работают и без
    GitHub API (гео-фолбэк), и для exe-пути. Digest из GitHub API больше
    НЕ является основанием доверия: это checksum из того же источника,
    подписью он не является. Любое нарушение — отказ."""
    def _fail(msg):
        if _errlog is not None:
            _errlog.append(msg)
        return False

    try:
        tag = release.get("tag_name") or ""
        latest_core = _tag_core(tag)  # строгий формат тега; иначе отказ
        current_core = _ver_core(VERSION)
        core = ".".join(str(x) for x in latest_core)
        if not latest_core > current_core:
            return _fail(f"downgrade refused: {tag} <= {VERSION}")
        opener = _open or urllib.request.urlopen
        raw = f"https://raw.githubusercontent.com/{UPDATE_REPO}/{tag}"
        manifest_bytes = _download_bytes(
            f"{raw}/manifest.txt", _RELEASE_MANIFEST_MAX_BYTES,
            _open=opener)
        sig_bytes = _download_bytes(
            f"{raw}/manifest.sig", _RELEASE_SIG_MAX_BYTES,
            _open=opener)
        if getattr(sys, "frozen", False):
            asset = _release_asset(release, "agy-unlock-analog.exe")
            url = (asset.get("browser_download_url") if asset else None) or \
                f"https://github.com/{UPDATE_REPO}/releases/download/{tag}/agy-unlock-analog.exe"
            name = "agy-unlock-analog.exe"
        else:
            url = f"{raw}/patcher.py"
            name = "patcher.py"
        # подпись + формат + точное совпадание tag — ДО скачивания артефакта
        try:
            manifest = _release_verify(manifest_bytes, sig_bytes, tag,
                                       provided={}, required=[name])
        except Exception as e:
            return _fail(f"release verification failed: {e}")
        if getattr(sys, "frozen", False):
            data = _download_bytes(url, _RELEASE_EXE_MAX_BYTES, _open=opener)
        else:
            data = _download_bytes(url, _RELEASE_PY_MAX_BYTES, _open=opener)
        try:
            _release_verify_artifact(manifest, name, data)
        except Exception as e:
            return _fail(f"{name} verification failed: {e}")
        if getattr(sys, "frozen", False):
            dest_exe = _self_path()
            tmp = dest_exe.with_name(dest_exe.name + ".new" + str(os.getpid()))
            try:
                tmp.write_bytes(data)
                if not _install_exe_update(tmp, dest_exe):
                    return _fail("exe replace failed")
            except Exception as e:
                return _fail(f"exe install failed: {e!r}")
            finally:
                try:
                    tmp.unlink(missing_ok=True)
                except Exception:
                    pass
            return True
        dest = _self_path()
        if not _install_py_update(data, dest, core):
            return _fail("patcher.py rejected (VERSION/compile check)")
        return True
    except Exception as e:
        return _fail(f"install: {e!r}")


def autoupdate_check(force=False, _open=None, _now=None) -> str:
    env = os.environ.get(UPDATE_ENV, "")
    if not force and env and env != "0":
        return "skipped"
    _cleanup_old_exe()
    now = time.time() if _now is None else _now
    if not force and not _update_due(_update_state_load(), now):
        return "skipped"
    errs = []
    release = _fetch_latest_release(_open=_open, _errlog=errs)
    _update_state_stamp(now)
    if not release:
        _write_error_log(_autoupdate_error_path(),
                         ["fetch latest release failed"] + errs)
        return "error"
    tag = release.get("tag_name") or ""
    try:
        latest_core = _tag_core(tag)      # строгий формат тега
        current_core = _ver_core(VERSION)
    except ValueError as e:
        # некорректный тег релиза — ошибка, а не «у вас всё свежее»
        _write_error_log(_autoupdate_error_path(),
                         [f"bad release tag {tag!r}: {e}"])
        return "error"
    if not latest_core > current_core:
        return "up-to-date"
    if _install_update(release, _open=_open, _errlog=errs):
        return f"updated {tag}"
    _write_error_log(_autoupdate_error_path(),
                     [f"install {tag} failed"] + errs)
    return "error"


def cmd_update() -> int:
    r = autoupdate_check(force=True)
    if r.startswith("updated "):
        print(f"[+] обновлено до {r[8:]}, перезапусти патчер")
        return 0
    if r == "up-to-date":
        print(f"[*] уже свежая версия {VERSION}")
        return 0
    print(f"[*] ошибка обновления, подробности: {_autoupdate_error_path()}")
    return 1


def main(argv=None):
    if sys.platform.startswith("win"):
        # schtasks отдаёт cp866/cp1251, errors="replace" даёт U+FFFD —
        # без этого print падал бы в cp1251-консоли
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = argparse.ArgumentParser(prog=TOOL_NAME, description="Analog Antigravity Unlock v2 (manager+cli+ide)")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("status", help="статус всех целей").add_argument("--path", default=None)
    p_u = sub.add_parser("unlock", help="пропатчить")
    p_u.add_argument("target", nargs="?", default="all", choices=["app", "manager", "cli", "ide", "all"])
    p_u.add_argument("--if-needed", action="store_true")
    p_u.add_argument("--path", default=None)
    p_u.add_argument("--no-plans", action="store_false", dest="plans",
                     help="не накладывать plans-гейт 2.40")
    p_r = sub.add_parser("restore", help="откатить")
    p_r.add_argument("target", nargs="?", default="all", choices=["app", "manager", "cli", "ide", "all"])
    p_r.add_argument("--path", default=None)
    p_sg = sub.add_parser("sign", help="macOS: переподписать после патча (лечит SIGKILL)")
    p_sg.add_argument("target", nargs="?", default="all", choices=["app", "manager", "cli", "ide", "all"])
    p_sg.add_argument("--path", default=None)
    p_d = sub.add_parser("daemon", help="фоновый автопатч")
    p_d.add_argument("op", nargs="?", default="status", choices=["install", "uninstall", "status", "run", "refresh"])
    p_d.add_argument("--poll", type=float, default=5.0)
    p_l = sub.add_parser("learn", help="переоткрыть гейты в новой сборке (диагностика + шаблоны)")
    p_l.add_argument("target", nargs="?", default="all", choices=["app", "manager", "cli", "ide", "all"])
    p_l.add_argument("--path", default=None)
    p_l.add_argument("--apply", action="store_true", help="сразу применить лучший кандидат")
    p_s = sub.add_parser("sigs", help="паки сигнатур: export|import|update")
    p_s.add_argument("op", nargs="?", default="export", choices=["export", "import", "update"])
    p_s.add_argument("--url", default=None)
    p_s.add_argument("--file", default=None)
    p_s.add_argument("--out", default=None)
    sub.add_parser("prune", help="снять демон")
    sub.add_parser("doctor", help="диагностика: патч, ошибки в логе LS, DNS-покрытие geo")
    sub.add_parser("version", help="версия")
    sub.add_parser("update", help="проверить и установить обновление патчера")
    p_pl = sub.add_parser("plans", help="ЭКСПЕРИМЕНТАЛЬНО: патч отказа unified sign-in (2.40)")
    p_pl.add_argument("--path", default=None)
    p_pl.add_argument("--check", action="store_true", help="только проверить применимость")
    args = ap.parse_args(argv)
    if args.cmd not in ("version", "update"):
        try:
            _r = autoupdate_check()
            if _r.startswith("updated "):
                print(f"[+] обновлено до {_r[8:]}, перезапусти патчер")
            elif _r == "error":
                print(f"[*] ошибка автообновления, подробности: {_autoupdate_error_path()}")
        except Exception as _e:
            _write_error_log(_autoupdate_error_path(),
                             [f"startup hook: {_e!r}", traceback.format_exc()])
            print(f"[*] ошибка автообновления, подробности: {_autoupdate_error_path()}")
    if args.cmd is None:
        interactive()
        return 0
    if args.cmd == "status":
        cmd_status(args.path)
        return 0
    if args.cmd == "unlock":
        return cmd_unlock(args.target, args.if_needed, args.path, args.plans)
    if args.cmd == "restore":
        return cmd_restore(args.target, args.path)
    if args.cmd == "sign":
        return cmd_sign(args.target, args.path)
    if args.cmd == "daemon":
        if args.op == "install":
            return daemon_install()
        if args.op == "uninstall":
            return daemon_uninstall()
        if args.op == "status":
            daemon_status()
            return 0
        if args.op in ("run", "refresh"):
            daemon_run(poll=args.poll, once=(args.op == "refresh"))
            return 0
    if args.cmd == "prune":
        return daemon_uninstall()
    if args.cmd == "learn":
        tgt = args.target
        return cmd_learn(tgt, args.path, apply=args.apply, auto=False)
    if args.cmd == "sigs":
        return cmd_sigs(args.op, args.url, args.file, args.out)
    if args.cmd == "version":
        print(f"{TOOL_NAME} {VERSION}")
        return 0
    if args.cmd == "update":
        return cmd_update()
    if args.cmd == "plans":
        return cmd_plans(args.path, args.check)
    if args.cmd == "doctor":
        return cmd_doctor()
    ap.print_help()
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyboardInterrupt, BrokenPipeError):
        raise SystemExit(130)
    except SystemExit:
        raise
    except Exception as e:
        try:
            print(f"[!] internal error: {type(e).__name__}: {e}")
            print(f"    version: {TOOL_NAME} {VERSION} on {sys.platform}")
            print("    send this text to the author - the file was left untouched")
        except Exception:
            pass
        raise SystemExit(2)
