#!/usr/bin/env python3
"""
Agysha - unlock Antigravity.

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
- MGR_X64_AUTH (hasValidAuth, OAP/QNIX, MIT):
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
- CLI_X64_BACKEND / CLI_X64_PLAN / CLI_ARM64_PLAN (MIT, opcodes):
    AuthResult проверяется в RCX (test rcx,rcx / cmp byte[rcx+8],0), а у
    checkConsumerPlanEligibility (CLI 1.5.28+) после флага идёт колбэк плана.
    fix: cmp byte[rcx+8],0 -> 90 90 90 90 @+18 (x64); LDRB W3,[X0,#8] ->
    MOV W3,#1 @+8 (arm64). В одном бинаре живут оба гейта, поэтому
    resolve_cli_gates() отдаёт СПИСОК и do_patch_cli применяет все сразу.
- ARM64 гейты: портированы из OAP V1.3.8 (GPL-3.0) / QNIX (MIT), локально
  проверить не на чем (нет ARM-бинарей) — помечены experimental.
- IDE JS (tolerant regex + QNIX single-replace):
    resetIsTierGCPTos()[ws][,;][ws](this|X.y...).isGoogleInternal -> true
- RENAME-гейт (подход confeden/Antigravity, 2026-11; код не копировался —
  переимплементация идеи из их публичного README):
    ineligible -> inexigible, одна длина, по всему файлу, ВСЕ вхождения
    (в 2.40 их 30). Кроме имён protobuf-полей это кодовые литералы вроде
    codeassistclient.ineligibleReasonsMatch, по которым клиент решает,
    показывать ли ineligible-экран. Не зависит от раскладки кода и
    архитектуры, поэтому служит страховкой, когда байтовые гейты не совпали.
    Хирургический вариант (только protobuf-поле) на живом 2.40 arm64
    отчитывался "patched" и НЕ снимал блокировку — так делать нельзя.
- ASAR (подход confeden): desktop >= 2.4 кладёт шелл в resources/app.asar.
  Читаем dist/main.js прямо из архива; если это модульный шелл v2.4+
  (./languageServer + ./ipcHandlers, без легаси auth-строк) — auth уже в
  language_server и JS-патч не нужен вовсе; если старый — распаковываем
  app.asar в resources/app (Electron предпочитает каталог) и архив
  переименовываем в .bak. Откат возвращает как было.
- Новые цели: language_server* с платформенными суффиксами в
  extensions/antigravity/bin; IDE 2.6.0 качает бэкенд в ~/.gemini/bin.
- doctor: три разных вердикта вместо одного — отказ по региону, 402 Payment
  Required на oauth2.googleapis.com/token (вердикт Google по аккаунту, не DNS)
  и мёртвый релей (DNS отвечает, TCP:443 нет). Домены входа (oauth2/accounts/
  www) в норме идут в настоящий Google: geo-провайдеры подменяют только
  API-домены, вход намеренно не трогают (иначе висит сплэш IDE), подмена
  ломает вход.

Переименование https_proxy -> AGYSHA_PROX (у confeden то же с их AG_LS_PROXY;
имя своё, чтобы не конфликтовать) применяет только режим net: переменную читает
исключительно пропатченный language_server, и указывает она на наш роутер
127.0.0.1:17890. Без включённого net литерал не трогается — одно лишь
переименование ломало бы чтение lowercase https_proxy на Linux.

Атрибуция: байт-сигнатуры MGR/CLI/ARM/IDE — AvenCores Open AG Patcher
(GPL-3.0) / QNIX-Dev eligibility-antigravity-patcher (MIT); подходы
rename/asar/new-arch —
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
import struct
import sys
import time
import traceback
import urllib.request
from pathlib import Path

VERSION = "2.4.13"
TOOL_NAME = "agysha"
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

    def __init__(self, sig, patched, fixes, desc="", arch=None, name=""):
        self.sig = re.compile(sig, re.S)
        self.patched = re.compile(patched, re.S)
        self.fixes = list(fixes)  # [(delta:int, bytes)]
        self.desc = desc
        self.arch = arch  # None = любая
        self.name = name or "cli"  # ключ в отчёте scan_cli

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


# -- manager x64 hasValidAuth (OAP V1.3.8 / QNIX) --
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
            if pos + len(orig) <= re_:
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


def _elig_layout_at(data: bytes, off: int):
    """Раскладка elig по префиксу в точке кандидата (None — не начало гейта)."""
    if data[off:off + 2] == b"\x7f\x09":
        return elig_layout("v2")
    if data[off:off + 6] == b"\x7f\x0d\x0f\x1f\x40\x00":
        return elig_layout("v1")
    return None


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

# -- cli x64 backend (RCX, CLI 1.5.2x+) --
# AuthResult едет не в RAX, а в RCX: test rax,rax; jne err; test rcx,rcx; je nil;
# cmp byte[rcx+8],0; jne ineligible; mov rax,rcx; call IneligibilityFromResult.
# Флаг сравнивается в RCX (+18), поэтому старые CLI_X64_* его не видят.
CLI_X64_BACKEND = Gate(
    rb"\x48\x85\xc0\x0f\x85....\x48\x85\xc9\x0f\x84....\x80\x79\x08\x00"
    rb"\x0f\x85....\x48\x89\xc8\x90?\xe8....",
    rb"\x48\x85\xc0\x0f\x85....\x48\x85\xc9\x0f\x84....\x90\x90\x90\x90"
    rb"\x0f\x85....\x48\x89\xc8\x90?\xe8....",
    [(18, b"\x90\x90\x90\x90")],
    desc="auth gate off (cli x64 backend/rcx)",
    arch="x64",
    name="cli-backend",
)

# -- cli x64 plan eligibility (checkConsumerPlanEligibility, CLI 1.5.28+) --
# Тот же префикс, но после флага идёт колбэк плана (mov rdx,[rsp+..]; call rax;
# test al,al; jne skip) и call IneligibilityFromResult. Это ровно тот отказ
# license_required/plans, который мы снимаем переименованием строки: кодовый
# патч — независимая страховка, если строка в новой сборке переименована.
CLI_X64_PLAN = Gate(
    rb"\x48\x85\xc0\x0f\x85....\x48\x85\xc9\x0f\x84....\x80\x79\x08\x00"
    rb"\x0f\x85....\x48\x8b\x94\x24....\x48\x8b\x02\xff\xd0\x90?\x84\xc0"
    rb"\x0f\x85....\x48\x8b\x84\x24....\x90?\xe8....",
    rb"\x48\x85\xc0\x0f\x85....\x48\x85\xc9\x0f\x84....\x90\x90\x90\x90"
    rb"\x0f\x85....\x48\x8b\x94\x24....\x48\x8b\x02\xff\xd0\x90?\x84\xc0"
    rb"\x0f\x85....\x48\x8b\x84\x24....\x90?\xe8....",
    [(18, b"\x90\x90\x90\x90")],
    desc="plan eligibility off (cli x64 1.5.28+)",
    arch="x64",
    name="cli-plan",
)

# -- manager arm64 (OAP/QNIX; experimental — ARM-бинарей под рукой нет) --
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

# -- cli arm64 plan gate (checkConsumerPlanEligibility, ARM64) --
# Тот же вход (CBNZ X1; CBZ X0), но флаг в W3, дальше колбэк (BLR X0) и BL
# IneligibilityFromResult. MOV W3,#1 вместо LDRB W3,[X0,#8] — ниловую и
# ошибочную ветки не трогаем.
CLI_ARM64_PLAN = Gate(
    rb"[\x01\x21\x41\x61\x81\xa1\xc1\xe1]..\xb5[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4"
    rb"\x03\x20\x40\x39[\x03\x23\x43\x63\x83\xa3\xc3\xe3].[\x00-\x07]\x37"
    rb"........\x00\x00\x3f\xd6"
    rb"[\x00\x20\x40\x60\x80\xa0\xc0\xe0].[\x00-\x07]\x37.......[\x94-\x97]",
    rb"[\x01\x21\x41\x61\x81\xa1\xc1\xe1]..\xb5[\x00\x20\x40\x60\x80\xa0\xc0\xe0]..\xb4"
    rb"\x23\x00\x80\x52[\x03\x23\x43\x63\x83\xa3\xc3\xe3].[\x00-\x07]\x37"
    rb"........\x00\x00\x3f\xd6"
    rb"[\x00\x20\x40\x60\x80\xa0\xc0\xe0].[\x00-\x07]\x37.......[\x94-\x97]",
    [(8, b"\x23\x00\x80\x52")],
    desc="plan eligibility off (cli arm64, experimental)",
    arch="arm64",
    name="cli-plan",
)

# Порядок важен: V2 (самый специфичный) до V1 — иначе V1 матчит тот же сайт.
CLI_GATES_X64 = (CLI_X64_V2, CLI_X64_V1, CLI_X64_BACKEND, CLI_X64_PLAN)
CLI_GATES_ARM64 = (CLI_ARM64, CLI_ARM64_PLAN)


def resolve_cli_gates(data: bytes, ranges, arch):
    """Все совпавшие гейты CLI: [(name, state, offset, gate)].

    В 1.5.28+ в одном бинаре живут ДВА гейта — логин и план. Прежний код брал
    первый совпавший, поэтому план оставался закрытым. Дубли по смещению
    отбрасываются (V1 матчит тот же сайт, что V2).
    """
    if arch == "arm64":
        cands = CLI_GATES_ARM64
    elif arch == "x64":
        cands = CLI_GATES_X64
    elif arch is None:
        cands = CLI_GATES_X64 + CLI_GATES_ARM64
    else:
        cands = ()
    out = []
    for g in cands:
        try:
            st, off = g.state(data, ranges)
        except SigAmbiguous as e:
            # Не падаем трейсбеком в status/doctor: неоднозначность — состояние.
            out.append((g.name, f"ambiguous:{e}", None, g))
            continue
        except SigError:
            continue
        if any(off == o for _n, _s, o, _g in out):
            continue
        out.append((g.name, st, off, g))
    if not out:
        raise SigError("cli: сигнатура не найдена (неподдерживаемая версия?)")
    return out


def _apply_cli_gates(data: bytes, gates) -> bytes:
    """Применяет фиксы всех unpatched-гейтов. Идемпотентно."""
    out = bytes(data)
    for _name, st, off, g in gates:
        if st != "unpatched":
            continue
        out = _apply_fixes(out, off, g.fixes)
    return out


def _cli_summary(gates) -> str:
    """patched|unpatched|partial-...|ambiguous|unknown по списку гейтов CLI."""
    if not gates:
        return "unknown"
    if any(str(g[1]).startswith("ambiguous") for g in gates):
        return "ambiguous-" + "+".join(f"{g[0]}={g[1]}" for g in gates)
    states = {g[1] for g in gates}
    if states == {"patched"}:
        return "patched"
    if states == {"unpatched"}:
        return "unpatched"
    if "patched" in states or "unpatched" in states:
        return "partial-" + "+".join(f"{g[0]}={g[1]}" for g in gates)
    return "unknown"


# -- ide main.js (tolerant regex + QNIX single-replace) --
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

def asar_read_entry_ex(asar: Path, rel_path: str) -> tuple[bytes | None, str | None]:
    """Читает файл из app.asar без распаковки. rel_path — через '/'.

    Возвращает (data, error). error: None | locked | missing | read-error:* |
    bad-archive:* | entry-missing. Отличать locked от entry-missing важно:
    при запущенном Antigravity архив бывает занят и «main.js не найден» врёт."""
    import time
    last = None
    for attempt in range(3):
        try:
            import json as _json
            with asar.open("rb") as f:
                head = f.read(16)
                if len(head) != 16:
                    return None, "bad-archive: header too short"
                _u1, header_size, _u2, json_size = struct.unpack("<IIII", head)
                if json_size <= 0 or header_size <= 0:
                    return None, "bad-archive: bad header"
                tree = _json.loads(f.read(json_size).decode("utf-8"))
                node = tree
                for part in rel_path.split("/"):
                    if not isinstance(node, dict):
                        return None, "entry-missing"
                    node = node.get("files", {}).get(part)
                # каталоги полезной нагрузки не несут; unpacked лежат на диске рядом
                if not isinstance(node, dict) or "files" in node or node.get("unpacked"):
                    return None, "entry-missing"
                if "offset" not in node or "size" not in node:
                    return None, "entry-missing"
                f.seek(8 + header_size + int(node["offset"]))
                data = f.read(int(node["size"]))
                if len(data) != int(node["size"]):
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


def asar_extract(asar: Path, app_dir: Path) -> str | None:
    """Распаковывает app.asar в resources/app и переименовывает архив в .bak.

    Electron предпочитает resources/app, если каталог есть, поэтому патчить
    можно распакованное, а .bak — исходное состояние. На любой ошибке
    недописанный каталог удаляется, архив не трогается. None — ок."""
    if app_dir.exists():
        return None
    try:
        import json as _json
        with asar.open("rb") as f:
            head = f.read(16)
            if len(head) != 16:
                raise ValueError("asar header too short")
            _u1, header_size, _u2, json_size = struct.unpack("<IIII", head)
            if json_size <= 0 or header_size <= 0:
                raise ValueError("bad asar header")
            tree = _json.loads(f.read(json_size).decode("utf-8"))
            base = 8 + header_size

            def walk(node: dict, dest: Path) -> None:
                for name, child in node.get("files", {}).items():
                    p = dest / name
                    if child.get("unpacked"):
                        continue  # лежат рядом в app.asar.unpacked
                    if "files" in child:
                        walk(child, p)
                        continue
                    f.seek(base + int(child["offset"]))
                    remaining = int(child["size"])
                    p.parent.mkdir(parents=True, exist_ok=True)
                    with p.open("wb") as out:
                        while remaining > 0:
                            chunk = f.read(min(remaining, 1 << 20))
                            if not chunk:
                                raise ValueError("asar truncated")
                            out.write(chunk)
                            remaining -= len(chunk)

            walk(tree, app_dir)
    except (OSError, ValueError, KeyError, UnicodeError) as e:
        shutil.rmtree(app_dir, ignore_errors=True)
        return f"asar-extract-error: {e}"
    unpacked = asar.with_name(asar.name + ".unpacked")
    if unpacked.is_dir():
        try:
            shutil.copytree(unpacked, app_dir, dirs_exist_ok=True)
        except OSError as e:
            shutil.rmtree(app_dir, ignore_errors=True)
            return f"asar-unpacked-copy-error: {e}"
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
# PE не меняются, откат из .agybak байт-в-байт. Независим от раскладки кода
# и архитектуры (x64/arm64), поэтому страхует байтовые гейты на сборках, где
# код уехал. Ищется по всему файлу: литералы живут и в кодовых, и в данных
# секциях.
#
# Переименовывается КАЖДОЕ вхождение, а не только имена protobuf-полей.
# Замерено на живом отчёте с macOS 2.40 arm64: хирургический фильтр (3
# вхождения из 30) давал «patched», клиент печатал reason=inexigible и всё
# равно получал серверный отказ. Блокировку сняло только переименование всех
# 30 вхождений — включая кодовый литерал
# `codeassistclient.ineligibleReasonsMatch`, по которому клиент решает,
# показывать ли ineligible-экран. Тот же приём (10 байт -> 10 байт) лежит в
# основе рабочего Rust-патчера; фильтр «только поле» был ошибкой.
RENAME_FROM = b"ineligible"
RENAME_TO = b"inexigible"

# Второй гейт того же типа (2.40): поле license_required/licenseRequired
# приходит от сервера и превращается в failure_kind=license_required.
# Замены равной длины, чтобы не сдвинуть смещения и не сломать откат.
LICENSE_RENAME_FROM = b"license_required"
LICENSE_RENAME_TO = b"licenxe_required"
LICENSE_JSON_FROM = b"licenseRequired"
LICENSE_JSON_TO = b"licenxeRequired"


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
                 to: bytes = RENAME_TO) -> tuple[str, int]:
    """('patched'|'unpatched'|'partial'|'unknown', сколько вхождений).

    unknown = ни того, ни другого слова: сборка, где поле переехало или
    названо иначе. Для байтовых гейтов это не приговор — считаем N/A.

    Считаем все вхождения литерала: гейт переименовывает их все."""
    n_from = len(_scan_rename_offsets(data, pattern))
    n_to = data.count(to)
    if n_from and n_to:
        return ("partial", n_from + n_to)
    if n_to:
        return ("patched", n_to)
    if n_from:
        return ("unpatched", n_from)
    return ("unknown", 0)


def _apply_rename(data: bytes, pattern: bytes = RENAME_FROM,
                  to: bytes = RENAME_TO) -> tuple[bytes, int]:
    """Переименовывает каждое вхождение литерала (10 байт -> 10 байт).

    Смещения и размер файла не меняются, откат из бэкапа байт-в-байт."""
    offsets = _scan_rename_offsets(data, pattern)
    if not offsets:
        return data, 0
    ba = bytearray(data)
    for off in offsets:
        ba[off:off + len(pattern)] = to
    return bytes(ba), len(offsets)


def license_rename_state(data: bytes) -> tuple[str, int]:
    s1, n1 = rename_state(data, LICENSE_RENAME_FROM, LICENSE_RENAME_TO)
    s2, n2 = rename_state(data, LICENSE_JSON_FROM, LICENSE_JSON_TO)
    # unknown по одному написанию — нейтрален: сборка может нести только
    # license_required или только licenseRequired. Раньше patched+unknown
    # уходил в вечный partial и unlock после патча падал в verify-failed.
    known = [s for s in (s1, s2) if s != "unknown"]
    if not known:
        return ("unknown", 0)
    if all(s == "patched" for s in known):
        return ("patched", n1 + n2)
    if all(s == "unpatched" for s in known):
        return ("unpatched", n1 + n2)
    return ("partial", n1 + n2)


def _apply_license_rename(data: bytes) -> tuple[bytes, int]:
    new, n1 = _apply_rename(data, LICENSE_RENAME_FROM, LICENSE_RENAME_TO)
    new, n2 = _apply_rename(new, LICENSE_JSON_FROM, LICENSE_JSON_TO)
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
    это даёт рассинхрон вида между powershell и python, поэтому только fallback.
    В exe-сборке путь скрипта — временный каталог распаковки (_MEI…), он
    исчезает при выходе: состояние берём рядом с exe."""
    if getattr(sys, "frozen", False):
        here = Path(sys.executable).resolve().parent
    else:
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


def _validate_sigpack_gates(gates) -> dict:
    """Схема пака: {name: {template: hex, volatile: [int]}}. Бросает ValueError
    на любом отклонении — битый/враждебный пак не должен попадать в сканеры."""
    if not isinstance(gates, dict):
        raise ValueError("gates must be an object")
    for name, e in gates.items():
        if not isinstance(name, str) or not isinstance(e, dict):
            raise ValueError(f"gate {name!r}: malformed entry")
        tmpl_s = e.get("template")
        if not isinstance(tmpl_s, str) or not tmpl_s.strip():
            raise ValueError(f"gate {name}: missing template")
        try:
            tmpl, _wild = _hex_parse(tmpl_s)
        except ValueError:
            raise ValueError(f"gate {name}: bad template hex")
        if len(tmpl) < 8:
            raise ValueError(f"gate {name}: template too short ({len(tmpl)} bytes)")
        vol = e.get("volatile", [])
        if not isinstance(vol, (list, tuple)) or any(
                not isinstance(v, int) or isinstance(v, bool) or v < 0 or v >= len(tmpl)
                for v in vol):
            raise ValueError(f"gate {name}: bad volatile offsets")
    return gates


def _load_local_templates() -> dict:
    try:
        import json
        p = _local_pack_path()
        if p.exists():
            d = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(d, dict) and d.get("format") == SIGPACK_FORMAT:
                return _validate_sigpack_gates(d.get("gates", {}))
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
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
        try:
            d = json.loads(Path(infile).read_text(encoding="utf-8"))
            if not isinstance(d, dict) or d.get("format") != SIGPACK_FORMAT or "gates" not in d:
                print("[!] плохой формат пака")
                return 2
            _validate_sigpack_gates(d["gates"])
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as e:
            print(f"[!] плохой пак: {e}")
            return 2
        _save_local_templates(d["gates"])
        print(f"[+] активировано гейтов: {len(d['gates'])} -> {_local_pack_path()}")
        return 0
    if op == "update":
        if not url:
            print("[!] нужен --url https://.../signatures.json")
            return 2
        try:
            with urllib.request.urlopen(url, timeout=30) as r:
                d = json.loads(r.read().decode("utf-8"))
            if not isinstance(d, dict) or d.get("format") != SIGPACK_FORMAT or "gates" not in d:
                print("[!] плохой формат пака")
                return 2
            _validate_sigpack_gates(d["gates"])
        except Exception as e:
            print(f"[!] плохой пак: {e}")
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
    if gname == "mgr_x64_elig":
        # Свой шаблон под раскладку кандидата (как в cmd_learn): единый
        # v1-шаблон на сжатой v2 (2.29+) даёт мусорный скор и мёртвый fallback.
        ranked = []
        for s in (elig_gate_start(data, c) for c in enum_fn(data, ranges)):
            if s is None:
                continue
            lay = _elig_layout_at(data, s)
            if lay is None:
                continue
            tmpl = bytes(b if b is not None else 0 for b in lay["orig"])
            if not _in_ranges(s, len(tmpl), ranges):
                continue
            vol = {i for i, b in enumerate(lay["orig"]) if b is None}
            vol |= set(range(lay["off1"], lay["off1"] + ELIG_LEN1)) | {lay["off2"], lay["off2"] + 1}
            ranked.append((_score_window(data[s:s + len(tmpl)], tmpl, vol), s))
        ranked.sort(reverse=True)
        if not ranked:
            return None
        best, second = ranked[0][0], (ranked[1][0] if len(ranked) > 1 else 0.0)
        if best >= TMPL_THRESH and (len(ranked) == 1 or best - second >= TMPL_MARGIN):
            return ranked[0][1], "template-layout"
        return None
    tmpl, vol, src = _effective_template(gname)
    if not tmpl:
        return None
    cands = enum_fn(data, ranges)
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
    cover = GATE_COVER.get(gname, frozenset())
    if gname == "mgr_x64_auth":
        if data[off:off + 6] == AUTH_FIX:
            return "patched"
    elif gname == "mgr_x64_elig":
        layout = _elig_layout_at(data, off)
        if layout is not None:
            off1, off2 = layout["off1"], layout["off2"]
            if data[off + off1:off + off1 + ELIG_LEN1] == ELIG_FIX1 \
                    and data[off + off2:off + off2 + 1] == bytes([ELIG_FIX2]):
                return "patched"
            # Покрытие фиксов — по своей раскладке, а не v1-константа GATE_COVER.
            cover = frozenset(range(off1, off1 + ELIG_LEN1)) | {off2}
    tmpl, vol, _ = _effective_template(gname)
    if gname == "mgr_x64_elig":
        lay = _elig_layout_at(data, off)
        if lay is not None:
            tmpl = bytes(b if b is not None else 0 for b in lay["orig"])
            vol = tuple(i for i, b in enumerate(lay["orig"]) if b is None)
    if _skeleton_ok(data, off, tmpl, vol, cover):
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


def _fixes_for(gname: str, via: str | None = None, data: bytes | None = None,
               off: int | None = None):
    if gname == "mgr_x64_auth":
        return MGR_X64_AUTH.fixes
    if gname == "mgr_x64_elig":
        # Раскладку определяет байт в точке кандидата, а не суффикс via:
        # для via="template-local" rsplit давал "local" -> v1-офсеты (9/41)
        # на v2-бинаре, т.е. запись в чужой код.
        layout = None
        if data is not None and off is not None:
            layout = _elig_layout_at(data, off)
        if layout is None:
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
                        ".asar.bak", ".preplansbak", ".preplansbak.prev", ".bak", ".orig"))
            or ".agtmp." in n)


def _dedup(paths):
    seen, out = set(), []
    for p in paths:
        if not p or not p.is_file() or _is_junk_name(p):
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


def _target_groups() -> dict[str, list[Path]]:
    """Все найденные копии по типам, в порядке обнаружения (свежие первыми).

    find_all_targets() отдаёт по одному пути на тип: на машине с двумя
    установками (старая + 2.6.0) вторая молча пропадала из status, и
    выглядело, будто патчер её не видит (#2). Здесь копии сохраняются все,
    дубли (один файл через разные glob-паттерны) схлопываются по реальному
    пути.
    """
    raw = {"manager": find_manager_bins(),
           "cli": find_cli_bins(),
           "ide": find_ide_mains()}
    out: dict[str, list[Path]] = {}
    for kind, paths in raw.items():
        seen, uniq = set(), []
        for p in paths:
            # На macOS ФС регистронезависимая: один и тот же файл приходит
            # как Contents/Resources и Contents/resources, а resolve() регистр
            # не канонизирует. Поэтому личность — inode, а не строка пути.
            try:
                st = p.stat()
                key = (st.st_dev, st.st_ino)
            except OSError:
                key = ("path", os.path.normcase(str(p)))
            if key in seen:
                continue
            seen.add(key)
            uniq.append(p)
        out[kind] = uniq
    return out


# ----------------------------------------------------- scan ---

def _summarize_gate_results(results: dict) -> str:
    """Aggregate gate states identically for manager and CLI scans."""
    if not results:
        return "unknown"
    states = {value[0] for value in results.values()}
    if states == {"patched"}:
        return "patched"
    if states == {"unpatched"}:
        return "unpatched"
    prefix = "ambiguous" if any(str(state).startswith("ambiguous") for state in states) else "partial"
    details = "+".join(f"{name}={value[0]}" for name, value in sorted(results.items()))
    return f"{prefix}-{details}"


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
    return (_summarize_gate_results(results), results, {})


def scan_cli(path: Path):
    try:
        data = path.read_bytes()
    except OSError:
        return ("not-found", {}, {})
    try:
        ranges, arch = exec_info(path)
    except (OSError, ValueError):
        return ("unknown", {}, {})
    try:
        gates = resolve_cli_gates(data, ranges, arch)
    except (SigError, SigAmbiguous):
        gates = []
    results = {}
    for name, st, off, _g in gates:
        results[name] = (st, off)
    rst, _n = rename_state(data)
    if rst != "unknown":
        results["rename"] = (rst, None)
    return (_summarize_gate_results(results), results, {})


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


def _looks_patched(target: Path) -> bool:
    """True, если цель уже (частично) пропатчена: pristine-бэкап из неё не сделать."""
    name = target.name.lower()
    for suffix in (".agybak.prev", ".agybak"):
        if name.endswith(suffix):
            name = name[:-len(suffix)]
            break
    try:
        scanners = (scan_ide,) if name.endswith((".js", ".asar")) else (scan_manager, scan_cli)
        for scanner in scanners:
            st = scanner(target)[0]
            if st == "patched" or st.startswith("partial"):
                return True
    except Exception:
        return False
    return False


def _copy_atomic(src: Path, dst: Path) -> None:
    """Копия через temp+replace: оборванная запись не оставит битый dst."""
    tmp = dst.with_name(dst.name + f".{os.getpid()}.agtmp")
    try:
        shutil.copy2(src, tmp)
        os.replace(tmp, dst)
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass


def _ensure_backup(target: Path) -> str | None:
    """Создаёт/обновляет .agybak. Возвращает None или текст ошибки.

    Ротация — только когда цель выглядит pristine (апдейтер поставил новый
    бинарь): если цель уже патчена нами/старой версией, существующий .agybak
    не трогаем, иначе pristine туда затёрся бы пропатченными байтами и
    restore врал бы «restored»."""
    bp = backup_path_for(target)
    try:
        if bp.exists():
            a = sha8(bp)
            b = sha8(target)
            if a == b:
                return None
            if _looks_patched(target):
                return None
            prev = target.with_name(target.name + ".agybak.prev")
            try:
                if prev.exists():
                    prev.unlink()
                bp.rename(prev)
            except OSError as e:
                return f"backup-error: {e}"
            _copy_atomic(target, bp)
            return None
        _copy_atomic(target, bp)
        return None
    except OSError as e:
        import errno as _errno
        if sys.platform == "darwin" and getattr(e, "errno", None) in (_errno.EPERM, _errno.EACCES):
            if _mac_ensure_writable(target):
                try:
                    _copy_atomic(target, bp)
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
        f"    2. Try running with sudo: sudo {TOOL_NAME} unlock all\n"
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
    """Успех патча/проверки, но не «пропатчено, а подпись сломана» и не
    «основное ок, а plans записать не удалось»."""
    return (res.startswith(("patched", "already-patched", "new-arch"))
            and "sign-error" not in res
            and "plans-error" not in res)


def _apply_fixes(data: bytes, off: int, fixes) -> bytes:
    ba = bytearray(data)
    for delta, blob in fixes:
        # Срез за EOF в bytearray молча удлиняет файл — запрещаем явно.
        if off < 0 or delta < 0 or off + delta + len(blob) > len(ba):
            raise ValueError(f"fix out of bounds: off={off} delta={delta} len={len(blob)}")
        ba[off + delta: off + delta + len(blob)] = blob
    return bytes(ba)


def _rollback_from_backup(target: Path) -> bool:
    """Откат только что записанного патча из .agybak при verify-failed."""
    bp = backup_path_for(target)
    if not bp.exists():
        return False
    try:
        werr = _mac_write(target, bp.read_bytes())
    except OSError:
        return False
    return werr is None


def _verify_failed(target: Path, st2: str) -> str:
    suffix = ";rolled-back" if _rollback_from_backup(target) else ";rollback-failed"
    return f"verify-failed:{st2}{suffix}" if st2 else f"verify-failed{suffix}"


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
    if status in ("locked", "verify-failed"):
        return f"{base};plans-error:{status}"
    return base


def _plans_then_finalize(target_path: Path, base: str) -> str:
    """plans поверх уже пропатченного: если байты plans изменились,
    переподписываем после записи (на macOS подпись обязана покрывать
    итоговые байты, а не промежуточные)."""
    res = _unlock_plans_after(target_path, base)
    if res == f"{base};plans":
        serr = _mac_finalize(target_path)
        if serr:
            res = f"{res}:{serr}"
    return res


def do_unlock(target_path: Path, if_needed: bool = False, plans: bool = True) -> str:
    st, res, _ = scan_manager(target_path)
    if st == "not-found":
        return "not-found"
    if st == "patched":
        base = _already_patched(target_path)
        return _plans_then_finalize(target_path, base) if plans else base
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
                 for d, b in _fixes_for("mgr_x64_elig", resolved["elig"][2], data, off)]
    rename_needed = rename_state(data)[0] in ("unpatched", "partial")
    license_needed = license_rename_state(data)[0] in ("unpatched", "partial")
    if not jobs and not rename_needed and not license_needed:
        if if_needed:
            base = _already_patched(target_path)
            return _plans_then_finalize(target_path, base) if plans else base
        return "pattern-not-found:no-unpatched-gates"
    for _off, _fixes, _d in jobs:
        for _delta, _blob in _fixes:
            if _off < 0 or _delta < 0 or _off + _delta + len(_blob) > len(data):
                return "pattern-not-found:fix-out-of-bounds"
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
        return _verify_failed(target_path, st2)
    if plans:
        # plans пишется ДО finalize: переподпись macOS должна покрывать
        # уже итоговые байты, иначе AMFI убьёт процесс на старте.
        base = _unlock_plans_after(target_path, "patched")
        serr = _mac_finalize(target_path)
        return f"{base}:{serr}" if serr else base
    serr = _mac_finalize(target_path)
    return "patched" if not serr else f"patched:{serr}"


def do_patch_cli(target_path: Path) -> str:
    try:
        data = target_path.read_bytes()
        ranges, arch = exec_info(target_path)
    except OSError as e:
        return f"read-error: {e}"
    try:
        gates = resolve_cli_gates(data, ranges, arch)
        last = "no-gate-matched"
    except (SigError, SigAmbiguous) as e:
        gates, last = [], str(e)
    rename_needed = rename_state(data)[0] in ("unpatched", "partial")
    pending = [g for g in gates if g[1] == "unpatched"]
    amb = [g[0] for g in gates if str(g[1]).startswith("ambiguous")]
    if amb:
        return f"pattern-not-found:ambiguous:{'+'.join(amb)}"
    if not pending and not rename_needed:
        return _already_patched(target_path) if gates else f"pattern-not-found:{last}"
    # A rename-only build shares the same write/verify transaction as byte gates.
    rename_only = not gates
    if _locked_win(target_path):
        return "locked: close Antigravity CLI first (file is busy), then retry"
    err = _ensure_backup(target_path)
    if err:
        return err
    new = _apply_cli_gates(data, pending)
    if rename_needed:
        new, _cnt = _apply_rename(new)
    werr = _mac_write(target_path, new)
    if werr:
        return werr
    st2 = scan_cli(target_path)[0]
    if st2 != "patched":
        return _verify_failed(target_path, "" if rename_only else st2)
    serr = _mac_finalize(target_path)
    base = "patched (rename)" if rename_only else "patched"
    return base if not serr else f"{base}:{serr}"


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
        return _verify_failed(target_path, "")
    serr = _mac_finalize(target_path)
    return "patched" if not serr else f"patched:{serr}"


def do_restore(target_path: Path) -> str:
    if target_path.suffix == ".asar":
        return asar_restore(target_path)
    bp = backup_path_for(target_path)
    prev = target_path.with_name(target_path.name + ".agybak.prev")
    # Бэкап мог быть ротирован старой версией патчера в уже патченый:
    # pristine-копия тогда лежит в .prev — предпочитаем её.
    if prev.exists() and (not bp.exists() or (_looks_patched(bp) and not _looks_patched(prev))):
        bp = prev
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
    if _looks_patched(target_path):
        return "restored-still-patched: бэкап сам оказался пропатченным"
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


def _scan_target(kind: str, path: Path):
    """Dispatch at call time so scanner substitutions stay effective."""
    scanner = {"manager": scan_manager, "cli": scan_cli, "ide": scan_ide}[kind]
    status, results, info = scanner(path)
    if kind == "cli" and isinstance(results, tuple):
        results = results[1]  # Legacy CLI result shape.
    return status, results, info


def _patch_target(kind: str, path: Path, if_needed: bool = False, plans: bool = True) -> str:
    if kind == "manager":
        return do_unlock(path, if_needed=if_needed, plans=plans)
    if kind == "cli":
        return do_patch_cli(path)
    return do_patch_ide(path)


def cmd_status(explicit: str | None = None):
    if explicit:
        p = Path(explicit)
        kind = _detect_kind(p)
        st, res, _ = _scan_target(kind, p)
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
    groups = _target_groups()
    labels = {"manager": "Antigravity 2.0 (language_server)", "cli": "Antigravity CLI (agy)",
              "ide": "Antigravity IDE (main.js)", "app": None}
    for name in ("manager", "cli", "ide"):
        paths = groups.get(name) or []
        if not paths:
            print(f"— {labels[name]}: не найдено")
            continue
        p = paths[0]
        st, res, _ = _scan_target(name, p)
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
        if len(paths) > 1:
            print(f"    ещё копий {labels[name]}: {len(paths) - 1} "
                  f"(unlock all патчит только свежую; остальные — через --path)")
            for q in paths[1:]:
                print(f"      {q}")
    print()
    if _net_state_load().get("enabled"):
        print(f"Подсказка: обход включён — вердикт Google показывает `{TOOL_NAME} net status`.")
    else:
        print(f"Подсказка: клиентский патч не снимает серверный отказ по региону — "
              f"`{TOOL_NAME} net auto`.")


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
        res = _patch_target(kind, p, if_needed=if_needed, plans=plans)
        print(f"[*] {kind}: {p}\n    -> {res}")
        return 0 if patch_ok(res) else 1
    if not tmap:
        print(f"[!] цель не найдена: {sel} (попробуй --path PATH)")
        return 2
    rc = 0
    for name, path in tmap.items():
        print(f"[*] {name}: {path}")
        res = _patch_target(name, path, if_needed=if_needed, plans=plans)
        print(f"    -> {res}")
        if not patch_ok(res):
            rc = 1
    _net_reapply_after_patch()
    if not explicit and sel in ("all", "app"):
        groups = _target_groups()
        extra = [(k, q) for k in ("manager", "cli", "ide")
                 for q in (groups.get(k) or [])[1:]]
        if extra:
            print("\n[!] Найдены другие копии — unlock all их не трогает, "
                  "патчь явно:")
            for kind, q in extra:
                print(f"    {kind}: {q}")
                print(f"      --path \"{q}\"")
    return rc


def _restore_ok(result: str) -> bool:
    return result in ("restored", "restored-asar") or result.startswith("restored-from-alt:")


def cmd_restore(sel: str, explicit: str | None):
    if explicit:
        res = do_restore(Path(explicit))
        print(f"[*] custom: {explicit}\n    -> {res}")
        return 0 if _restore_ok(res) else 1
    tmap = resolve_targets(sel, explicit)
    if not tmap:
        print(f"[!] цель не найдена: {sel}")
        return 2
    rc = 0
    for name, path in tmap.items():
        print(f"[*] {name}: {path}")
        res = do_restore(path)
        print(f"    -> {res}")
        if not _restore_ok(res):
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
    "daily-cloudcode-pa.googleapis.com",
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
    """Все возможные логи language_server/CLI, самые свежие первыми.

    Раскладка продуктов разная (замерено на живых логах):
      - Desktop: <profile>/Antigravity/logs/language_server.log
      - IDE (форк VS Code): <profile>/Antigravity/logs/<сессия>/ls-main.log
      - CLI: ~/.gemini/{antigravity-cli,antigravity}/log/cli-<stamp>.log
      - macOS: ~/Library/Logs/Antigravity/language_server.log — профиль
        Application Support тут не при чём (живой отчёт с macOS: находился
        только старый cli-лог, а отказ лежал в Library/Logs)
      - 2.40 пишет language_server.log и в ~/.gemini/antigravity/log рядом
        с клиентским.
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
    if sys.platform == "darwin":
        mac_logs = Path.home() / "Library" / "Logs" / "Antigravity"
        try:
            out += sorted(mac_logs.glob("*.log"),
                          key=lambda q: q.stat().st_mtime, reverse=True)
        except OSError:
            pass
    # CLI: ~/.gemini/<продукт>/log/cli-<stamp>.log и language_server.log
    gem = Path.home() / ".gemini"
    for sub in ("antigravity-cli", "antigravity"):
        for pat in ("cli-*.log", "language_server*.log"):
            try:
                cands = sorted((gem / sub / "log").glob(pat),
                               key=lambda q: q.stat().st_mtime, reverse=True)
            except OSError:
                cands = []
            if cands:
                out.append(cands[0])
    seen, uniq = set(), []
    for f in out:
        try:
            if not f.is_file():
                continue
            st = f.stat()
            key = (st.st_dev, st.st_ino)
        except OSError:
            continue
        if key in seen:
            continue
        seen.add(key)
        uniq.append(f)
    uniq.sort(key=lambda q: q.stat().st_mtime, reverse=True)
    return uniq


def _stale_log_note(paths) -> str | None:
    """Лог есть, но писался давно: вывод «проблем не видно» тогда врёт.

    Живой случай: doctor просканировал cli-лог от 4 декабря, свежих записей
    нет, а отказ по локации лежал в другом файле и остался незамеченным.
    """
    if not paths:
        return None
    try:
        newest = max(q.stat().st_mtime for q in paths)
    except OSError:
        return None
    age = time.time() - newest
    if age < 1800:
        return None
    mins = int(age // 60)
    return (f"лог старый: последняя запись {mins} мин назад — запусти "
            f"Antigravity, воспроизведи проблему и повтори doctor")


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


def _auth_domain_problems(kind_of: dict) -> list:
    """Домены входа, которые резолвятся НЕ в Google.

    Норма — настоящий Google: geo-провайдеры эти имена не подменяют (иначе
    висит сплэш IDE: geo-провайдеры подменяют только API-домены). Поэтому
    'google' здесь ожидаем и предупреждения не даёт; проблема — 'fail'
    (вход не резолвится вообще) и 'custom' (вход ушёл на релей/подмену).
    """
    return [(h, kind_of[h]) for h in sorted(DOCTOR_AUTH_DOMAINS)
            if kind_of.get(h) in ("fail", "custom", "other")]


def _geo_dns_absent(kind_of: dict) -> bool:
    """Ни один API-домен не ушёл на релей: geo-DNS не настроен вовсе.

    2.40 грузит планы с daily-cloudcode-pa, поэтому одного cloudcode-pa мало:
    если провайдер покрывает только старое имя, покрытия фактически нет.
    """
    return not any(kind_of.get(h) == "custom" for h in DOCTOR_DOMAINS
                   if h not in DOCTOR_AUTH_DOMAINS)


def _tcp_alive(host: str, port: int = 443, timeout: float = 2.0) -> bool:
    """TCP-этап отдельно от DNS: релей/прокси может резолвиться и молчать."""
    if not host:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False



# Реальный отказ региона в логе language_server (замерено на живых логах
# Desktop и IDE, обёртка у них разная, но хвост строки один):
#   FAILED_PRECONDITION (code 400): User location is not supported for the API use.
# Или при авторизации (onboardUser) в 403 PERMISSION_DENIED:
#   "reason": "UNSUPPORTED_LOCATION" (account is not currently available in your location)
_LS_REFUSAL_RE = re.compile(r"user location is not supported|unsupported_location", re.I)
# Отказ планов 2.40: формулировка из plans.go:332 и дубль из login_telemetry.
# В отличие от UNSUPPORTED_LOCATION, здесь нет кода страны — только refusal и
# failure_kind=license_required. Две строки = одно событие, считаем один раз.
# Уже пропатченный клиент пишет licenxe_required (наш rename), поэтому ловим
# оба написания: иначе doctor «не видит» отказ у тех, кому он нужнее всего.
_LS_PLANS_REFUSAL_RE = re.compile(
    r'refusal\s*=\s*"[^"\n]*not eligible'
    r'|(?:failure|error)_kind\s*=\s*licen[xs]e_required', re.I)
# Регион два сервиса пишут по-разному: API — JSON («detected_location":"BY»),
# AICode в 2.41 — текстом («Detected location: BY.»). В _scan_ls_log берём
# ПОСЛЕДНЕЕ вхождение: после переключения выхода регион в логе меняется, а
# первое — уже история.
_LS_DETECTED_RE = re.compile(
    r'detected_location\\?"\s*:\s*\\?"([A-Z]{2})|Detected location:\s*([A-Z]{2})')
_LS_TS_RE = re.compile(r'([EWI])(\d{4}) (\d{2}:\d{2}:\d{2})')
_LS_START_RE = re.compile(r'Language server version:')
_LS_AICODE_RE = re.compile(r'AICode request for \w+ failed')
# 402 Payment Required на обмене токена — вердикт Google по аккаунту/региону,
# а не сломанный geo-DNS: запрос дошёл до oauth2 и получил ответ. В логе это
# выглядит как `Post "https://oauth2.googleapis.com/token": Payment Required`
# либо `status=402` рядом с oauth2.
_LS_TOKEN_402_RE = re.compile(r'(?<!\d)402(?!\d)')


def _is_token_402(line: str) -> bool:
    low = line.lower()
    if "oauth2" not in low:
        return False
    return "payment required" in low or _LS_TOKEN_402_RE.search(low) is not None


def _scan_ls_log(text: str):
    """(verdict, detail, count, last_ts) по тексту language_server.log.
    verdict 'location-block' = сервер ответил отказом по региону."""
    verdict = detail = last_ts = None
    count = 0
    plans_seen = False
    token_seen = False
    m = None
    for m in _LS_DETECTED_RE.finditer(text):
        pass
    if m:
        verdict = "location-block"
        detail = m.group(1) or m.group(2)
    for line in text.splitlines():
        low = line.lower()
        if _is_token_402(line):
            tm = re.search(r'([EWI])(\d{4}) (\d{2}:\d{2}:\d{2})', line)
            if tm:
                last_ts = f"{tm.group(2)} {tm.group(3)}"
            # location-block старше token-402 по приоритету: поздняя строка
            # 402 не должна затирать уже найденный отказ по региону.
            if verdict != "location-block":
                verdict = "token-402"
                detail = "402"
            if not token_seen:
                count += 1
                token_seen = True
            continue
        if _LS_PLANS_REFUSAL_RE.search(line):
            tm = re.search(r'([EWI])(\d{4}) (\d{2}:\d{2}:\d{2})', line)
            if tm:
                last_ts = f"{tm.group(2)} {tm.group(3)}"
            if verdict != "token-402":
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
    """Диагностика «пропатчено, но ineligible»: клиент, лог LS, DNS-покрытие, обход."""
    rc = 0
    print(f"{TOOL_NAME} doctor  ({sys.platform})")

    print("\n[1/4] клиент")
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
            print(f"  [!] не пропатчен — сначала: {TOOL_NAME} unlock all")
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
            rc = 1
        elif ist == "unpatched" or ist.startswith("partial"):
            print(f"  [!] IDE не пропатчен — сначала: {TOOL_NAME} unlock ide")
            rc = 1
    cp = t.get("cli")
    if cp is None:
        print("  cli: не найден (это ок, если CLI не установлен)")
    else:
        try:
            cst, cres, _ = scan_cli(cp)
        except Exception:
            cst, cres = "unknown", {}
        cgates = ", ".join(f"{k}={v[0]}" for k, v in sorted(cres.items())) \
            if isinstance(cres, dict) else ""
        print(f"  cli: {cst}  {cgates}")
        print(f"  путь: {cp}")
        if cst != "patched":
            print(f"  [!] CLI не пропатчен — сначала: {TOOL_NAME} unlock cli")
            rc = 1

    print("\n[2/4] лог language_server")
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
        elif v == "token-402" and verdict != "location-block":
            verdict = "token-402"
            detail = detail or d
        if ts and (last_ts is None or ts > last_ts):
            last_ts = ts
    if not logs:
        print("  логи не найдены (запусти Antigravity и повтори)")
    elif verdict == "location-block":
        where = ""
        if detail == "plans-refusal":
            where = " (plans.go: not eligible по локации)"
        elif detail:
            where = f" (detected: {detail})"
        print(f"  [!] сервер отказал по региону{where}, повторов: {count}, "
              f"последняя: {last_ts}")
        for lp in logs:
            print(f"      лог: {lp}")
    elif verdict == "token-402":
        print(f"  [!] 402 Payment Required на обмене токена, повторов: {count}, "
              f"последняя: {last_ts} — виноват аккаунт/регион, не DNS")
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
        note = _stale_log_note(logs)
        if note:
            print(f"  [!] {note}")

    print("\n[3/4] DNS-покрытие geo-провайдера")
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
        mark = {"google": "напрямую", "custom": "geo/прокси",
                "other": "неопознанный IP", "fail": "не резолвится"}[kind]
        # Домены входа ДОЛЖНЫ идти в Google: так geo-провайдеры и работают,
        # иначе подмена ломает вход. Предупреждаем только об отказе/подмене.
        warn = "  [!]" if (host in DOCTOR_AUTH_DOMAINS and kind != "google") else ""
        print(f"  {host:35} -> {ip or '-':16} {mark}{warn}")

    # TCP-этап: резолвится != доступен. Релей может молчать по 443.
    dead = []
    for host, ip in resolved:
        if not ip or kind_of.get(host) == "google":
            continue
        if not _tcp_alive(ip, 443, timeout=2.0):
            dead.append((host, ip))
    for host, ip in dead:
        print(f"  [!] {host:35} -> {ip:16} нет TCP:443 (релей недоступен)")

    auth_problems = _auth_domain_problems(kind_of)
    api_custom = any(kind_of.get(h) == "custom" for h in DOCTOR_DOMAINS
                     if h not in DOCTOR_AUTH_DOMAINS)

    # Реальный вердикт Google даёт только сам клиент: doctor смотрит, что
    # language_server получал после последнего запуска, а не только DNS.
    print("\n[4/4] обход (net)")
    st = _net_state_load()
    port = int(st.get("port") or NET_PORT)
    if st.get("enabled"):
        alive = _net_router_alive(port)
        print(f"  включён с {_fmt_when(float(st.get('enabled_at') or 0))}, "
              f"выход «{st.get('exit')}»")
        print(f"  роутер: {'запущен' if alive else 'НЕ запущен'} на 127.0.0.1:{port}")
        print(f"  {NET_PROXY_ENV}: {_net_env_get() or '-'}")
        if not alive:
            print("  [!] переменная указывает на роутер, а он не работает — Antigravity "
                  "без сети. Подними его (`net enable`) или сними обход (`net off`).")
    else:
        print("  выключен")
    net_ob = _net_observe(st)
    _print_verdict(net_ob)

    ns = net_ob["state"]
    print("\nИтог:")
    if ns == "blocked":
        last = net_ob["refusals"][-1]
        if st.get("enabled"):
            print(f"  [!] Обход включён, но выход «{st.get('exit')}» Google видит как "
                  f"{last.get('detail') or '?'} — смени выход: `{TOOL_NAME} net use <id>` "
                  "(список: `net exits`).")
        else:
            print("  [!] Сервер отказал по региону: клиентский патч это не снимает. "
                  f"Что делать: `{TOOL_NAME} net auto` — включит обход и докажет результат по логу.")
        rc = 1
    elif ns == "flake":
        print("  [!] AICode не успел в дедлайн при старте — это не отказ по региону. "
              "Перезапусти Antigravity и повтори doctor.")
        rc = 1
    elif ns == "restart-needed":
        print("  [!] Обход включён после запуска Antigravity — перезапусти её.")
        rc = 1
    elif ns == "ok" and st.get("enabled"):
        print("  [+] Обход работает: после последнего запуска отказов по региону нет.")
        if not _net_router_alive(port):
            rc = 1
    elif ns == "account" or verdict == "token-402":
        print("  [!] oauth2.googleapis.com/token ответил 402 Payment Required — "
              "это вердикт Google по аккаунту/региону, а не сломанный geo-DNS:")
        print("      запрос дошёл до Google, поэтому покрывать oauth2 в geo-DNS "
              "не нужно и вредно (ломает вход).")
        print("      Что делать: VPN на всю систему с чистым IP, либо аккаунт "
              "из поддерживаемого региона.")
        rc = 1
    elif verdict == "location-block" and ns in ("pending", "no-log"):
        if auth_problems:
            hosts = ", ".join(f"{h} ({k})" for h, k in auth_problems)
            print(f"  [!] Домены входа не идут в Google: {hosts}.")
            print("      Это не «geo-DNS не покрывает»: подмена/отказ на входе "
                  "ломает токен и сплэш. Верни этим именам настоящий Google "
                  "(или включи VPN на всю систему).")
        elif dead:
            hosts = ", ".join(h for h, _ in dead)
            print(f"  [!] DNS отвечает, но нет TCP:443 до {hosts} — релей "
                  "недоступен. Смени узел/DNS-провайдер или включи VPN.")
        elif api_custom:
            print("  [!] Все домены покрыты geo-DNS, но сервер всё равно видит "
                  f"регион {detail or '?'}: вероятно, Google определяет выходной IP "
                  "прокси как запрещённый регион или смотрит на страну аккаунта.")
            print("      Сообщи провайдеру geo-DNS (вердыкт: detected_location="
                  f"{detail or '?'}); попробуй другой аккаунт или VPN с чистым IP.")
        elif _geo_dns_absent(kind_of):
            print("  [!] Сервер отказал по региону, а geo-DNS не настроен: ни один "
                  "API-домен не ушёл на релей (все резолвятся в настоящий Google).")
            print("      Клиентский патч это не снимает — сервер видит твой "
                  "настоящий IP.")
            print("      Что делать: geo-DNS с подменой (xbox-dns и аналоги) на всё "
                  "устройство или VPN на всю систему, затем повтори doctor.")
        else:
            print("  [!] Сервер отказал по региону, хотя DNS покрытие выглядит "
                  "нормальным: нужен VPN на всю систему или https_proxy для LS.")
        rc = 1
    elif verdict == "location-block":
        print("  [+] В хвосте лога остались старые отказы по региону, но после "
              "последнего запуска language_server их нет.")
    elif dead:
        print(f"  [!] Нет TCP:443 до релея ({', '.join(h for h, _ in dead)}): "
              "API-домены не доедут. Смени узел/DNS-провайдер.")
        rc = 1
    elif not logs:
        print("  Лога нет — запусти Antigravity, воспроизведи проблему и повтори doctor.")
    elif rc:
        print(f"  Сеть в порядке, но клиент не пропатчен — сначала: "
              f"{TOOL_NAME} unlock all")
    elif _stale_log_note(logs):
        print(f"  Проблем не видно, но {_stale_log_note(logs)}.")
        rc = 1
    else:
        print("  Проблем не видно: клиент пропатчен, в логе ошибок региона нет, "
              "DNS настроен.")
    return rc


# -------------------------------------------------- netlayer ---
# Патч снимает только клиентские проверки; «где ты находишься» Google решает
# на API-хостах по IP. netlayer заводит трафик этих хостов в локальный роутер,
# а роутер отправляет его через выход из таблицы (SNI-прокси geo-провайдера).
# TLS не расшифровывается: роутер только переносит байты, сертификат Google
# проверяет сам клиент. Вход (accounts/oauth2/www) сюда не входит — его подмена
# ломает вход.

# Весь набор должен уходить через ОДИН выход: разные IP у родственных хостов
# Google помечает (в логе это выглядит как отказ/капча без кода региона).
NET_HOSTS = (
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "businessaicode.googleapis.com",
    "cloudaicompanion.googleapis.com",
    "antigravity-pa.googleapis.com",
    "aida.googleapis.com",
)
# Проба живости выхода: запрос без токена. 401 = выход живой и отдаёт настоящий
# Google (сертификат проверен). Регион проба НЕ различает: из РБ напрямую тот же
# 401, а AICode без токена отвечает 404. Вердикт по региону даёт только лог
# language_server после того, как клиент пошёл через выход (_scan_ls_log).
NET_PROBE_HOST = "cloudcode-pa.googleapis.com"
NET_PROBE_PATH = "/v1internal:loadCodeAssist"
NET_PORT = 17890
NET_CONNECT_TIMEOUT = 6.0
NET_IDLE_TIMEOUT = 900.0        # LS держит длинные стримы, раньше резать нельзя
# AICode опрашивается раз в минуту: три чистых опроса после запуска = регион принят.
NET_OBSERVE_SECONDS = 180
NET_PROXY_RENAME_FROM = b"https_proxy"
NET_PROXY_RENAME_TO = b"AGYSHA_PROX"     # та же длина, 11 байт
NET_PROXY_ENV = "AGYSHA_PROX"
# Другие анлокеры тем же приёмом пишут сюда своё имя; чужую замену не трогаем.
NET_FOREIGN_RENAMES = (b"AGY_LS_PROXY",)
NET_EXITS_URL = "https://raw.githubusercontent.com/trustybird/agy-unlock/main/net-exits.json"
# Стартовая таблица выходов; net-exits.json в состоянии перекрывает её.
# В таблице только то, что прошло проверку на живом клиенте. Главный сервер
# bezmezhau (143.20.64.55) Google видит как BY — на AICode отвечает «Detected
# location: BY», поэтому выходом не является.
NET_EXITS_BUILTIN = {
    "version": 1,
    "exits": [
        {"id": "xbox", "addr": "31.58.216.201", "note": "bezmezhau Xbox"},
    ],
}

_NET_RE_DETECTED = re.compile(
    r'detected_location\\?"\s*:\s*\\?"([A-Za-z]{2})|Detected location:\s*([A-Za-z]{2})')
_NET_REASONS = (
    "LOCATION_NOT_ELIGIBLE",
    "UNSUPPORTED_LOCATION",
    "FAILED_PRECONDITION",
    "PERMISSION_DENIED",
    "UNAUTHENTICATED",
    "SUBSCRIPTION_REQUIRED",
)


def _net_state_path() -> Path:
    return _state_path("net.json")


_NET_STATE_TYPES = {"enabled": (bool,), "steer": (str, type(None)),
                    "exit": (str, type(None)), "upstream": (str, type(None)),
                    "port": (int,), "enabled_at": (int, float),
                    "switched_at": (int, float)}


def _net_state_load() -> dict:
    """Настройки netlayer: enabled, steer (rename|hosts), exit, upstream, port."""
    st = {"enabled": False, "steer": None, "exit": None, "upstream": None,
          "port": NET_PORT, "enabled_at": 0, "switched_at": 0.0}
    try:
        raw = json.loads(_net_state_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = {}
    if isinstance(raw, dict):
        for k in st:
            if k in raw and isinstance(raw[k], _NET_STATE_TYPES[k]):
                st[k] = raw[k]
    return st


def _net_state_save(st: dict) -> None:
    try:
        _net_state_path().write_text(json.dumps(st, indent=1), encoding="utf-8")
    except OSError as e:
        print(f"[!] не сохранить состояние net: {e}")


def _net_exits_path() -> Path:
    """Локальная копия таблицы; публикуемая лежит в корне репо под именем
    net-exits.json, поэтому локальная названа иначе — при запуске из клона
    имена не должны совпадать."""
    return _state_path("net-exits.local.json")


def _net_normalize_exits(raw) -> list | None:
    """Список выходов из разобранного JSON; None — формат не тот."""
    if not isinstance(raw, dict) or not isinstance(raw.get("exits"), list):
        return None
    out, seen = [], set()
    for e in raw["exits"]:
        if not isinstance(e, dict) or not isinstance(e.get("addr"), str) or not e["addr"]:
            continue
        e = dict(e)
        e.setdefault("id", e["addr"])
        if not isinstance(e["id"], str) or not e["id"] or e["id"] in seen:
            continue
        seen.add(e["id"])
        out.append(e)
    return out


def _net_exits_load() -> dict:
    """Таблица выходов: встроенная, перекрытая net-exits.local.json из состояния."""
    tbl = json.loads(json.dumps(NET_EXITS_BUILTIN))
    try:
        raw = json.loads(_net_exits_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raw = None
    ext = _net_normalize_exits(raw)
    if ext:
        seen = {e["id"] for e in ext}
        tbl["exits"] = ext + [e for e in tbl["exits"] if e["id"] not in seen]
        if isinstance(raw.get("version"), int):
            tbl["version"] = raw["version"]
    return tbl


def _net_route_addrs(st: dict, tbl: dict | None = None) -> list:
    """Адреса выходов в порядке попытки; выбранный выход первым."""
    tbl = tbl or _net_exits_load()
    addrs = []
    for e in tbl["exits"]:
        if e["id"] == st.get("exit") and e["addr"] not in addrs:
            addrs.append(e["addr"])
    for e in tbl["exits"]:
        if e["addr"] not in addrs:
            addrs.append(e["addr"])
    return addrs


def _net_via_addr(via: str):
    """Адрес выхода: 'IP' -> (IP, 443); 'IP:порт' или '[v6]:порт' -> как записано."""
    hp = _split_hostport(via)
    if hp and hp[0]:
        return hp
    return via, 443


def net_tls_request(host: str, path: str, method: str = "POST", body: bytes = b"{}",
                    via: str | None = None, timeout: float = 6.0):
    """Запрос к host с настоящим SNI; TCP идёт к via (IP выхода), если задан.

    -> dict(status, body, ms, err). err != None — HTTP-ответа не было.
    """
    import http.client
    import ssl

    res = {"status": None, "body": "", "ms": None, "err": None}
    t0 = time.monotonic()
    tls = raw = None
    try:
        vhost, vport = _net_via_addr(via) if via else (host, 443)
        infos = socket.getaddrinfo(vhost, vport, 0, socket.SOCK_STREAM)
        last = None
        for fam, typ, proto, _cn, sa in infos:
            s = socket.socket(fam, typ, proto)
            s.settimeout(timeout)
            try:
                s.connect(sa)
                raw = s
                break
            except OSError as e:
                last = e
                s.close()
        if raw is None:
            raise last or OSError(f"no address for {via or host}")
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["http/1.1"])
        tls = ctx.wrap_socket(raw, server_hostname=host)
        raw = None
        hdr = (f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n"
               "Content-Type: application/json\r\n"
               f"Content-Length: {len(body)}\r\nUser-Agent: {TOOL_NAME}/{VERSION}\r\n"
               "Connection: close\r\n\r\n")
        tls.sendall(hdr.encode("ascii") + body)
        resp = http.client.HTTPResponse(tls, method=method)
        resp.begin()
        res["status"] = resp.status
        res["body"] = resp.read(4096).decode("utf-8", errors="replace")
    except ssl.SSLCertVerificationError as e:
        res["err"] = "cert: " + (e.verify_message or "").strip()
    except (ssl.SSLError, OSError, http.client.HTTPException, ValueError) as e:
        res["err"] = type(e).__name__ + ": " + str(e).strip()
    finally:
        for s in (tls, raw):
            try:
                if s is not None:
                    s.close()
            except OSError:
                pass
        res["ms"] = int((time.monotonic() - t0) * 1000)
    return res


def net_classify(status: int, body: str):
    """(kind, reason, detected) по ответу на запрос без токена.

    kind: ok — выход живой и отдаёт Google; location — отказ по региону
    (без токена почти не встречается, но код региона вытащить нужно);
    unknown — ответ есть, о регионе ничего не говорит.
    """
    low = body.lower()
    m = _NET_RE_DETECTED.search(body)
    detected = (m.group(1) or m.group(2)).upper() if m else None
    reason = next((r for r in _NET_REASONS if r in body), None)
    if status == 401:
        return "ok", reason or "UNAUTHENTICATED", detected
    if status in (400, 403) and ("location" in low or detected):
        return "location", reason, detected
    return "unknown", reason, detected


def net_probe(host: str, via: str | None = None, timeout: float = 6.0,
              path: str | None = None, method: str = "POST") -> dict:
    """Замер одного пути (host через via): жив ли выход, что отвечает Google."""
    r = net_tls_request(host, path or NET_PROBE_PATH, method=method, via=via,
                        timeout=timeout)
    out = {"host": host, "via": via or "direct", "status": r["status"], "ms": r["ms"],
           "err": r["err"], "alive": r["err"] is None, "kind": None, "reason": None,
           "detected": None, "snippet": ""}
    if r["err"]:
        low = r["err"].lower()
        out["kind"] = "cert" if low.startswith("cert:") else "dead"
        return out
    out["kind"], out["reason"], out["detected"] = net_classify(r["status"], r["body"])
    out["snippet"] = " ".join(r["body"][:160].split())
    return out


def _net_exit_alive(addr: str, timeout: float = 4.0) -> bool:
    """Выход живой: через него приходит настоящий Google (401 на пробе)."""
    return net_probe(NET_PROBE_HOST, addr, timeout=timeout)["kind"] == "ok"


def _read_request_head(conn) -> bytes | None:
    """Заголовки HTTP-запроса до пустой строки; None — обрыв или лимит."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) > 65536:
            return None
        try:
            chunk = conn.recv(4096)
        except OSError:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


def _split_hostport(tok: str):
    """'host:443' -> (host, 443); '[v6]:443' тоже. None при мусоре."""
    if tok.startswith("["):
        host, sep, rest = tok[1:].partition("]")
        if sep and rest.startswith(":"):
            try:
                return host.lower(), int(rest[1:])
            except ValueError:
                return None
        return None
    host, sep, port = tok.rpartition(":")
    if not sep or not host:
        return None
    try:
        return host.lower(), int(port)
    except ValueError:
        return None


def _net_close(s) -> None:
    """Закрыть сокет так, чтобы партнёр увидел EOF, а не RST: RST Windows
    шлёт, если закрыть сокет с непрочитанными данными (клиент уже успел
    отправить ClientHello, пока мы не смогли подключиться к выходу)."""
    if s is None:
        return
    try:
        s.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    try:
        s.settimeout(0.5)
        while s.recv(65536):
            pass
    except OSError:
        pass
    try:
        s.close()
    except OSError:
        pass


class NetRouter:
    """Loopback HTTP CONNECT-роутер: хосты Antigravity → выход, остальное напрямую.

    TLS не расшифровывается: роутер видит только имя хоста из CONNECT.
    """

    def __init__(self, port: int = NET_PORT, addrs=None, proxy: str | None = None,
                 log=None, idle: float = NET_IDLE_TIMEOUT, trace=None):
        import threading
        self.port = port
        self.addrs = list(addrs or [])
        self.proxy = proxy
        self.idle = idle
        self.trace = trace
        self._log_cb = log or (lambda msg: None)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._srv = None
        self._tunnels = set()
        self.follow = False       # брать выходы из состояния (меняется net use)
        self.stop_when_disabled = False   # сервисный режим: выйти после `net off`
        self._draining_since = None
        self.stats = {"conns": 0, "routed": 0, "direct": 0, "failed": 0}

    def log(self, msg: str) -> None:
        try:
            self._log_cb(f"{time.strftime('%H:%M:%S')} {msg}")
        except Exception:
            pass

    def _follow(self) -> None:
        """Выходы из состояния; при смене переподключаем клиентов к новому.

        После `net off` работающий Antigravity всё ещё идёт в роутер (переменная
        досталась ему при старте), поэтому роутер не падает, а ходит напрямую —
        и останавливается, когда туннелей не осталось."""
        st = _net_state_load()
        off = not st.get("enabled") and self.stop_when_disabled
        if st.get("upstream") or st.get("exit") == "direct" or off:
            addrs = []
        else:
            addrs = _net_route_addrs(st)
        if off:
            if self._draining_since is None:
                self.log("обход выключен: хожу напрямую, пока работает Antigravity")
                self._draining_since = time.monotonic()
            if not self._tunnels and time.monotonic() - self._draining_since > 120:
                self.log("туннелей нет — роутер останавливается")
                self.stop()
                return
        else:
            self._draining_since = None
        if addrs != self.addrs:
            self.log(f"выходы: {', '.join(addrs) or 'напрямую'}; "
                     f"переподключено туннелей: {self.set_addrs(addrs)}")

    def listen(self) -> int:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if not sys.platform.startswith("win"):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", self.port))
        s.listen(128)
        s.settimeout(1.0)
        self._srv = s
        self.port = s.getsockname()[1]
        return self.port

    def serve_forever(self) -> None:
        import threading
        if self._srv is None:
            self.listen()
        while not self._stop.is_set():
            try:
                conn, _addr = self._srv.accept()
            except socket.timeout:
                if self.follow:
                    try:
                        self._follow()
                    except Exception as e:
                        self.log(f"state reload: {type(e).__name__}")
                continue
            except OSError:
                if self._stop.is_set():
                    break
                raise
            self.stats["conns"] += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def stop(self) -> None:
        self._stop.set()
        if self._srv is not None:
            try:
                self._srv.close()
            except OSError:
                pass
        self.close_tunnels()

    def close_tunnels(self) -> int:
        """Разорвать текущие туннели (клиент переподключится — уже к новому выходу)."""
        with self._lock:
            tunnels = list(self._tunnels)
            self._tunnels.clear()
        for a, b in tunnels:
            for s in (a, b):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        return len(tunnels)

    def set_addrs(self, addrs) -> int:
        """Сменить порядок выходов и переподключить клиентов к новому."""
        self.addrs = list(addrs)
        return self.close_tunnels()

    def _dial(self, host: str, port: int):
        """Исходящее соединение: через выход для хостов Antigravity, иначе напрямую.
        -> (socket | None, via): via — путь, для трассировки."""
        if self.proxy:
            s = _net_dial_proxy(self.proxy, host, port)
            if s is not None:
                self.stats["routed"] += 1
                return s, "proxy"
        elif host in NET_HOSTS and port == 443:
            for via in self.addrs:
                vh, vp = _net_via_addr(via)
                try:
                    s = socket.create_connection((vh, vp), timeout=NET_CONNECT_TIMEOUT)
                except OSError as e:
                    self.log(f"exit {via} down for {host}: {type(e).__name__}")
                    continue
                self.stats["routed"] += 1
                return s, via
            if self.addrs:
                self.log(f"no live exit for {host}, going direct")
        try:
            s = socket.create_connection((host, port), timeout=NET_CONNECT_TIMEOUT)
        except OSError as e:
            self.log(f"direct {host} failed: {type(e).__name__}")
            return None, "direct"
        self.stats["direct"] += 1
        return s, "direct"

    def _handle(self, conn) -> None:
        t0 = time.monotonic()
        up = None
        info = {"host": None, "via": None, "t0": t0, "dial_ms": None, "t_client": None,
                "t_server": None, "up": 0, "down": 0, "closed_by": None, "err": None}
        try:
            conn.settimeout(30.0)
            head = _read_request_head(conn)
            if head is None:
                return
            parts = head.split(b"\r\n", 1)[0].decode("latin-1").split()
            hp = _split_hostport(parts[1]) if len(parts) >= 2 else None
            if len(parts) < 2 or parts[0].upper() != "CONNECT" or hp is None:
                conn.sendall(b"HTTP/1.1 501 Not Implemented\r\nConnection: close\r\n"
                             b"Content-Length: 0\r\n\r\n")
                return
            host, port = hp
            info["host"] = host
            # 200 отдаём сразу, не дожидаясь выхода: клиент начинает TLS
            # параллельно с подключением к выходу — минус один RTT. У AICode
            # тесный дедлайн, и этот RTT решает. Не вышло — просто закрываем:
            # клиент видит обрыв до ServerHello и повторяет.
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            up, via = self._dial(host, port)
            info["via"] = via
            info["dial_ms"] = int((time.monotonic() - t0) * 1000)
            if up is None:
                self.stats["failed"] += 1
                info["err"] = "dial-failed"
                return
            self._tunnel(conn, up, info)
        except OSError as e:
            info["err"] = type(e).__name__
        finally:
            _net_close(up)
            _net_close(conn)
            self._trace(info)

    def _tunnel(self, a, b, info: dict) -> None:
        import threading
        for s in (a, b):
            s.settimeout(self.idle)
        pair = (a, b)
        with self._lock:
            self._tunnels.add(pair)

        def pump(src, dst, tag):
            first = "t_client" if tag == "up" else "t_server"
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        info["closed_by"] = info["closed_by"] or tag
                        break
                    if info[first] is None:
                        info[first] = time.monotonic()
                    info[tag] += len(data)
                    dst.sendall(data)
            except OSError as e:
                info["closed_by"] = info["closed_by"] or f"{tag}:{type(e).__name__}"
            finally:
                for s in (a, b):
                    try:
                        s.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass

        threading.Thread(target=pump, args=(a, b, "up"), daemon=True).start()
        pump(b, a, "down")
        with self._lock:
            self._tunnels.discard(pair)

    def _trace(self, info: dict) -> None:
        if self.trace is None:
            return
        t0 = info["t0"]

        def ms(t):
            return "?" if t is None else str(int((t - t0) * 1000))
        try:
            self.trace(
                f"{time.strftime('%H:%M:%S')} {info['host']} via {info['via']}: "
                f"подключение {info['dial_ms']} мс, ClientHello {ms(info['t_client'])} мс, "
                f"ServerHello {ms(info['t_server'])} мс, ↑{info['up']} Б, ↓{info['down']} Б, "
                f"жил {int((time.monotonic() - t0) * 1000)} мс, закрыл={info['closed_by']}"
                + (f", ошибка={info['err']}" if info.get("err") else ""))
        except Exception:
            pass


def _net_dial_proxy(proxy_url: str, host: str, port: int):
    """Соединение через чужой прокси (http://host:port, socks5://user:pass@host:port)."""
    import base64
    scheme, _, rest = proxy_url.partition("://")
    creds, _, hostport = rest.rpartition("@")
    hp = _net_via_addr(hostport)
    if hp is None or not hp[0]:
        return None
    phost, pport = hp
    s = None
    try:
        s = socket.create_connection((phost, pport), timeout=NET_CONNECT_TIMEOUT)
        scheme = scheme.lower()
        if scheme in ("http", "https"):
            req = f"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n"
            if creds:
                req += ("Authorization: Basic "
                        + base64.b64encode(creds.encode()).decode() + "\r\n")
            req += "\r\n"
            s.sendall(req.encode("ascii"))
            head = _read_request_head(s)
            if head is None or b" 200" not in head.split(b"\r\n", 1)[0]:
                s.close()
                return None
        elif scheme in ("socks5", "socks5h", "socks"):
            user, _, pwd = creds.partition(":")
            s.sendall(b"\x05\x01" + (b"\x02" if creds else b"\x00"))
            if s.recv(2) != b"\x05" + (b"\x02" if creds else b"\x00"):
                s.close()
                return None
            if creds:
                u, p = user.encode(), pwd.encode()
                s.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
                if s.recv(2)[:1] != b"\x01":
                    s.close()
                    return None
            s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host.encode()
                      + port.to_bytes(2, "big"))
            rep = s.recv(10)
            if len(rep) < 2 or rep[1] != 0:
                s.close()
                return None
        else:
            s.close()
            return None
        s.settimeout(None)
        return s
    except OSError:
        if s is not None:
            s.close()
        return None


def _net_router_addrs(st: dict | None = None) -> list:
    st = st or _net_state_load()
    if st.get("upstream"):
        return []
    return _net_route_addrs(st)


def net_router_factory(st: dict | None = None, port: int | None = None,
                       addrs=None, proxy: str | None = None, log=None,
                       trace=None) -> NetRouter:
    """Роутер с настройками из состояния (или явными переопределениями)."""
    st = st or _net_state_load()
    return NetRouter(port=port or int(st.get("port") or NET_PORT),
                     addrs=_net_router_addrs(st) if addrs is None else addrs,
                     proxy=proxy or st.get("upstream") or None,
                     log=log, trace=trace)


def _net_alive_map(addrs, timeout: float = 4.0) -> dict:
    """{addr: проба} параллельно — таблица выходов и net check."""
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=8) as ex:
        return dict(zip(addrs, ex.map(lambda a: net_probe(NET_PROBE_HOST, a, timeout), addrs)))


def cmd_net_run(exit_id: str | None = None, port: int | None = None,
                proxy: str | None = None, trace: bool = False,
                service: bool = False) -> int:
    """Роутер в этом процессе (Ctrl+C — выход). Опции перекрывают состояние."""
    st = _net_state_load()
    addrs = None
    if exit_id:
        if exit_id == "direct":
            addrs = []
        else:
            tbl = _net_exits_load()
            hit = [e["addr"] for e in tbl["exits"]
                   if e["id"] == exit_id or e["addr"] == exit_id]
            if not hit:
                print(f"[!] неизвестный выход: {exit_id} (см. `{TOOL_NAME} net exits`)")
                return 2
            addrs = hit + [a for a in _net_route_addrs(st, tbl) if a != hit[0]]
    r = net_router_factory(st, port=port, addrs=addrs, proxy=proxy, log=print,
                           trace=print if trace else None)
    r.follow = exit_id is None and not proxy
    r.stop_when_disabled = service
    try:
        p = r.listen()
    except OSError as e:
        print(f"[!] не открыть порт {r.port}: {e}")
        return 1
    print(f"[*] роутер на 127.0.0.1:{p}; выходы: {', '.join(r.addrs) or 'напрямую'}"
          + (f"; upstream: {proxy}" if proxy else ""))
    print("[*] для опыта: HTTPS_PROXY=http://127.0.0.1:%d Antigravity.exe" % p)
    try:
        r.serve_forever()
    except KeyboardInterrupt:
        print(f"\n[*] роутер остановлен: {r.stats}")
    return 0


def cmd_net_exits() -> int:
    """Таблица выходов и их живость прямо сейчас (ничего не меняет)."""
    tbl = _net_exits_load()
    print(f"{TOOL_NAME} net exits")
    addrs = list(dict.fromkeys(e["addr"] for e in tbl["exits"]))
    alive = _net_alive_map(addrs, timeout=5.0)
    mark = {"ok": "жив", "dead": "не отвечает", "cert": "не Google"}
    for e in tbl["exits"]:
        r = alive[e["addr"]]
        st = "-" if r["status"] is None else r["status"]
        print(f"  {e['id']:12} {e['addr']:16} {mark.get(r['kind'], r['kind']):14} "
              f"{st!s:4} {r['ms']!s:>6} мс  {e.get('note', '')}")
    print("\nЖивость ≠ регион: проба без токена отдаёт 401 и на прямом пути из РБ. "
          "Вердикт Google по региону показывает `net status` (лог language_server).")
    return 0


def cmd_net_exits_update(url: str | None = None) -> int:
    """Обновить локальную таблицу выходов (JSON того же формата, что встроенная)."""
    url = url or NET_EXITS_URL
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"{TOOL_NAME}/{VERSION}"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = json.loads(resp.read(65536).decode("utf-8"))
    except (OSError, ValueError) as e:
        print(f"[!] не удалось получить таблицу выходов: {e}")
        return 1
    ext = _net_normalize_exits(raw)
    if not ext:
        print("[!] получен не тот формат: ждём {\"version\": N, \"exits\": [{\"id\", \"addr\"}]}")
        return 1
    try:
        _net_exits_path().write_text(json.dumps({"version": raw.get("version", 1),
                                                 "exits": ext}, indent=1),
                                     encoding="utf-8")
    except OSError as e:
        print(f"[!] не сохранить таблицу выходов: {e}")
        return 1
    print(f"[+] таблица выходов обновлена ({len(ext)}): "
          + ", ".join(f"{e['id']}={e['addr']}" for e in ext))
    return 0


def _ls_ts_to_epoch(mmdd: str, hms: str) -> float:
    """Штамп glog «1219 13:00:09» -> epoch. Года в логе нет: берём такой, чтобы
    штамп не оказался в будущем (31 декабря лог не должен уезжать вперёд)."""
    try:
        mon, day = int(mmdd[:2]), int(mmdd[2:4])
        hh, mm, ss = (int(x) for x in hms.split(":"))
        year = time.localtime().tm_year
        cand = time.mktime((year, mon, day, hh, mm, ss, 0, 0, -1))
        if cand > time.time() + 86400:
            cand = time.mktime((year - 1, mon, day, hh, mm, ss, 0, 0, -1))
        return cand
    except (ValueError, IndexError, OverflowError):
        return 0.0


def _ls_events(text: str) -> list:
    """События лога LS с моментами времени: старт, отказы по региону (API,
    AICode, plans), 402 на токене. Один отказ AICode пишется двумя строками —
    событием считаем только строку «request … failed»."""
    out = []
    for line in text.splitlines():
        tm = _LS_TS_RE.search(line)
        ts = _ls_ts_to_epoch(tm.group(2), tm.group(3)) if tm else 0.0
        m = _LS_DETECTED_RE.search(line)
        det = (m.group(1) or m.group(2)) if m else None
        if _LS_START_RE.search(line):
            kind, detail = "start", None
        elif _is_token_402(line):
            kind, detail = "token402", "402"
        elif _LS_AICODE_RE.search(line) and "deadline exceeded" in line:
            # Транспорт не успел, а не «регион не тот»: отдельное событие.
            kind, detail = "aicode-deadline", None
        elif "AICode" in line and (m or "LOCATION_NOT_ELIGIBLE" in line):
            if not _LS_AICODE_RE.search(line):
                continue
            kind, detail = "aicode", det
        elif _LS_PLANS_REFUSAL_RE.search(line):
            kind, detail = "plans", "plans-refusal"
        elif _LS_REFUSAL_RE.search(line) or "LOCATION_NOT_ELIGIBLE" in line or m:
            kind, detail = "location", det
        else:
            continue
        out.append({"ts": ts, "kind": kind, "detail": detail})
    return out


def _net_log_verdict(since: float | None = None):
    """(events, logs): события всех логов LS по времени, все или после since."""
    events, logs = [], []
    for lp in _ls_log_paths():
        text = _read_log_tail(lp)
        if not text:
            continue
        logs.append(lp)
        events.extend(e for e in _ls_events(text) if since is None or e["ts"] >= since)
    events.sort(key=lambda e: e["ts"])
    return events, logs


def _net_observe(st: dict | None = None) -> dict:
    """Что клиент реально получал: в текущей сессии LS, а после включения или
    смены выхода — с того момента.

    state: no-log | restart-needed | account | blocked | flake | pending | ok
    """
    st = st or _net_state_load()
    events, logs = _net_log_verdict()
    starts = [e["ts"] for e in events if e["kind"] == "start"]
    ls_start = starts[-1] if starts else 0.0
    enabled_at = float(st.get("enabled_at") or 0) if st.get("enabled") else 0.0
    switched_at = float(st.get("switched_at") or 0) if st.get("enabled") else 0.0
    base = max(ls_start, enabled_at, switched_at) if enabled_at else ls_start
    blocked = ("location", "aicode", "plans")
    refusals = [e for e in events if e["kind"] in blocked and e["ts"] >= base]
    account = [e for e in events if e["kind"] == "token402" and e["ts"] >= base]
    deadline = [e for e in events if e["kind"] == "aicode-deadline" and e["ts"] >= base]
    observed = max(0.0, time.time() - base) if base else 0.0
    if not logs:
        state = "no-log"
    elif enabled_at and ls_start < enabled_at:
        state = "restart-needed"
    elif account:
        state = "account"
    elif refusals:
        state = "blocked"
    elif deadline:
        state = "flake"
    elif observed >= NET_OBSERVE_SECONDS:
        state = "ok"
    else:
        state = "pending"
    return {"state": state, "logs": logs, "ls_start": ls_start, "base": base,
            "refusals": refusals, "account": account, "deadline": deadline,
            "observed": observed}


def _net_env_get():
    """Значение приватной переменной прокси: процесс, затем окружение пользователя."""
    v = os.environ.get(NET_PROXY_ENV)
    if v:
        return v
    if sys.platform.startswith("win"):
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as k:
                val, _t = winreg.QueryValueEx(k, NET_PROXY_ENV)
                return val
        except OSError:
            return None
    return None


def _net_router_alive(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.6):
            return True
    except OSError:
        return False


def _fmt_when(epoch: float) -> str:
    return time.strftime("%d.%m %H:%M", time.localtime(epoch)) if epoch else "-"


def _print_verdict(ob: dict) -> None:
    """Строка вердикта по логу LS: что и когда отказало."""
    state = ob["state"]
    if state == "no-log":
        print("  вердикт:    лог language_server не найден (запусти Antigravity)")
        return
    if state == "restart-needed":
        print("  вердикт:    Antigravity запущен до включения обхода — перезапусти её")
        return
    if state == "account":
        print(f"  вердикт:    402 на обмене токена (последняя "
              f"{_fmt_when(ob['account'][-1]['ts'])}) — это решение Google по "
              "аккаунту, обход сети его не снимает")
        return
    if state == "blocked":
        last = ob["refusals"][-1]
        kinds = sorted({e["kind"] for e in ob["refusals"]})
        where = f" (detected: {last['detail']})" if last.get("detail") else ""
        print(f"  вердикт:    Google отказал по региону{where}, "
              f"отказов: {len(ob['refusals'])}, последний {_fmt_when(last['ts'])} "
              f"[{', '.join(kinds)}]")
        return
    if state == "flake":
        print(f"  вердикт:    AICode не успел в дедлайн при старте "
              f"({_fmt_when(ob['deadline'][-1]['ts'])}) — это не отказ по региону; "
              "перезапусти Antigravity")
        return
    if state == "pending":
        print(f"  вердикт:    отказов после запуска нет, наблюдение "
              f"{int(ob['observed'])}/{NET_OBSERVE_SECONDS} с — подожди и повтори")
        return
    print(f"  вердикт:    отказов по региону нет (наблюдение {int(ob['observed'])} с "
          f"с запуска LS {_fmt_when(ob['ls_start'])})")


def cmd_net_status() -> int:
    """Включён ли обход, через какой выход идёт трафик и что отвечает Google."""
    st = _net_state_load()
    print(f"{TOOL_NAME} net status")
    if st.get("enabled"):
        print(f"  обход:      включён {_fmt_when(float(st.get('enabled_at') or 0))}")
    else:
        print("  обход:      выключен")
    port = int(st.get("port") or NET_PORT)
    print(f"  роутер:     {'запущен' if _net_router_alive(port) else 'не запущен'} "
          f"на 127.0.0.1:{port}")
    print(f"  переменная: {NET_PROXY_ENV}={_net_env_get() or '-'}")
    if st.get("upstream"):
        print(f"  upstream:   {st['upstream']}")
    sel = st.get("exit") if st.get("enabled") else None
    marks = "".join(("*" if e["id"] == sel else "") + f"{e['id']}={e['addr']}  "
                    for e in _net_exits_load()["exits"])
    print(f"  выходы:     {marks.rstrip()}" + ("  (* выбранный)" if sel else ""))
    ob = _net_observe(st)
    _print_verdict(ob)
    return 0 if ob["state"] == "ok" else 1


def cmd_net_check() -> int:
    """Замеры без изменений в системе: проходит ли каждый хост напрямую и через выходы."""
    tbl = _net_exits_load()
    addrs = list(dict.fromkeys(e["addr"] for e in tbl["exits"]))
    paths = [("direct", None)] + [(a, a) for a in addrs]
    jobs = [(h, name, via) for h in NET_HOSTS for (name, via) in paths]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=12) as ex:
        rows = list(ex.map(lambda j: (j[1], net_probe(j[0], j[2])), jobs))
    mark = {"ok": "жив, Google отвечает 401", "unknown": "жив, ответ без вердикта",
            "location": "отказ по региону", "dead": "не проходит", "cert": "не Google"}
    print(f"{TOOL_NAME} net check  (проба без токена: живость, не регион)")
    print(f"{'host':36} {'via':16} {'st':4} {'ms':>6}  результат")
    for name, r in rows:
        st = "-" if r["status"] is None else r["status"]
        print(f"{r['host']:36} {name:16} {st!s:4} {r['ms']!s:>6}  {mark.get(r['kind'], r['kind'])}")
    print()
    _print_verdict(_net_observe())
    return 0


def _net_exit_id(exit_id: str, tbl: dict | None = None):
    """id по id или по адресу; 'direct' проходит как есть. None — неизвестен."""
    if exit_id == "direct":
        return "direct"
    tbl = tbl or _net_exits_load()
    for e in tbl["exits"]:
        if e["id"] == exit_id or e["addr"] == exit_id:
            return e["id"]
    return None


def cmd_net_use(exit_id: str) -> int:
    """Выбрать выход; работающий роутер подхватит его в течение секунды."""
    eid = _net_exit_id(exit_id)
    if eid is None:
        print(f"[!] неизвестный выход: {exit_id} (см. `{TOOL_NAME} net exits`)")
        return 2
    st = _net_state_load()
    st["exit"] = eid
    _net_state_save(st)
    tbl = _net_exits_load()
    addr = next((e["addr"] for e in tbl["exits"] if e["id"] == eid), "напрямую")
    print(f"[+] выход: {eid} ({addr})")
    return 0


# ------------------------------------------------------------- steer ---

def proxy_rename_state(data: bytes) -> tuple[str, int]:
    """Состояние приватной переменной прокси в бинаре.

    patched/unpatched — https_proxy заменён на AGYSHA_PROX ровно в одном месте
    (Go-литерал «…https_proxyHTTPS_PROXY…» встречается один раз). foreign —
    вместо него чужое имя: стоит другой анлокер, не трогаем. unknown — литерала
    нет. ambiguous — вхождений не одно: сборка другая, тоже не трогаем.
    """
    n_from = data.count(NET_PROXY_RENAME_FROM)
    n_to = data.count(NET_PROXY_RENAME_TO)
    if any(data.count(f) for f in NET_FOREIGN_RENAMES):
        return "foreign", 1
    if (n_from, n_to) == (0, 1):
        return "patched", 1
    if (n_from, n_to) == (1, 0):
        return "unpatched", 1
    if n_from == 0 and n_to == 0:
        return "unknown", 0
    return "ambiguous", n_from + n_to


def _net_rename_apply(path: Path, on: bool) -> str:
    """Вкл/выкл приватную переменную прокси в бинаре. Замена равной длины и
    на месте: смещения, размер и бэкап не меняются; статус гейтов
    (patched/unpatched) она тоже не меняет — это отдельный переключатель."""
    want = "patched" if on else "unpatched"
    try:
        data = path.read_bytes()
    except OSError as e:
        return f"read-error: {e}"
    st, _n = proxy_rename_state(data)
    if st == want:
        return "already"
    if st != ("unpatched" if on else "patched"):
        return st
    if _locked_win(path):
        return "locked: close Antigravity first (file is busy), then retry"
    src = NET_PROXY_RENAME_FROM if on else NET_PROXY_RENAME_TO
    dst = NET_PROXY_RENAME_TO if on else NET_PROXY_RENAME_FROM
    werr = _mac_write(path, data.replace(src, dst))
    if werr:
        return werr
    try:
        st2 = proxy_rename_state(path.read_bytes())[0]
    except OSError as e:
        st2 = f"read-error: {e}"
    if st2 != want:
        _mac_write(path, data)
        return f"verify-failed:{st2}"
    serr = _mac_finalize(path)
    return f"{want}:{serr}" if serr else want


def _net_rename_all(on: bool) -> list:
    """Приватная переменная прокси в language_server и CLI.
    -> [(name, path, результат)]."""
    out = []
    t = find_all_targets()
    for name in ("manager", "cli"):
        p = t.get(name)
        if p is None or not p.exists():
            continue
        out.append((name, p, _net_rename_apply(p, on)))
    return out


def _net_reapply_after_patch() -> None:
    """Обход включён, а бинарь обновился и перепатчен: вернуть переменную."""
    if not _net_state_load().get("enabled"):
        return
    for _name, _p, res in _net_rename_all(True):
        if res in ("patched", "foreign", "ambiguous", "unknown") or ":" in res:
            print(f"    net: переменная прокси — {res}")


def _net_env_set(url):
    """Пользовательская переменная NET_PROXY_ENV; url=None — снять.
    -> текст ошибки или None. Уже запущенные процессы её не увидят."""
    if sys.platform.startswith("win"):
        try:
            import ctypes
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0,
                                winreg.KEY_SET_VALUE) as k:
                if url:
                    winreg.SetValueEx(k, NET_PROXY_ENV, 0, winreg.REG_SZ, url)
                else:
                    try:
                        winreg.DeleteValue(k, NET_PROXY_ENV)
                    except FileNotFoundError:
                        pass
            # Новые процессы берут окружение после рассылки WM_SETTINGCHANGE.
            try:
                ctypes.windll.user32.SendMessageTimeoutW(
                    0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, None)
            except Exception:
                pass
        except OSError as e:
            return str(e)
    elif sys.platform == "darwin":
        import subprocess
        cmd = ["launchctl", "setenv", NET_PROXY_ENV, url] if url else \
            ["launchctl", "unsetenv", NET_PROXY_ENV]
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        if r.returncode != 0 and url:
            return (r.stderr or "launchctl setenv failed").strip()
    else:
        # systemd-user читает environment.d при входе; для текущей сессии — сами.
        d = Path.home() / ".config" / "environment.d"
        conf = d / f"{TOOL_NAME}-net.conf"
        try:
            if url:
                d.mkdir(parents=True, exist_ok=True)
                conf.write_text(f"{NET_PROXY_ENV}={url}\n", encoding="utf-8")
            else:
                conf.unlink()
        except OSError as e:
            return str(e)
    if url:
        os.environ[NET_PROXY_ENV] = url
    else:
        os.environ.pop(NET_PROXY_ENV, None)
    return None


def _net_spawn_router() -> bool:
    """Поднять роутер фоновым процессом, если он ещё не слушает порт."""
    import subprocess
    st = _net_state_load()
    port = int(st.get("port") or NET_PORT)
    if _net_router_alive(port):
        return True
    logp = _state_path("net-router.log")
    try:
        with open(logp, "a", encoding="utf-8", errors="replace") as fh:
            subprocess.Popen(_net_router_cmd(), stdout=fh, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, close_fds=True,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
                             | getattr(subprocess, "DETACHED_PROCESS", 0))
    except OSError as e:
        print(f"[!] не запустить роутер: {e}")
        return False
    for _ in range(24):
        time.sleep(0.25)
        if _net_router_alive(port):
            return True
    print(f"[!] роутер не поднялся, лог: {logp}")
    return False


def _net_router_cmd() -> list:
    """Командная строка сервисного роутера (без окна)."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "net", "run", "--service"]
    return [_pythonw(), str(Path(__file__).resolve()), "net", "run", "--service"]


_NET_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def _net_autostart_install():
    """Автозапуск роутера при входе — без прав администратора: скрытый сценарий
    в daemon_dir и ключ Run текущего пользователя. Демон на это не опираемся:
    задачу ONLOGON часто не дают, а запасной «refresh раз в 30 минут» роутер
    постоянно не держит — после перезагрузки Antigravity оставалась бы без сети.
    -> текст ошибки или None."""
    if not sys.platform.startswith("win"):
        return None          # Linux/macOS: роутер держит демон (systemd/launchd)
    try:
        import winreg
        vbs = daemon_dir() / "net-autostart.vbs"
        vbs.parent.mkdir(parents=True, exist_ok=True)
        line = " ".join(f'""{a}""' for a in _net_router_cmd())
        vbs.write_text(f'CreateObject("WScript.Shell").Run "{line}", 0, False\r\n',
                       encoding="utf-8")
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _NET_RUN_KEY, 0,
                            winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, f"{TOOL_NAME}-net", 0, winreg.REG_SZ,
                              f'wscript.exe //B //Nologo "{vbs}"')
    except OSError as e:
        return str(e)
    return None


def _net_autostart_uninstall() -> None:
    if not sys.platform.startswith("win"):
        return
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _NET_RUN_KEY, 0,
                            winreg.KEY_SET_VALUE) as k:
            try:
                winreg.DeleteValue(k, f"{TOOL_NAME}-net")
            except FileNotFoundError:
                pass
        (daemon_dir() / "net-autostart.vbs").unlink()
    except OSError:
        pass


def _net_app_running() -> bool:
    t = find_all_targets()
    p = t.get("manager")
    if p is not None and _locked_win(p):
        return True
    if not sys.platform.startswith("win"):
        import subprocess
        r = subprocess.run(["pgrep", "-f", "language_server"], capture_output=True)
        return r.returncode == 0
    return False


def _net_app_stop() -> None:
    """Закрыть Antigravity (аккуратно) и дождаться, пока бинарь освободится."""
    import subprocess
    if sys.platform.startswith("win"):
        subprocess.run(["taskkill", "/IM", "Antigravity.exe"], capture_output=True)
    elif sys.platform == "darwin":
        subprocess.run(["osascript", "-e", 'quit app "Antigravity"'], capture_output=True)
    for _ in range(30):
        if not _net_app_running():
            return
        time.sleep(0.5)


def cmd_net_enable(steer: str = "rename", exit_id: str | None = None,
                   proxy: str | None = None, autostart: bool = True) -> int:
    """Включить обход: роутер + переменная прокси + выход. Antigravity должна
    быть закрыта (бинарь занят запущенным процессом)."""
    st = _net_state_load()
    tbl = _net_exits_load()
    if exit_id:
        eid = _net_exit_id(exit_id, tbl)
        if eid is None:
            print(f"[!] неизвестный выход: {exit_id} (см. `{TOOL_NAME} net exits`)")
            return 2
        st["exit"] = eid
    elif not st.get("exit") or _net_exit_id(st["exit"], tbl) is None:
        st["exit"] = tbl["exits"][0]["id"] if tbl["exits"] else "direct"
    st["upstream"] = proxy or None
    st["steer"] = steer
    port = int(st.get("port") or NET_PORT)
    if steer != "rename":
        print(f"[!] способ заведения «{steer}» пока не поддерживается")
        return 2

    # Без клиентского патча сеть не имеет смысла: сначала он.
    cmd_unlock("all", True, None)
    if not _net_spawn_router():
        return 1
    if _net_app_running():
        print("[!] Antigravity запущена — закрой её и повтори (или `net auto --restart`)")
        return 1
    res = _net_rename_all(True)
    for name, p, r in res:
        print(f"  {name}: {p}\n    переменная прокси: {r}")
    # Считает только language_server: трафик хостов Antigravity ходит из него,
    # одного CLI мало.
    if not any(name == "manager" and r in ("patched", "already") for name, _p, r in res):
        print("[!] приватную переменную не завести в language_server — обход "
              "включать нельзя. Выход: системный прокси или geo-DNS.")
        return 1
    err = _net_env_set(f"http://127.0.0.1:{port}")
    if err:
        print(f"[!] не задать переменную {NET_PROXY_ENV}: {err}")
        return 1
    st["enabled"] = True
    st["enabled_at"] = time.time()
    st["switched_at"] = 0.0
    _net_state_save(st)
    tbl = _net_exits_load()
    addr = next((e["addr"] for e in tbl["exits"] if e["id"] == st["exit"]), "напрямую")
    print(f"[+] обход включён: {NET_PROXY_ENV}=http://127.0.0.1:{port}, "
          f"выход {st['exit']} ({addr})")
    print("[i] перезапусти Antigravity: работающий процесс переменную не увидит")
    if autostart:
        err = _net_autostart_install()
        if err:
            print(f"[!] не поставить автозапуск роутера: {err} — после перезагрузки "
                  "Antigravity потеряет сеть; выполни `net off` или запусти роутер вручную")
        elif sys.platform.startswith("win"):
            print("[*] роутер будет стартовать при входе в систему (Run текущего пользователя)")
    return 0


def cmd_net_off(restart: bool = False) -> int:
    """Выключить обход и вернуть как было: бинарь, переменная, автозапуск, роутер."""
    res = _net_rename_all(False)
    if any(r.startswith("locked") for _n, _p, r in res):
        if not restart:
            print("[!] Antigravity запущена — закрой её и повтори `net off` "
                  "(или `net off --restart`)")
            return 1
        _net_app_stop()
        res = _net_rename_all(False)
    rc = 0
    for name, p, r in res:
        print(f"  {name}: {p}\n    переменная прокси: {r}")
        if r.startswith(("locked", "verify-failed", "read-error")) or ":" in r:
            rc = 1
    err = _net_env_set(None)
    if err:
        print(f"[!] не снять переменную {NET_PROXY_ENV}: {err}")
        rc = 1
    _net_autostart_uninstall()
    st = _net_state_load()
    st.update({"enabled": False, "steer": None, "enabled_at": 0, "switched_at": 0.0})
    _net_state_save(st)
    print("[-] обход выключен; работающий роутер доходит напрямую и остановится сам")
    if restart:
        _net_app_start()
        print("[*] Antigravity перезапущена без обхода")
    return rc


def _net_wait_verdict(st: dict, timeout: float):
    """Ждать решения Google по текущему выходу. -> (итог, _net_observe).

    ok — 3 чистых опроса AICode; blocked — новый отказ после включения/смены;
    account — 402 на токене; flake — AICode не успел в дедлайн при старте;
    pending — время вышло раньше, чем что-то стало ясно.
    """
    end = time.monotonic() + timeout
    while True:
        ob = _net_observe(st)
        state = ob["state"]
        if state in ("ok", "blocked", "account", "flake", "no-log"):
            return state, ob
        if time.monotonic() >= end:
            return state, ob
        time.sleep(5)


def cmd_net_auto(restart: bool = False, timeout: float = 420.0) -> int:
    """Включить обход, если Google видит запрещённый регион, и доказать по логу.

    Если текущий выход заблокирован — перебирает следующие из таблицы, не
    перезапуская Antigravity: клиент сам повторяет AICode каждую минуту.
    """
    st = _net_state_load()
    ob = _net_observe(st)
    print(f"{TOOL_NAME} net auto")
    _print_verdict(ob)
    if not st.get("enabled") and ob["state"] == "ok":
        print("  регион уже принят (VPN или geo-DNS) — обход не нужен")
        return 0
    if ob["state"] == "account":
        return 1
    if _net_app_running() and not restart and not st.get("enabled"):
        print("  [!] Antigravity запущена: закрой её и повтори, либо `net auto --restart`")
        return 1
    if not st.get("enabled"):
        if restart and _net_app_running():
            _net_app_stop()
        if cmd_net_enable() != 0:
            return 1
        st = _net_state_load()
        if restart:
            _net_app_start()
            print("  [*] Antigravity перезапущена")
        else:
            print("  [i] перезапусти Antigravity; наблюдаю лог (Ctrl+C — прервать)")
    tbl = _net_exits_load()
    tried = []
    restarts = 0
    while True:
        state, ob = _net_wait_verdict(st, timeout)
        cur = st.get("exit")
        if state == "ok":
            print(f"  [+] регион принят через выход «{cur}»: отказов AICode нет "
                  f"({int(ob['observed'])} с наблюдения)")
            return 0
        if state == "account":
            _print_verdict(ob)
            return 1
        if state == "flake":
            # AICode при старте не успел в дедлайн (на разрешённый запрос бэкенд
            # отвечает дольше, чем на отказ). Это не регион: повторный запуск
            # обычно проходит.
            if restart and restarts < 2:
                restarts += 1
                print(f"  [*] AICode не успел в дедлайн при старте — перезапускаю "
                      f"Antigravity ({restarts}/2)")
                _net_app_stop()
                _net_app_start()
                time.sleep(3)
                continue
            print("  [!] AICode не успел в дедлайн при старте — перезапусти Antigravity "
                  "и повтори `net status`")
            return 1
        if state != "blocked":
            _print_verdict(ob)
            return 1
        tried.append(cur)
        _print_verdict(ob)
        nxt = next((e["id"] for e in tbl["exits"]
                    if e["id"] not in tried and _net_exit_alive(e["addr"])), None)
        if nxt is None:
            print("  [!] живых выходов больше нет: подставь свой прокси "
                  "(`net enable --proxy socks5://…`) или включи VPN")
            return 1
        cmd_net_use(nxt)
        st = _net_state_load()
        st["switched_at"] = time.time()
        _net_state_save(st)
        print(f"  [*] пробую выход «{nxt}» (клиент повторит AICode в течение минуты)")


def _net_app_start() -> None:
    import subprocess
    exe = _antigravity_exe(find_all_targets().get("manager"))
    if exe is None:
        return
    if sys.platform.startswith("win"):
        subprocess.Popen([str(exe)], env=os.environ.copy())
    elif sys.platform == "darwin":
        subprocess.run(["open", "-a", "Antigravity"], capture_output=True)


def cmd_net(op: str | None, args) -> int:
    if op == "status":
        return cmd_net_status()
    if op == "check":
        return cmd_net_check()
    if op == "exits":
        return cmd_net_exits_update(args.url) if args.op == "update" else cmd_net_exits()
    if op == "use":
        return cmd_net_use(args.exit)
    if op == "enable":
        return cmd_net_enable(args.steer, args.exit, args.proxy, args.autostart)
    if op == "off":
        return cmd_net_off(args.restart)
    if op == "auto":
        return cmd_net_auto(args.restart)
    if op == "run":
        return cmd_net_run(args.exit, args.port, args.proxy, args.trace, args.service)
    print(f"укажите операцию: {TOOL_NAME} net status|check|exits|use|enable|auto|off|run")
    return 2


# -------------------------------------------------- daemon ---

def daemon_dir() -> Path:
    if sys.platform.startswith("win"):
        base = os.environ.get("APPDATA", str(Path.home() / "AppData" / "Roaming"))
        return Path(base) / TOOL_NAME
    return Path.home() / f".{TOOL_NAME}"


def _net_router_daemon() -> None:
    """Роутер потоком внутри демона: живёт, пока включён обход; при сбое
    перезапускается. Лог — net-router.log рядом с логами демона."""
    import threading

    def run():
        quiet = False
        while True:
            try:
                logp = daemon_dir() / "net-router.log"
                daemon_dir().mkdir(parents=True, exist_ok=True)
                with open(logp, "a", encoding="utf-8", errors="replace") as fh:
                    r = net_router_factory(log=lambda m: (fh.write(m + "\n"), fh.flush()))
                    r.follow = True
                    r.stop_when_disabled = True
                    r.listen()
                    r.serve_forever()
                    return          # остановлен выключением обхода
            except OSError as e:
                if not quiet:       # порт занят другим роутером — без спама
                    print(f"[!] роутер: {e}; повторю через 15 с")
                    quiet = True
            except Exception as e:
                print(f"[!] роутер: {type(e).__name__}: {e}")
            time.sleep(15)

    threading.Thread(target=run, daemon=True).start()


def daemon_run(poll: float = 5.0, once: bool = False):
    if not (0 < poll < float("inf")):
        print(f"[!] недопустимый интервал поллинга: {poll}")
        return 2
    print(f"[*] {TOOL_NAME} daemon: слежу за целями, интервал {poll}с (Ctrl+C — выход)")
    if not once and _net_state_load().get("enabled"):
        _net_router_daemon()      # refresh — разовая работа, роутер ему не нужен
    last: dict[str, str] = {}
    failed_at: dict[str, float] = {}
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
                except Exception as e:
                    st = f"scan-error:{e}"
                key = f"{name}:{str(p).lower()}"
                if st in ("unpatched",) or st.startswith("partial"):
                    # Неудачная попытка (locked/verify-failed/...) не запоминается:
                    # повторяем не чаще раза в минуту, пока состояние не изменится.
                    due = last.get(key) != st or \
                        time.monotonic() - failed_at.get(key, 0.0) >= 60.0
                    if due:
                        print(f"[!] {name} {st}: {p} — патчу…")
                        try:
                            res = do_unlock(p, True) if name == "manager" else do_patch_cli(p)
                        except Exception as e:
                            res = f"patch-error:{e}"
                        print(f"    -> {res}")
                        if patch_ok(res):
                            # Обход включён, бинарь обновился: вернуть переменную.
                            _net_reapply_after_patch()
                            failed_at.pop(key, None)
                            last[key] = st
                        else:
                            failed_at[key] = time.monotonic()
                            last[key] = st
                            continue
                elif st.startswith(("unknown", "ambiguous", "pattern", "scan-error")):
                    if last.get(key) != st:
                        try:
                            ident = f"sha8={sha8(p)} size={p.stat().st_size}"
                        except OSError:
                            ident = "sha8=? size=?"
                        print(f"[!] {name}: сигнатуры протухли ({st}) — "
                              f"запусти `{TOOL_NAME} learn {name}`; {ident}")
                    last[key] = st
                else:
                    last[key] = st
            if once:
                break
            time.sleep(poll)
        except KeyboardInterrupt:
            print("\n[*] daemon остановлен")
            break
    return 0


def _run_win(cmd: list[str]):
    import subprocess
    # schtasks пишет в кодовой странице консоли (cp866), а text=True читал бы
    # в ANSI (cp1251) — русские сообщения превращались в кракозябры.
    return subprocess.run(cmd, capture_output=True, text=True, encoding="oem",
                          errors="replace")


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
            print(f"[*] демон: не установлен\n    установка: {TOOL_NAME} daemon install")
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
    print(_c("Agysha - unlock Antigravity", "green", "bold"))
    print(_c("Clean - No keys - No telemetry", "green"))
    print(_c(f"{TOOL_NAME} {VERSION}", "white"))
    print("+------------------------------+-------------------------------------+")
    print("| " + _c("Repo", "yellow") + " " * 25 + "| " +
          _c("github.com/" + UPDATE_REPO, "white") + " " * 4 + "|")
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
        print("[10] Обход гео (net)         роутер + выход: включить и проверить по логу")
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
        if ch not in {str(i) for i in range(1, 11)}:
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
        elif ch == "10":
            cmd_net_status()
            try:
                go = input("\n  Запустить обход (net auto)? [y/N] > ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                go = ""
                print()
            if go in ("y", "yes", "д", "да"):
                print()
                cmd_net_auto(restart=False)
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
            if _arch is not None and PLANS_GATE.arch is not None and _arch != PLANS_GATE.arch:
                return ("not-found", None)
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
    if _locked_win(path):
        return ("locked", off)
    bak = path.with_name(path.name + ".preplansbak")
    # .preplansbak обязан соответствовать ТЕКУЩЕЙ сборке: устаревший от
    # прошлого бинаря откатывал бы чужую версию поверх текущей.
    try:
        stale = bak.exists() and sha8(bak) != sha8(path)
    except OSError:
        stale = False
    if stale:
        prevbak = path.with_name(path.name + ".preplansbak.prev")
        try:
            if prevbak.exists():
                prevbak.unlink()
            bak.rename(prevbak)
        except OSError:
            pass
    if not bak.exists():
        shutil.copy2(path, bak)
    with open(path, "r+b") as fh:
        for delta, fix in PLANS_GATE.fixes:
            fh.seek(off + delta)
            fh.write(fix)
        fh.flush()
        os.fsync(fh.fileno())
    check = path.read_bytes()
    for delta, fix in PLANS_GATE.fixes:
        if check[off + delta:off + delta + len(fix)] != fix:
            return ("verify-failed", off)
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
    if status == "locked":
        print("[!] файл занят запущенным приложением — закрой Antigravity и повтори")
        return 1
    if status == "verify-failed":
        print("[!] plans записался, но повторная проверка не сошлась — файл мог измениться на лету, проверь status")
        return 1
    if status == "ambiguous":
        print("[-] сигнатура неоднозначна, отказываюсь гадать")
        return 1
    print("[-] сигнатура не найдена: нужен language_server 2.40.0 x64, сначала обычный unlock")
    return 1


# ------------------------------------------------- autoupdate ---
UPDATE_REPO = "trustybird/agy-unlock"
UPDATE_CHECK_INTERVAL = 24 * 3600
UPDATE_ENV = "AGYSHA_NO_UPDATE"
_DOWNLOAD_TOTAL_TIMEOUT = 180


def _ver_core(v) -> tuple:
    s = str(v or "").strip()
    if s[:1] in ("v", "V"):
        s = s[1:]
    s = s.split("-")[0]
    parts = []
    for chunk in s.split("."):
        try:
            parts.append(int(chunk))
        except ValueError:
            parts.append(0)
    return tuple(parts) or (0,)


def _is_newer(latest, current) -> bool:
    a, b = _ver_core(latest), _ver_core(current)
    n = max(len(a), len(b))
    a += (0,) * (n - len(a))
    b += (0,) * (n - len(b))
    return a > b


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
                "name": "agysha.exe",
                "browser_download_url":
                    f"https://github.com/{UPDATE_REPO}/releases/download/{tag}/agysha.exe",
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


def _install_py_update(data: bytes, dest, expected_core: str) -> bool:
    dest = Path(dest)
    try:
        text = data.decode("utf-8")
    except Exception:
        return False
    # VERSION обязана быть настоящим присваиванием на верхнем уровне:
    # подстрока в комментарии/докстринге проверку проходить не должна.
    import ast as _ast
    try:
        tree = _ast.parse(text)
    except SyntaxError:
        return False
    want = expected_core
    found = any(
        isinstance(node, _ast.Assign)
        and any(isinstance(t, _ast.Name) and t.id == "VERSION" for t in node.targets)
        and isinstance(node.value, _ast.Constant) and node.value.value == want
        for node in tree.body
    )
    if not found:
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
    def _fail(msg):
        if _errlog is not None:
            _errlog.append(msg)
        return False

    try:
        tag = release.get("tag_name") or ""
        core = ".".join(str(x) for x in _ver_core(tag))
        opener = _open or urllib.request.urlopen
        if getattr(sys, "frozen", False):
            asset = _release_asset(release, "agysha.exe")
            url = asset.get("browser_download_url") if asset else None
            if not url:
                return _fail("exe asset not found in release")
            digest = (asset.get("digest") or "").lower()
            if not digest.startswith("sha256:"):
                return _fail("exe asset without sha256 digest, refused")
            dest_exe = _self_path()
            tmp = dest_exe.with_name(dest_exe.name + ".new" + str(os.getpid()))
            if not _download(url, tmp, _open=opener):
                return _fail("exe download failed")
            if _sha256_file(tmp) != digest[7:]:
                try:
                    tmp.unlink(missing_ok=True)
                except Exception:
                    pass
                return _fail("exe digest mismatch")
            if not _install_exe_update(tmp, dest_exe):
                return _fail("exe replace failed")
            return True
        url = f"https://raw.githubusercontent.com/{UPDATE_REPO}/{tag}/patcher.py"
        dest = _self_path()
        tmp = dest.with_name(dest.name + ".new" + str(os.getpid()))
        if not _download(url, tmp, _open=opener):
            return _fail("patcher.py download failed")
        try:
            data = tmp.read_bytes()
        except Exception as e:
            return _fail(f"patcher.py read failed: {e!r}")
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except Exception:
                pass
        if not _install_py_update(data, dest, core):
            return _fail("patcher.py rejected (VERSION/compile check)")
        return True
    except Exception as e:
        return _fail(f"install: {e!r}")


def autoupdate_check(force=False, _open=None, _now=None) -> str:
    disabled = any(os.environ.get(key, "") not in ("", "0")
                   for key in (UPDATE_ENV, "AGY_UNLOCK_NO_UPDATE"))
    if not force and disabled:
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
    if not _is_newer(tag, VERSION):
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


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog=TOOL_NAME, description="Agysha - unlock Antigravity (manager+cli+ide)")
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
    p_n = sub.add_parser("net", help="обход серверного вердикта по региону: роутер + выходы")
    nsub = p_n.add_subparsers(dest="net_op")
    nsub.add_parser("status", help="обход включён?, выход, вердикт Google по логу LS")
    nsub.add_parser("check", help="замеры: что проходит напрямую и через выходы (ничего не меняет)")
    p_x = nsub.add_parser("exits", help="таблица выходов и их живость")
    p_x.add_argument("op", nargs="?", default="list", choices=["list", "update"])
    p_x.add_argument("--url", default=None, help="откуда взять таблицу (update)")
    p_u = nsub.add_parser("use", help="выбрать выход (id, адрес или direct)")
    p_u.add_argument("exit")
    p_e = nsub.add_parser("enable", help="включить обход: роутер + переменная прокси + выход")
    p_e.add_argument("--steer", default="rename", choices=["rename"])
    p_e.add_argument("--exit", default=None, help="id или адрес выхода")
    p_e.add_argument("--proxy", default=None, help="свой прокси для хостов Antigravity")
    p_e.add_argument("--no-autostart", dest="autostart", action="store_false",
                     help="не ставить автозапуск роутера при входе")
    p_o = nsub.add_parser("off", help="выключить обход и вернуть как было")
    p_o.add_argument("--restart", action="store_true",
                     help="сам закрыть и снова открыть Antigravity")
    p_a = nsub.add_parser("auto", help="включить обход, если регион заблокирован, и доказать по логу")
    p_a.add_argument("--restart", action="store_true",
                     help="сам закрыть и снова открыть Antigravity")
    p_nr = nsub.add_parser("run", help="запустить роутер в этом процессе")
    p_nr.add_argument("--exit", default=None, help="id или IP выхода первым")
    p_nr.add_argument("--port", type=int, default=None)
    p_nr.add_argument("--proxy", default=None, help="чужой прокси http(s):// или socks5://")
    p_nr.add_argument("--trace", action="store_true", help="трассировка каждого туннеля")
    p_nr.add_argument("--service", action="store_true",
                      help="сервисный режим: остановиться, когда обход выключат")
    return ap


def _startup_autoupdate() -> None:
    """Report startup update failures without interrupting the selected command."""
    try:
        result = autoupdate_check()
        if result.startswith("updated "):
            print(f"[+] обновлено до {result[8:]}, перезапусти патчер")
        elif result == "error":
            print(f"[*] ошибка автообновления, подробности: {_autoupdate_error_path()}")
    except Exception as error:
        _write_error_log(_autoupdate_error_path(),
                         [f"startup hook: {error!r}", traceback.format_exc()])
        print(f"[*] ошибка автообновления, подробности: {_autoupdate_error_path()}")


def main(argv=None):
    if sys.platform.startswith("win"):
        # schtasks отдаёт cp866/cp1251, errors="replace" даёт U+FFFD —
        # без этого print падал бы в cp1251-консоли
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    ap = _build_parser()
    args = ap.parse_args(argv)
    if args.cmd not in ("version", "update"):
        _startup_autoupdate()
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
            return daemon_run(poll=args.poll, once=(args.op == "refresh"))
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
    if args.cmd == "net":
        return cmd_net(args.net_op, args)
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
