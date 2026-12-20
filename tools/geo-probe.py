#!/usr/bin/env python3
"""geo-probe — замер живости выходов по хостам Antigravity.

Обёртка над net_probe из patcher.py: TLS-соединение с настоящим SNI к IP
выхода (SNI-прокси geo-провайдера), запрос без токена, сертификат Google
проверяется. Регион проба НЕ различает — 401 отдаётся и напрямую из РБ, —
поэтому «жив» означает лишь «выход работает и отдаёт настоящий Google».
Вердикт Google по региону даёт только лог language_server:
`python patcher.py net status`.

  python tools/geo-probe.py                     # все хосты: напрямую и через таблицу выходов
  python tools/geo-probe.py --via 31.58.216.201  # конкретный вход
  python tools/geo-probe.py --host aicode.googleapis.com --path /v1alpha:fetchConfig --method GET
  python tools/geo-probe.py --json
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

_PATCHER = Path(__file__).resolve().parents[1] / "patcher.py"
_spec = importlib.util.spec_from_file_location("patcher", _PATCHER)
p = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = p
_spec.loader.exec_module(p)

MARK = {"ok": "жив, Google отвечает 401", "unknown": "жив, ответ без вердикта",
        "location": "отказ по региону", "dead": "не проходит", "cert": "не Google"}


def main(argv=None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass
    ap = argparse.ArgumentParser(description="Замер живости выходов по хостам Antigravity.")
    ap.add_argument("--host", action="append", default=None, help="хост; можно повторять")
    ap.add_argument("--path", default=None, help="путь (по умолчанию loadCodeAssist)")
    ap.add_argument("--method", default="POST")
    ap.add_argument("--via", action="append", default=None,
                    help="IP входа; можно повторять; 'direct' = без входа")
    ap.add_argument("--timeout", type=float, default=6.0)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    hosts = a.host or list(p.NET_HOSTS)
    vias = [("direct", None)]
    if a.via:
        vias = [("direct", None) if v == "direct" else (v, v) for v in a.via]
    else:
        vias += [(e["addr"], e["addr"]) for e in p._net_exits_load()["exits"]]
    jobs = [(h, name, via) for h in hosts for (name, via) in vias]
    with ThreadPoolExecutor(max_workers=12) as ex:
        rows = list(ex.map(lambda j: (j[1], p.net_probe(j[0], j[2], a.timeout,
                                                         a.path, a.method)), jobs))
    if a.json:
        print(json.dumps([r for _n, r in rows], ensure_ascii=False, indent=1))
        return 0
    print(f"{'host':36} {'via':16} {'st':4} {'ms':>6}  результат")
    for name, r in rows:
        st = "-" if r["status"] is None else r["status"]
        tail = "" if r["alive"] else f"  ({r['err']})"
        print(f"{r['host']:36} {name:16} {st!s:4} {r['ms']!s:>6}  "
              f"{MARK.get(r['kind'], r['kind'])}{tail}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
