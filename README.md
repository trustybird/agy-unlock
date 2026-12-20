# Agysha - unlock Antigravity

Снимает клиентскую проверку региона в Google Antigravity на Windows, macOS и Linux.
Находит Desktop, IDE и CLI, делает бэкапы и применяет патчи. Python 3.8+, без сторонних зависимостей.

Патч не отменяет серверные ограничения Google: при отказе по IP нужен обход `net` (ниже),
VPN или geo-DNS.
Ограничения аккаунта и подписки он не снимает.

## Обход серверного отказа по региону (`net`)

Патч снимает только клиентские проверки. «Где ты находишься» Google решает на
API-хостах по IP: из РБ и РФ сервис AICode отвечает `403 LOCATION_NOT_ELIGIBLE`,
и часть функций спрятана. `net` заводит трафик хостов Antigravity в локальный роутер,
а роутер отправляет его через выход из таблицы. TLS не расшифровывается,
вход (accounts/oauth2) идёт напрямую.

```sh
agysha net status           # включён ли обход, какой выход, что отвечал Google
agysha net auto             # включить обход, если регион заблокирован, и доказать по логу
agysha net auto --restart   # то же, закрыв и снова открыв Antigravity
agysha net exits            # таблица выходов и их живость
agysha net use <id>         # сменить выход; работающий роутер подхватит сам
agysha net check            # что проходит напрямую и через выходы; ничего не меняет
agysha net off              # выключить обход и вернуть как было
```

Как это устроено:
- в `language_server.exe` единственный литерал `https_proxy` заменяется на `AGYSHA_PROX`
  той же длины, а пользователю ставится переменная `AGYSHA_PROX`. Её читает только
  пропатченный бинарь: `HTTPS_PROXY` и остальные программы не затронуты;
- роутер слушает `127.0.0.1:17890` и стартует при входе в систему (ключ Run пользователя);
- вердикт берётся из лога `language_server`: три минуты после запуска без отказов —
  регион принят. Проба без токена различает только живость выхода, а не регион;
- при старте AICode иногда не успевает в собственный дедлайн (в наших опытах 7 запусков
  из 10 удачны). Это не отказ по региону: `net status` покажет его отдельно,
  повторный запуск проходит.

Таблица выходов — `net-exits.json` в корне репозитория, `net exits update` забирает её
с GitHub; локальная копия перекрывает встроенную.

## Установка

Установи Python 3.8+ и закрой Antigravity. Установщик автоматически применит патч.

**Windows — PowerShell:**

```powershell
irm https://raw.githubusercontent.com/Ezhuk1/agysha/main/install.ps1 | iex
```

**Windows — CMD:**

```cmd
curl -fsSL https://raw.githubusercontent.com/Ezhuk1/agysha/main/install.cmd -o install.cmd && install.cmd && del install.cmd
```

**Linux / macOS:**

```sh
curl -fsSL https://raw.githubusercontent.com/Ezhuk1/agysha/main/install.sh | bash
```

После установки перезапусти терминал и Antigravity. На Linux/macOS добавь `~/.local/bin` в `PATH`, если установщик попросит.
На macOS при `Operation not permitted` разреши терминалу «Управление приложениями» в настройках конфиденциальности;
для записи в `/Applications` могут потребоваться права `sudo`.

## Команды

```sh
agysha                       # интерактивное меню
agysha status                # найденные установки и состояние патчей
agysha unlock all            # применить патчи повторно
agysha doctor                # диагностика патчей, логов и сети
agysha restore all           # восстановить из бэкапов
agysha daemon install        # автопатч после обновлений Antigravity
agysha daemon uninstall      # удалить автозапуск
agysha update                # обновить Agysha
```

Перед откатом закрой Antigravity. Если включён автопатч, останови его: на Linux —
`systemctl --user disable --now agysha.service`, на Windows — `schtasks /end /tn agysha`.
Затем выполни `agysha daemon uninstall` и `agysha restore all`. Запущенный вручную `daemon run` останови через Ctrl+C.
Бэкапы `.agybak` сохраняются рядом с файлами. Если установок несколько, `unlock all` выбирает свежую;
для конкретного файла используй `agysha unlock manager --path "путь/к/language_server"`.

Если доступ всё ещё закрыт, запусти `agysha doctor`: он различает ошибки патча, сети и отказы Google.
При отказе по региону он предложит `agysha net auto`.
Автообновление Agysha проверяется раз в сутки; отключение — переменная окружения `AGYSHA_NO_UPDATE=1`.
Все команды доступны и из клона: вместо `agysha` используй `python patcher.py` (`python3` на Linux/macOS).

## Разработка

Тесты: `python -m unittest discover -s tests -v`. Сборка Windows EXE: `build.ps1` или `build-exe.cmd` → `dist/agysha.exe`.

Основано на [trustybird/agy-unlock](https://github.com/trustybird/agy-unlock).
Источники сигнатур и атрибуция — в заголовке [patcher.py](patcher.py).
