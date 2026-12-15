# Agysha - unlock Antigravity

Снимает клиентскую проверку региона в Google Antigravity на Windows, macOS и Linux.
Находит Desktop, IDE и CLI, делает бэкапы и применяет патчи. Python 3.8+, без сторонних зависимостей.

Патч не отменяет серверные ограничения Google: при отказе по IP может понадобиться VPN или geo-DNS.
Ограничения аккаунта и подписки он не снимает.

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
Автообновление Agysha проверяется раз в сутки; отключение — переменная окружения `AGYSHA_NO_UPDATE=1`.
Все команды доступны и из клона: вместо `agysha` используй `python patcher.py` (`python3` на Linux/macOS).

## Разработка

Тесты: `python -m unittest discover -s tests -v`. Сборка Windows EXE: `build.ps1` или `build-exe.cmd` → `dist/agysha.exe`.

Основано на [trustybird/agy-unlock](https://github.com/trustybird/agy-unlock).
Источники сигнатур и атрибуция — в заголовке [patcher.py](patcher.py).
