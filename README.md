# agy-unlock-analog

Снимает региональную блокировку Google Antigravity на Windows, macOS и Linux.

## Что делает

- Сам находит установленные приложения и патчит проверку региона:
  - Antigravity 2.0 — бинарь `language_server`;
  - Antigravity CLI — бинарь `agy`;
  - Antigravity IDE — файл `main.js` (патч байтовый: CRLF в сборках 2.34 сохраняется, плюс чистка кэшей);
  - Antigravity Desktop — `resources/app.asar` (см. ниже).
- Три механизма на бинарях, дополняют друг друга:
  - **байтовые гейты** — точечные правки переходов (`hasValidAuth`,
    eligibility-экран, CLI v1/v2/backend/plan, ARM64);
  - **rename-гейт** (подход [confeden/Antigravity](https://github.com/confeden/Antigravity),
    без копирования кода) — переименование литерала `ineligible` →
    `inexigible` одинаковой длины. 10 байт → 10 байт: смещения, релокации и
    размер файла не меняются, откат из `.agybak` байт-в-байт. Переименовывается
    **каждое** вхождение по всему файлу (в 2.40 их 30): кроме имён protobuf-полей
    в дескрипторе и Go-тегах это кодовые литералы вроде
    `codeassistclient.ineligibleReasonsMatch`, по которым клиент и решает,
    показывать ли ineligible-экран. Не зависит от раскладки кода и архитектуры,
    поэтому работает и на arm64, где байтовые гейты не совпадают.
    Если байтовые гейты не нашлись, а rename применился — разблокировка
    засчитывается.
  - **второй rename-гейт** — поле `license_required` → `licenxe_required`
    (и `licenseRequired` → `licenxeRequired`), тоже одинаковой длины.
    В 2.40 серверный отказ unified sign-in приходит этим полем
    (`failure_kind=license_required`), и одного `plans`-гейта мало: клиент
    парсит поле и снова показывает «not eligible». Переименовывается каждое
    вхождение `license_required` / `licenseRequired`; тип
    `LicenseRequiredInfo` не затрагивается. Применяется в `unlock` вместе
    с остальными гейтами и входит в общий бэкап `.agybak`.
    Это снимает клиентскую блокировку, но не серверный вердикт по IP:
    если в логе `plans.go ... refusal="... not currently available in your
    location."`, Google отказал по адресу — нужен geo-DNS или VPN, патч
    тут не поможет (`doctor` теперь так и говорит).
- Desktop ≥ 2.4 (модульный шелл, auth переехал в language_server):
  определяется автоматически — JS-патч не применяется, достаточно патча
  бинарей.
- `app.asar` поддерживается: `dist/main.js` читается прямо из архива;
  старая архитектура распаковывается (`app.asar` → `app.asar.bak`,
  Electron предпочитает каталог `resources/app`), откат возвращает архив.
- Перед изменением делает бэкап `<файл>.agybak`, откат — одной командой.
- Если файл занят запущенным приложением — установщик сам останавливает
  мешающие процессы (Antigravity.exe, language_server*, с выводом PID)
  и не считает занятый `app.asar` «отсутствующим main.js».
- Байтовые гейты знают обе раскладки eligibility (`2.21` и сжатую `2.29`),
  а hasValidAuth — ещё и длинный disp32-хвост `language_server` 2.40;
  при неизвестном хвосте кадра — loose-кандидат из `learn` (только если он один).
- CLI 1.5.28+: логин проверяет флаг не в RAX, а в RCX (AuthResult), и рядом
  живёт отдельный `checkConsumerPlanEligibility`. Поэтому патч применяет
  **все** найденные гейты CLI, а не первый: иначе вход снимался, а плановый
  отказ оставался. Сигнатуры x64/ARM64 сняты с публичных реверсов (MIT).
  Кодовый план-патч — независимая страховка
  к rename-гейту `license_required`, если строку в новой сборке переименуют.
- Умеет переживать обновления:
  - `daemon` — фоновый автопатч после обновлений;
  - автообновление самого патчера: при запуске (не чаще раза в сутки) тихо
    проверяет последний релиз на GitHub, скачивает и устанавливает свежую
    версию; отключение — env `AGY_UNLOCK_NO_UPDATE=1`, ручная проверка —
    командой `update`; ошибки проверки/установки и запуска Antigravity
    пишутся только в лог-файл, в консоли — лишь путь к нему;
  - гейт `plans` (jne→nop в проверке планов language_server 2.40) теперь
    применяется автоматически в конце `unlock`, вместе с обычными гейтами;
    на сборках без этой сигнатуры пропускается молча; отключить —
    `unlock --no-plans`. Команда `plans` осталась для ручного повтора и
    проверки (`plans --check`); бэкап — `.preplansbak`, откат при закрытом
    приложении — скопировать его поверх `language_server.exe`;
  - `learn` — сам находит гейты заново, если новая сборка не совпала
    со встроенными сигнатурами;
  - `sigs` — импорт/экспорт паков сигнатур.
- `doctor` — диагностика «пропатчено, но ineligible»: состояние патча,
  ошибки из логов language_server/CLI, DNS- и TCP-этап до API-доменов.
  Вердикты разделены: отказ по региону, `402 Payment Required` на обмене
  токена (вердикт Google по аккаунту/региону — DNS не при чём) и мёртвый
  релей (DNS отвечает, TCP:443 нет). Домены входа (`oauth2`, `accounts`,
  `www`) обязаны идти в настоящий Google: подмена на них ломает вход, это
  не «geo-DNS не покрывает». Если ни один API-домен не ушёл на релей,
  doctor так и пишет («geo-DNS не настроен»), а не «покрытие нормальное».
  2.40 грузит планы с `daily-cloudcode-pa.googleapis.com` — домен тоже
  проверяется, и отказ ловится уже после нашего rename (`licenxe_required`),
  а не только по исходному `license_required`.
- Только стандартная библиотека Python, без телеметрии.

Важно: клиентский патч недостаточен сам по себе — Google проверяет регион
ещё и на стороне сети, поэтому дополнительно нужен DNS с подменой геолокации.
Без него доступ всё равно будет отклонён.

## Установка и патчинг одной командой

Нужен Python 3.8+. Перед установкой закрой Antigravity.

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/trustybird/agy-unlock/main/install.ps1 | iex
```

Windows CMD:

```cmd
curl -fsSL https://raw.githubusercontent.com/trustybird/agy-unlock/main/install.cmd -o install.cmd && install.cmd && del install.cmd
```

Linux / macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/trustybird/agy-unlock/main/install.sh | bash
```

Скрипт сам найдёт приложения, сделает бэкапы и пропатчит. Больше ничего
нажимать не нужно.

## macOS: особенности

- Нужен Python 3.8+ (в системе его нет — ставь с python.org).
- Запись в `/Applications` требует прав: закрой Antigravity и при
  отказе запускай с `sudo` (установщик сам попробует через `sudo`).
- В **macOS 13+ (Ventura / Sonoma / Sequoia)** действует защита App Management:
  если запись отклонена с `Operation not permitted`, откройте:
  *Системные настройки → Конфиденциальность и безопасность → Управление приложениями*
  и разрешите **Терминал**.
- **Корректная подпись кода:**
  Переподписывается **только сам пропатченный бинарник** (`language_server` / `agy`)
  ad-hoc подписью (`codesign --force --sign - --preserve-metadata=identifier`)
  без Hardened Runtime и restricted entitlements (которые на Apple Silicon
  приводят к SIGKILL со стороны AMFI), и с файла и бандла снимается атрибут карантина
  (`xattr -dr com.apple.quarantine`).
  Сам бандл `Antigravity.app` и вложенный `Electron Framework` намеренно **НЕ переподписываются**,
  так как `language_server` запускается как независимый дочерний процесс, а нарушение
  оригинальной подписи Google ломало бы Library Validation, Gatekeeper и macOS Keychain.
- Apple Silicon (M1/M2/M3/M4) и Intel поддерживаются.
- Запись бинаря идёт через временный файл рядом: бинарник подписывается
  **до** перемещения на место, что гарантирует получение свежего vnode в ядре.

### Если приложение ранее было повреждено старой версией патчера

Если на macOS ранее запускался старый скрипт, который переподписал весь бандл и
приложение крашится при запуске (`EXC_CRASH (SIGABRT)` / `different Team IDs`),
проще всего переустановить Antigravity:
1. Удалите `Antigravity.app` из `/Applications`.
2. Скачайте свежий DMG с официального сайта и перетащите его заново в `/Applications`.
3. Запустите обновлённый `install.sh`.

### Диагностика: «пропатчено, но всё равно ineligible / 400»

```sh
agy-unlock-analog doctor
```

Проверяет три слоя и подсказывает, где именно сломалось:

1. **клиент** — статус гейтов manager (auth/elig/rename);
2. **лог language_server** — ищет отказ региона от сервера Google. Два
   вида, и оба означают, что клиентский патч тут бессилен:
   - `FAILED_PRECONDITION (code 400): User location is not supported for
     the API use` (встречается и как `LOCATION_NOT_ELIGIBLE`, и как
     «Detected location: XX»);
   - `403 UNSUPPORTED_LOCATION` при входе — «Your current account is not
     eligible … because it is not currently available in your location».
     В новых сборках это не ineligible-экран, а отказ
     `get_auth_status` / `onboardUser`: в логе нет ни слова `ineligible`,
     ни кода страны — только `reason` в JSON и дубль в строке `API Error`.
     Doctor считает такую пару один раз и берёт дату со строки с штампом.
     Отдельно ловится отказ планов 2.40 (`plans.go: not eligible … not
     currently available in your location`) — в том числе в уже
     пропатченном виде (`error_kind=licenxe_required`).
     Ищутся все известные места логов, а не один жёсткий путь:
     `%APPDATA%` / `~/Library/Application Support` / `~/.config` →
     `Antigravity/logs/language_server.log` и `<сессия>/ls-main.log`,
     на macOS ещё `~/Library/Logs/Antigravity/*.log`, плюс
     `~/.gemini/{antigravity,antigravity-cli}/log/{cli-*,language_server*}.log`.
     Если единственный найденный лог старый (больше 30 минут без записей),
     doctor пишет «лог старый» и просит воспроизвести проблему — иначе
     «проблем не видно» врёт: отказ лежит в другом файле.
3. **DNS / Сеть** — Google блокирует запросы к `cloudcode-pa.googleapis.com`
   по российскому IP. Для работы на macOS требуется активный VPN на всю систему,
   geo-DNS или прокси для language_server (`https_proxy`).

### Если на macOS «не срабатывает»

Частые причины, по порядку проверки:

1. **Приложение не перезапущено.** Патч пишется в файл, но уже запущенный
   `language_server` продолжает работать со старым кодом. Установщик
   останавливает бэкенд сам (`language_server`), но если Antigravity запускать
   заново вручную — закрой его полностью и открой заново.
2. **На Apple Silicon работает только rename-гейт.** Байтовые гейты
   написаны под x86-64 и на arm64-бинаре не совпадут никогда. Архитектура
   видна в `agy-unlock-analog status` (`arch: arm64`). Если rename-гейт не
   применился — сборка новая, помогает `agy-unlock-analog learn manager`.
3. **Бит подписи.** Если приложение падает на старте — `agy-unlock-analog sign`
   (раздел выше).
4. **Регион на стороне сети.** Клиентский патч снимает проверку в клиенте,
   но Google отказывает и по сети — нужен geo-DNS или VPN на всю систему.
   Показывает `doctor`.

### Если IDE не патчится (сборка 2.34, CRLF)

В новых сборках Antigravity IDE файл
`%LOCALAPPDATA%\Programs\Antigravity IDE\resources\app\out\main.js`
поставляется с переводами строк CRLF (`\r\n`). Старые патчеры ищут гейт
по шаблону с LF и из-за этого пишут `mainjs-missing` / `pattern-not-found`.
Здесь CRLF не проблема: `main.js` читается и патчится как **байты**, меняется
только сам гейт, переводы строк и строковые литералы остаются нетронутыми.

Если `unlock ide` всё же пишет `ide-gate-missing`, патчер теперь добавляет
подсказку: переводы строк, число `.isGoogleInternal`, версию из
`app/package.json`. Проверьте:

```sh
agy-unlock-analog status        # показывает версию IDE и newlines
agy-unlock-analog doctor        # отдельная строка ide: ...
agy-unlock-analog unlock ide
```

- Если в подсказке указана сборка **2.34+** и модульный шелл
  (`languageServer`/`ipcHandlers`) — auth ушёл в `language_server`, и
  JS-патч IDE **не нужен**: достаточно `agy-unlock-analog unlock manager`
  (и `unlock cli` для CLI).
- Если версия старее — обновите патчер до свежей версии из этого репозитория
  и/или выполните `agy-unlock-analog learn ide` (новые сигнатуры).
- Если на скриншоте ошибка `mainjs-missing` — это **другой патчер**: в этом
  репозитории такого кода нет. Поставьте свежую версию отсюда:
  `irm https://raw.githubusercontent.com/trustybird/agy-unlock/main/install.ps1 | iex`.

Регресс-тесты (обработчик CRLF и rename-гейт): `python -m unittest discover -s tests -v`.

Проверить состояние одной командой:

```sh
agy-unlock-analog status
agy-unlock-analog doctor
```

Если установок несколько (старая и 2.6.0), `status` перечисляет все копии,
но `unlock all` патчит только свежую — остальные явно через
`--path "<файл>"`, патчер подскажет их пути.

## Готовый exe (без Python)

Последняя сборка: https://github.com/trustybird/agy-unlock/releases/latest —
файл `agy-unlock-analog.exe` (в старых релизах он называется
`agy-unlock_vX.Y.Z.exe`). Скачай и запусти, меню всё покажет.
