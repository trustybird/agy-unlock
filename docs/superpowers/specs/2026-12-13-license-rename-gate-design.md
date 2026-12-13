# Дизайн: rename-гейт для license_required (2.40)

Дата: 2026-12-13

## Зачем

После успешного входа через rename-гейт `ineligible → inexigible` свежий логин
в 2.40 всё равно отклоняется: `plans.go:332 ... refusal ... shown=true`,
`failure_kind=license_required`. В бинарнике найдено поле protobuf
`license_required` / `licenseRequired` (дескриптор + Go-тег) — тот же тип
клиентского гейта, что и `ineligible`. Текущий `plans`-гейт этот путь не закрывает.

## Подход (выбран A)

Добавить второй rename-гейт той же механики: `license_required → licenxe_required`
(16 байт), `licenseRequired → licenxeRequired` (15 байт). Длины сохранены —
смещения, релокации и размер PE не меняются. Меняем только:
- `\x0a\x10 license_required` (FieldDescriptorProto.name),
- `\x52\x0f licenseRequired` (FieldDescriptorProto.json_name),
- `name=license_required` и `json=licenseRequired` в Go-теге.

Не трогаем `LicenseRequiredInfo` (другая регистровка, тип, не поле).

## parts

- Параметризовать существующие `_scan_rename_offsets`, `_filter_rename_offsets`,
  `rename_state`, `_apply_rename` шаблоном/заменой/префиксами; сохранить их
  текущие сигнатуры как значения по умолчанию.
- Добавить константы и обёртки `license_rename_state` / `_apply_license_rename`.
- В `scan_manager` добавить результат `license-rename` (если поле найдено).
- В `do_unlock` считать это поле нуждающимся в патче и применять вместе с
  `ineligible`; на ошибки/уже-пропатчено — без изменений.
- Обновить README, bump версии до 2.4.7, новый релиз.

## Цели / не-цели / анти-цели

- Цель: свежий логин 2.40 проходит без `license_required`.
- Не-цель: менять сетевую проверку, `plans`-гейт и байтовые гейты.
- Анти-цель: ломать откат `.agybak` — он остаётся байт-в-байт.

## Критерии приёмки

- На реальном 2.40: `status` показывает `license-rename=patched`.
- Повторный `unlock` — `already-patched`.
- `ineligible`-тесты и все старые тесты проходят.
- Новый тест: тип `LicenseRequiredInfo` не изменяется.
