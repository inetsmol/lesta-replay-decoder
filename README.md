# Rust-декодер `.mtreplay`

Библиотека Rust, нативный CLI и модуль WebAssembly для чтения реплеев «Мира танков».
Общее ядро работает с байтами в памяти без Python и веб-сервера.

Для воспроизведения используйте [playback v1](docs/playback.md).
Профиль сохраняет время пакетов, координаты и углы корпуса, изменения HP,
режимы камеры и распознанные команды увеличения. В комплект входят схемы протокола для версий 1.44.0.0–1.47.0.0. Модели техники поставляются отдельно.

Подключение в Cargo.toml потребителя по Git:

```toml
[dependencies]
lesta-replay-decoder = { git = "https://github.com/inetsmol/lesta-replay-decoder.git", version = "=0.4.0" }
```

Фиксируйте Cargo.lock приложения или указывайте конкретную ревизию через rev.

## Сборка

```bash
cargo build --release --locked
cargo test --locked --lib --bin lesta-replay-decoder
```

## CLI

```bash
cargo run --release -- decode /path/to/replay.mtreplay
```

Короткая сводка без списка событий:

```bash
cargo run --release -- decode /path/to/replay.mtreplay --summary
```

Профиль для разбора боя: только бинарная секция, события и позиции с участием
владельца, `health_changed`/`vehicle_killed` всех машин, период арены и сырые
пакеты. Флаг `--resolved` добавляет аргументы методов, состояние машин, комплектацию и события компонентов.

```bash
cargo run --release -- decode /path/to/replay.mtreplay --profile analysis --resolved
```

В Rust передайте байты реплея в `analyze_replay(input, &DecodeLimits::default())`.
В WASM после `prepare` и записи байтов вызовите `analysis()`. При успехе
`bytes()` и `length()` задают UTF-8 JSON, при ошибке содержат текст ошибки.
Декодирование использует только бинарную секцию. Проверяйте
`diagnostics.protocol_schema.loaded` и `diagnostics.network_objects.owner_records_complete`.
Версия без точного совпадения не получает семантику соседней версии.
Байтовые поля представлены в hex, ключи словарей JSON всегда строки.

Для новой версии добавьте в `schemas/` проверенные файлы методов, свойств и
компонентов с одинаковой версией и пересоберите библиотеку. Каталог
`*.post_progression.json` доступен потребителям отдельно.

Все команды возвращают versioned JSON envelope. Для временной совместимости с
прямыми consumers старого CLI доступен raw output:

```bash
cargo run --release -- decode /path/to/replay.mtreplay --summary --legacy-json
```

Команда `--version` сохраняет binary handshake
`lesta-replay-decoder <version> protocol=1`. Структуры ответа описаны в [src/contract.rs](src/contract.rs).

Аудит каталога:

```bash
cargo run --release -- audit /path/to/replays --report rust_audit.json --progress-every 100
```

Поле `data` versioned envelope содержит прежнюю структуру:

- `binary_sha256`
- `packet_count`
- `packet_type_counts`
- `events`
- `estimated_values.damage`
- `estimated_values.kills`
- `owner_vehicle_id`
- `protocol_notes`

## Текущий статус

- извлечение бинарной части после JSON-блоков;
- Blowfish/XOR/zlib;
- парсинг пакетов;
- `Vehicle.method_id=3/5/6/7/8/10/66`;
- HP snapshot из пакетов видимости `0x03/0x05`;
- kill-коды `0611`, `0614`, `0615`, `0618`;
- безопасный разбор простых pickle scalar/tuple payload;
- расчет `damage` и `kills` владельца реплея.
