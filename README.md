# Rust-декодер `.mtreplay`

Библиотека Rust, нативный CLI и модуль WebAssembly для чтения реплеев «Мира танков».
Общее ядро работает с байтами в памяти без Python и веб-сервера.

Для воспроизведения используйте [playback v1](docs/playback.md).
Профиль сохраняет время пакетов, координаты и углы корпуса, изменения HP,
режимы камеры и распознанные команды увеличения. Клиентские схемы и модели техники в комплект не входят.

Подключение в Cargo.toml потребителя по Git:

```toml
[dependencies]
lesta-replay-decoder = { git = "https://github.com/inetsmol/lesta-replay-decoder.git", version = "=0.3.0" }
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
пакеты для Python-обогащения:

```bash
cargo run --release -- decode /path/to/replay.mtreplay --profile analysis
```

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
