# Playback v1

Профиль `playback` существует на уровне библиотеки. CLI и строгий адаптер
Python по-прежнему принимают только свои профили. Код обработки контейнера,
бинарного блока, пакетов, поз и HP находится в `src/lib.rs`.
`src/playback.rs` проецирует поток в данные просмотра. Для подключения
в любое Rust-приложение достаточно зависимости Cargo по пути к корню репозитория
или по Git с фиксацией ревизии. Python, БД и схемы
аналитики для этого вызова не нужны.

```rust
use lesta_replay_decoder::{playback, DecodeError, DecodeLimits};

fn open(bytes: &[u8]) -> Result<playback::Playback, DecodeError> {
    playback::decode(bytes, &DecodeLimits::default())
}
```

Из корня репозитория (проверено с Rust 1.95.0):

```sh
cargo build --release --locked --bin lesta-replay-decoder --example playback
cargo test --locked --lib --bin lesta-replay-decoder
target/release/examples/playback /path/to/file.mtreplay > /dev/null
rustup target add wasm32-unknown-unknown
cargo build --manifest-path wasm/Cargo.toml --release --locked --target wasm32-unknown-unknown
```

Пример пишет в stdout JSON для сверки, в stderr время декодирования, подготовки
метаданных и полной сериализации в мс, затем размер компактного результата
в байтах. Лимиты берёт из окружения CLI. При экспорте вызывайте
`metadata_json(&limits)` для проверки суммарного размера метаданных и обоих
массивов. Вход до 64 МиБ, каждый JSON до 8 МиБ, сжатые данные до 64 МиБ,
распакованные до 128 МиБ, коэффициент до 100, до миллиона пакетов и 500 тыс.
поз и событий вместе, выход до 256 МиБ.

### Автономный модуль

Файл `wasm/target/wasm32-unknown-unknown/release/mtreplay_wasm.wasm`
не требует импортов. У адаптера собственный Cargo.lock.
При обновлении зависимостей сверяйте оба lock-файла. Версию ядра
обновляйте в обоих Cargo.toml, lock-файлах и у потребителей.

1. Создайте экземпляр на запись. Версия UTF-8 лежит в экспортированной
   memory по адресу version(), длина version_len().
2. Вызовите prepare(n), проверьте ненулевой адрес и запишите туда n байт.
3. Вызовите playback(), затем при успехе serialize(). При нулевом результате
   любого вызова прочитайте UTF-8 ошибку по bytes(), length() и завершите работу.
4. После успеха bytes(), length() дают JSON метаданных schema=1. По keys()
   находятся count() пар i32 (индекс пакета с нуля, ID техники), по poses()
   столько же семёрок f32 (секунды, X, Y, Z, yaw, pitch, roll в радианах).
   Все смещения в байтах, порядок little-endian. Создавайте представления
   после роста памяти. Скопируйте нужные массивы до освобождения экземпляра
   или повторного prepare(). Worker просмотрщика завершается после ответа.
5. События хранят исходные index и time. mode содержит строку режима,
   zoom — кратность строго распознанного applyZoom, health — vehicle, old,
   new и source из существующего декодера. Пропуски не заполняются.
   При отсутствии полных поз возвращается invalid_playback.

Метаданные заголовка ограничены картой, версией и техникой (ID, команда,
тип, максимум HP). Имена игроков, чат и сырые пакеты не экспортируются.
