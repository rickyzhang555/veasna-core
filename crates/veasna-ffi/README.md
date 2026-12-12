# veasna-ffi

The Veasna Messenger Lite engine for phones: one UniFFI object, `Messenger`, with the calls the
desktop app makes (account, contacts, pairing, linking, messages, files, profiles, reputation,
search, settings) and a `Listener` for events. The app keeps no protocol logic, crypto or
networking of its own; it keeps the 32-byte key that locks the database in the platform keystore
and passes it in.

Build for Android (needs the NDK and `cargo-ndk`):

    cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 --platform 26 \
        build -p veasna-ffi --lib --release

Kotlin bindings, from any built copy of the library:

    cargo run -p veasna-ffi --bin uniffi-bindgen -- generate \
        --library path/to/libveasna_ffi.so --language kotlin --out-dir out

The Kotlin package is `im.veasna.core` (`uniffi.toml`).
