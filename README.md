# tgapir

MTProto 2.0 client on Rust with JNI and C/C++ bindings. **Telegram API transport only**: connection,
auth-key creation, encryption, sending requests, receiving results and updates. No session
database and no caches (peers, files, messages, pts): the host application owns all of that.
Auth keys come in through the config and leave through the `AuthKey` event.

Schema: `schema/telegram_api.tl` + `mtproto_api.tl` from tdlib master, **layer 236**
(`schema/LAYER`). Update it with `scripts/update-schema.sh`.

## Crates

| crate | role |
|---|---|
| `tl-parser` | TL schema parser (flags, `flags2`, generics `{X:Type}`/`!X`, CRC32 ids) |
| `tl-gen` | Rust code generator: `types` / `enums` / `functions`, `new(required…)` constructors |
| `tl-types` | generated code (build.rs) + zero-copy runtime (`Reader`, `Obj`, `Vector`, `Bytes`) |
| `mt-crypto` | AES-256-IGE/CTR (AES-NI / ARMv8 AES / table backend for armv7), KDF v2/v1, RSA_PAD, DH, pq |
| `mt-proto` | sans-IO core: transports, handshake, session, buffer pool, gzip |
| `mt-net` | mio reactor: connections, timers, reconnects, key registry |
| `tgapir` | public Rust API: `Client`, typed `invoke`, `call` futures, `RpcError`, 2FA `password::srp_answer` |
| `tgapir-jni` | `libtgapir.so` / `.dll` / `.dylib`, natives for `org.tgapir.NativeClient` |
| `tgapir-capi` | `libtgapir_c` (shared + static), C ABI `include/tgapir.h`, C++17 wrapper `include/tgapir.hpp` |

## Design

- **Zero-copy TL.** Every generated type is `Copy` and borrows from the buffer. Object fields are
  `Obj<'a, T>`: a slice that is decoded only on `.get()`. Vectors are lazy iterators. An object
  that was read re-encodes byte for byte without being parsed.
- **Owned results without copies.** `tgapir::Owned<enums::Updates<'static>>` keeps the pooled
  buffer and hands out typed views on demand. It is `Send`, so it can be stored or moved to
  another thread. Every generated type implements `tl::View` for this.
- **Zero allocation in steady state.** Packets and results live in pooled buffers (`BufMut` → `Bytes`
  without copying), and storage goes back to the pool. The test `crates/mt-proto/tests/alloc.rs`
  runs 10,000 request/response rounds with **0** allocations after warm-up.
- **Network runtime tests without the network.** `crates/mt-net/tests/mock.rs` runs the real runtime
  against a local mock server: obfuscated2, padded intermediate and MTProto 2.0 with a key the test
  supplies (PFS off, so no RSA handshake). It checks answers and `initConnection`, `rpc_error`,
  `gzip_packed`, updates, `bad_server_salt`, a dropped connection (resent with the original
  msg_id), time correction after `bad_msg_notification` 16, `new_session_created`, `future_salts`
  and cancel. The suite takes ~10 ms. Breaking the retransmit after a new salt in the session
  makes it fail.
- **In place.** IGE/CTR encrypt the packet buffer itself. The transport header is written into
  reserved space, and incoming data is decrypted where it was read. Frames larger than 32 KB
  are read straight into their own buffer.
- **Non-blocking.** N mio threads (`epoll`/`kqueue`/IOCP). Main connections live on thread 0;
  downloads and uploads go to the others. Commands go through a lock-free queue plus a coalesced
  `Waker`. There are no locks on the hot path; a mutex guards only auth-key creation (cold path).
- **Connect.** Happy eyeballs: when the first address has not answered after 300 ms, the next
  one starts alongside it, up to 3 in flight. The first to connect wins. There is no racing
  through SOCKS5.
- **Session.** Containers, batched acks (20 ms), future salts, time correction on
  `bad_msg_notification` 16/17, a new session on 32/33, `bad_server_salt`, `msg_resend_req`,
  `msg_detailed_info`, gzip, `rpc_drop_answer` on cancel, `ping_delay_disconnect`. After a reconnect,
  unanswered requests are sent again under their **original msg_id**, so the server deduplicates them.
- **Transports.** abridged / intermediate / padded intermediate, obfuscated2. The default is
  obfuscated padded intermediate.
- **Proxies.** MTProxy with plain, `dd` and `ee` (fake-TLS) secrets, hex or base64 as in `tg://proxy`
  links. Fake-TLS sends the same ClientHello as the official apps (GREASE, shuffled extensions,
  X25519 + ML-KEM key shares), signs it with HMAC(secret) and checks the server's signature.
  Checked against a real `ee` proxy (production `help.getConfig`). SOCKS5 supports no-auth and
  username/password. Through JNI, proxy hosts may be names: they are
  resolved off-thread, and until then nothing connects directly.
- **PFS.** On by default (`NetConfig::pfs`). Every connection uses its own temporary key (24 h),
  bound to the permanent key with `auth.bindTempAuthKey`. API requests wait until the bind
  completes. The key is renewed on the open socket 5 min before expiry, and also after `-404`
  or a failed bind. A transfer connection that lands on a media-only address puts `-dc` in the
  obfuscation header and creates a media temporary key (`p_q_inner_data_temp_dc` with `-dc`), as
  tgnet does (`examples/media_dc.rs`). `ENCRYPTED_MESSAGE_INVALID` means the permanent key is gone. Login with 2FA and
  authorized calls over bound temporary keys were checked on the test servers.

## Build

```sh
cargo test --workspace
scripts/build-android.sh                      # preset "default": 4 ABIs -> android/src/main/jniLibs
scripts/build-android.sh --preset small       # optimized for size
scripts/build-android.sh --help               # all presets and options
scripts/build-desktop.sh [--size small] [target...]   # JNI + C libraries
```

The developer picks the build configuration:

| preset | profile | armeabi-v7a | runs on | armv7 .so |
|---|---|---|---|---|
| `default` | speed (`release`) | table AES, tuned for Cortex-A9 | every armeabi-v7a device | 554 KB |
| `small` | size (`release-size`) | same | every armeabi-v7a device | 500 KB |
| `krait` | speed | tuned for Krait/Cortex-A15: hardware divide, VFPv4 | Krait, Cortex-A15 and newer; **not** A8/A9 | 554 KB |
| `neon` | speed, nightly | bitsliced NEON AES for CTR | every armeabi-v7a device | 571 KB |

Options after the preset override it: `--size speed|small`, `--armv7-cpu cortex-a9|krait|cortex-a15|generic`,
`--armv7-aes table|neon`, `--abi arm64-v8a,armeabi-v7a,x86,x86_64`, `--api N`, `--out DIR`.
Before picking `neon` or `krait`, measure on your devices with `crates/mt-crypto/examples/device_check.rs`.

`.cargo/config.toml` holds the defaults for plain `cargo build`: `--cfg aes_armv8` for aarch64,
Cortex-A9 tuning for armv7. CI (`.github/workflows/build.yml`) builds Linux, Windows, macOS
(x86_64 + arm64) and the Android ABIs.

## Java API generated from the schema

`android/src/main/java/org/tgapir/tl/Api.java` is generated from `schema/telegram_api.tl` and is
not checked in: `scripts/gen-java.sh` writes it, the gradle build runs it before compiling
(task `generateTlJava`), `scripts/update-schema.sh` and `scripts/check-java.sh` run it too. Names follow the official
Android client: `Api.User` is a type, `Api.TL_user` a constructor, `Api.TL_messages_sendMessage`
a function, `Api.messages_Dialogs` a namespaced type.

- Fields are public. `flags` are not fields: `serialize` computes them. An absent optional field is
  `null` (boxed `Integer`/`Long`/`Boolean` for numbers), a `flags.N?true` field is a `boolean`.
- `Vector<int|long|double>` are `int[]`/`long[]`/`double[]`, other vectors `java.util.List`,
  `bytes`/`int128`/`int256` are `byte[]`, `string` is `String`.
- `TlWriter` writes into a reusable direct `ByteBuffer` (UTF-8 is encoded in place, no temporary
  arrays). `TlReader` reads the direct buffer of an answer, and checks every length, so bad
  input gives a `TlException`, never an out-of-bounds read.
- `TlClient` wraps `NativeClient`: `invoke(dc, kind, function, Result<R>)` serializes the request
  and delivers the decoded answer; pushed `Updates` arrive decoded on the `Listener`.
  Like the rest of the library, it keeps no state beyond requests in flight.

```java
TlClient c = TlClient.create(params, savedKeys, listener);
c.invoke(2, NativeClient.KIND_MAIN, new Api.TL_help_getConfig(), new TlClient.Result<Api.Config>() {
    public void onResult(Api.Config cfg) { ... }
    public void onError(int code, String message) { ... }
});
```

Checks: `scripts/check-java.sh` builds random valid encodings of every constructor and function
straight from the schema (`tl-gen --bin tl-corpus`, independent of both generators). Java must
decode each one and re-encode it to the same bytes, and must reject every truncated prefix with
`TlException`. All 2,680 definitions pass. `TlLiveCheck` runs typed `help.getConfig` and 50
pipelined requests on the test servers. The dex without R8 has 15k methods (2 MB).

## Usage

Rust:

```rust
let client = tgapir::Client::start(cfg, Arc::new(|ev: NetEvent| { /* updates, auth keys */ }))?;
let body = tgapir::block_on(client.call(2, ConnKind::Main, &functions::help::GetConfig::new()))?;
let config = tgapir::decode::<functions::help::GetConfig>(&body)?;
```

Java/Android (`android/`):

```java
NativeClient c = NativeClient.create(params, savedKeys, callback);
long req = c.invoke(2, NativeClient.KIND_MAIN, directBuffer, 0, len);
// callback.onResult(req, body, frame) -> ... NativeClient.release(frame);
```

C (`crates/tgapir-capi/include/tgapir.h`):

```c
tgapir_callbacks cb = { .user_data = app, .on_result = on_result, .on_update = on_update,
                        .on_auth_key = save_key, .on_release = free_app };
tgapir_client c = tgapir_create(&params, &cb);          /* 0 on failure */
tgapir_request req = tgapir_invoke(c, 2, TGAPIR_KIND_MAIN, tl, tl_len);
/* on_result(app, req, frame): tgapir_frame_data(frame, &len) is valid during the call;
   tgapir_frame_retain(frame) keeps it without a copy, tgapir_frame_free releases it. */
tgapir_destroy(c);
```

C++ (`tgapir.hpp`, header-only over the C ABI): derive from `tgapir::Handler`, then
`tgapir::Client client(params, std::make_shared<App>())`. Frames are `FrameView` (borrowed) and
`Frame` (owned, RAII), and the destructor stops the client.

Clients are registry ids, not pointers, so a stale id does nothing. Callbacks run on reactor
threads, and `on_release` runs once after the last of them. Link with `-ltgapir_c`.
For the static library, also link the system libraries: on Linux
`-lpthread -ldl -lm -lrt -lutil -lgcc_s` (`cargo rustc -p tgapir-capi --lib --crate-type staticlib
-- --print native-static-libs` prints the list for any target). Check `tgapir_abi_version()`
against `TGAPIR_ABI_VERSION`.

## Examples

Live examples and Java checks need your own app credentials from https://my.telegram.org:
`export TG_API_ID=... TG_API_HASH=...` (no defaults are built in).

- `cargo run -p mt-proto --example live_handshake`: handshake, ping, rpc over plain std sockets (prod DC2).
- `cargo run -p mt-net --example get_config`: `help.getConfig` on the test servers through the reactor.
- `cargo run -p tgapir --example test_login`: login with a test number on the test DCs
  (`TG_API_ID`, `TG_API_HASH`, `TG_TEST_DC`, `TG_TEST_PHONE`).
- `TG_TEST=1 TG_PHONE=+7... TG_CODE_FILE=/path cargo run -p tgapir --example login`: interactive login
  (code from a file, 2FA via SRP from `<file>.password`), read-only calls, `auth.logOut`.
- `cargo run -p mt-net --example faketls_proxy` / `--example socks5_proxy`: a local MTProxy
  (fake-TLS) / SOCKS5 server, then `help.getConfig` through it. A real proxy works with
  `TG_PROXY=host:port TG_SECRET=ee...` / `TG_SOCKS=host:port`.
- `crates/tgapir-capi/examples/c/get_config.c` / `hello.cpp`: `help.getConfig` on the test servers
  from C / C++ (build commands at the top of each file).
- `android/src/test/java/org/tgapir/LiveCheck.java`: JNI check on a desktop JVM or on Android via `app_process`.

## Numbers on a phone (OnePlus 8 Pro, Snapdragon 865)

`crates/mt-crypto/examples/device_check.rs` run with adb shell. armeabi-v7a runs in the
32-bit mode of the Cortex-A77: the comparison between backends is meaningful, but the
absolute numbers are much higher than on a Krait 400 (Snapdragon 801).

| | arm64-v8a (ARMv8 AES) | armeabi-v7a, table AES | armeabi-v7a, NEON bitsliced CTR |
|---|---|---|---|
| AES-256-CTR 128 KiB | ~3000 MiB/s | ~153 MiB/s | ~120 MiB/s |
| AES-256-IGE 128 KiB | ~730–900 MiB/s | ~154 MiB/s | (table) |
| MTProto 2.0 encrypt 128 KiB | ~250 MiB/s | ~98 MiB/s | ~100 MiB/s |
| 1 KiB packet, encrypt + obfuscate | 5.0 µs | 17.6 µs | 19.0 µs |

The bitsliced NEON CTR (`--features neon-armv7`, nightly: `scripts/build-android.sh --preset neon`)
is correct but ~20% slower than tables on this core. With only 16 q-registers on 32-bit
NEON, the S-box spills to the stack. It stays opt-in. Tuning armv7 for Cortex-A9 gave
table AES +8%. The JNI check (handshake, PFS, `help.getConfig`) passes on the phone in
both 64-bit and 32-bit mode.

## Numbers (x86_64, hardware AES)

| | throughput |
|---|---|
| AES-256-IGE 128 KB | ~1.1 GiB/s |
| AES-256-CTR 128 KB | ~4.6 GiB/s |
| MTProto 2.0 encrypt / decrypt 128 KB (SHA-256 + IGE) | ~730 / ~715 MiB/s |
| table AES (the armv7 backend), IGE on x86 | ~250 MiB/s |

## Not done / known issues

See also the technical audit with measurements and open items: [docs/AUDIT.md](docs/AUDIT.md).

- `test_login` (test numbers `99966XYYYY`, code = DC digit repeated) gets `PHONE_CODE_INVALID`; login with a real
  test account through `examples/login.rs` works (code + 2FA).
- HTTP transport is not implemented.
- armv7 uses the table AES backend (as OpenSSL `aes-armv4` in tgnet).
- NEON AES-CTR for armv7 exists (nightly, opt-in) but loses to tables on Cortex-A77. It has
  not been measured on a real Krait.
- `*_MIGRATE`, `FLOOD_WAIT`, export/import of authorization: the host handles these (`RpcError::migrate_dc()` / `wait_seconds()` help).

## License

MIT, Copyright (c) 2026 borz7zy: see [LICENSE](LICENSE). Third-party code: [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).
