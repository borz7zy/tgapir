# tgapir technical audit

Five areas: MTProto 2.0 compliance, cryptography, memory safety, performance compared with
TDLib/tgnet, and production readiness. Method: reading the code against the MTProto spec and
the reference clients (tgnet and TDLib in `~/tg_android`), plus targeted tests. Every bug found
was fixed and covered by a test that fails without the fix. What is not fixed is listed at the end.

State after the audit: clippy has no warnings, 67 tests pass, the mock suite passed 30 runs in a row.
Live checks passed on the test DC (PFS, media DC) and through JNI on a phone in 64-bit and 32-bit mode.

## Summary of findings

| # | Area | Severity | Finding | Status |
|---|---|---|---|---|
| F1 | Production | **high** | Reconnect storm: a server that drops every connection right after it comes up was redialed with no delay, **64,983 connections in 3 s** | fixed |
| F2 | Memory | **high** | JNI: `close()` racing `invoke()`/`cancel()` on another thread was a use-after-free (the handle was a `Box<Client>` pointer) | fixed |
| F3 | Performance | **high** | arm64: SHA-256 ran in software (no ARMv8 SHA2), so MTProto encryption was 2.4x slower than tgnet | fixed |
| F4 | Compliance / crypto | medium | A replay of an old server message (older than the 256-id window) was processed again (a repeated update) | fixed |
| F5 | Memory (JNI) | low | `NewStringUTF` with a non-ASCII `rpc_error` from a broken server aborts the process under CheckJNI | fixed |
| F6 | API | low | `TlClient.invoke` on a closed client left the request in the pending table forever | fixed |
| O1 | Performance | **high (low-end)** | armeabi-v7a on ARMv8 cores ignores the AES/SHA2 instructions of AArch32: 6–20x slower than tgnet there | open, recommended next |
| O2 | Crypto | medium | Default AES on armv7 is table-based, so not constant-time | open (alternative: `--preset neon`) |
| O3–O9 | various | low / info | see "Open items" | open |

## 1. MTProto 2.0 compliance

Checked against the spec, tgnet and TDLib, with no discrepancies apart from F4 and the items below:

- **Handshake.**
  - `nonce`/`server_nonce` are checked at every step.
  - `server_DH_inner_data`: the SHA1 of the answer is verified and the padding must be under 16 bytes.
  - `new_nonce_hash1/2` are verified; `retry_id = aux_hash` on `dh_gen_retry`.
  - The initial salt is `new_nonce[0..8] ^ server_nonce[0..8]`.
  - `time_offset` comes from `server_time`.
  - Temporary keys use `p_q_inner_data_temp_dc`, with `-dc` for media addresses and `10000+dc` on the test servers.
- **Session.**
  - msg_id is monotonic, a multiple of 4, and on the server's clock.
  - seqno is correct for content and service messages.
  - Containers stay within ≤1020 messages and <1 MB; acks are batched (20 ms).
  - Covered: `bad_server_salt` (resent under the same msg_id), `bad_msg_notification` 16/17 (time correction, new msg_id) and 32/33 (new session), `new_session_created`, `future_salts`.
  - Also covered: `msg_detailed_info` → `msg_resend_req`, `gzip_packed`, and `rpc_drop_answer` on cancel.
  - Retransmission after a reconnect keeps the original msg_id.
- **Incoming packets.** The following are checked:
  - `auth_key_id`;
  - `msg_key`, compared in constant time;
  - `session_id`;
  - inner length and padding 12..1024;
  - odd server msg_id;
  - duplicates.
- **F4, fixed.** The duplicate check was only an "is it among the last 256 ids" window. An old server packet replayed by an attacker in the middle (same key and session) was processed again, for example as a second copy of an update. Now everything at or below the highest msg_id evicted from the window is dropped, as in tgnet (`minProcessedMessageId`). Test: `session::tests::replayed_old_message_is_dropped`.
- **Transport.**
  - Obfuscated2 plus padded intermediate; fake-TLS as in `TLSHello.cpp`; SOCKS5.
  - `-404`: with PFS the temporary key is renewed, without PFS the permanent key is reported invalid.
  - Other transport errors cause a reconnect with backoff.

## 2. Cryptography

- **DH.**
  - `check_prime`: 2048 bits; the g = 2..7 conditions on `p mod 4g`; Miller–Rabin for `p` and `(p-1)/2`. The prime the servers currently use is recognised without the tests.
  - `g_a` and `g_b` are checked against `2^(2048-64)` and `p - 2^(2048-64)`. This is exactly tgnet's `isGoodGaAndGb`, including its interpretation of the bound.
- **RSA_PAD.** Matches the spec:
  - 192-byte padding, reversed;
  - SHA256(temp_key ‖ data);
  - AES-IGE with a zero IV;
  - XOR of temp_key with a hash;
  - retry while `m >= n`.
- **KDF v2, msg_key, IGE, CTR.** Test vectors exist. The Java cross-check runs over the full corpus. Live work against the servers confirms the rest.
- **PFS.**
  - `bind_auth_key_inner` is encrypted with MTProto v1 under the permanent key, with the inner msg_id equal to the outer one.
  - API requests wait until the bind succeeds.
  - The key is renewed 5 minutes before expiry, on -404, or when the bind fails.
  - `ENCRYPTED_MESSAGE_INVALID` means the permanent key is invalid.
- **SRP (2FA).** A server-side test plus a real login with a cloud password on the test DC.
- **Randomness.** The OS CSPRNG (`getrandom`) behind a per-thread buffer; bytes handed out are zeroed in the buffer.
- **Keys.** `AuthKey`, AES round keys and the KDF intermediates are zeroed (`zeroize`).
- **Constant time.**
  - `msg_key` is compared with `subtle`.
  - AES-NI and ARMv8 AES are constant-time.
  - **O2:** on armv7 the default is table AES, which is open to cache timing by a local attacker. BoringSSL on a real ARMv7 uses vpaes (NEON, constant-time). The constant-time option is `--preset neon` (about 20% slower). On ARMv8 cores the fix is O1.

## 3. Memory safety

- **`unsafe` inventory.**
  - 59 occurrences in total, 48 of them in JNI.
  - The rest: a cast of `[u8;16]` → `aes::Block` (`GenericArray` is `repr(transparent)`), and NEON intrinsics under `cfg(target_arch="arm", feature)`.
  - The buffer pool, zero-copy `Bytes`, the session and the transport contain no `unsafe`.
- **F2, fixed.** In JNI `nDestroy` did `Box::from_raw(handle)` while `nInvoke` on another thread dereferenced the same pointer. The Java `close()` was `synchronized`, `invoke` was not.
  - Now the handle is an id in a registry of `Arc<Client>`.
  - Ids are never reused, so a stale handle finds nothing.
  - A call that races `close` holds the client until it returns.
  - Test `CloseRace` (JVM, `-Xcheck:jni`): 30 rounds of 8 threads calling `invoke/cancel/setNetwork` against `close()`. That is 3.5 million calls, 3.25 million of them after close, with no crash.
- **JNI otherwise.**
  - Bounds of direct buffers and arrays are checked.
  - Local refs are freed.
  - The callback lives as a global ref and is deleted on the thread that drops it.
  - Reactor threads attach as daemons.
  - Panics are caught at the boundary; release builds abort.
- **F5, fixed.** `rpc_error` text is now sanitized to ASCII before `NewStringUTF`.
- **TL decoders.**
  - Rust: views over the buffer with length checks. There is a `truncated_input_never_panics` test, and the session has `garbage_never_panics`.
  - Java: 854,000 truncated inputs are rejected only with `TlException`.

## 4. Performance

Same measurements (`crates/mt-crypto/examples/device_check.rs` against `benches/c/ssl_bench.c`)
on the same machine. A full TDLib build was not possible: it needs `gperf`, which cannot be
installed here. So the comparison is against the code TDLib and tgnet actually run:
- **TDLib:** its own IGE (`AesIgeStateImpl`, `benches/c/tdlib_ige.c`, a port of the TDLib code)
  over OpenSSL 3 EVP;
- **tgnet:** `openssl/aes_ige.c` over prebuilt BoringSSL from `~/tg_android`.

**x86_64 (desktop, AES-NI)**

| | tgapir | TDLib (OpenSSL 3 EVP) |
|---|---|---|
| AES-256-IGE encrypt / decrypt, 128 KiB | 1127 / 1147 MiB/s | 1164 / 1033 MiB/s |
| AES-256-CTR | 4496 MiB/s | 4577 MiB/s |
| SHA-256 | 1733 MiB/s | 1515–1714 MiB/s |
| MTProto 2.0 encrypt, 128 KiB | 695 MiB/s | 643–736 MiB/s |
| 1 KiB packet (encrypt + obfuscation) | 1.88 µs | 2.03–2.15 µs |

Parity. For reference, OpenSSL's `AES_ige_encrypt` (the old API, no AES-NI) gives only 135 MiB/s.

**Phone (OnePlus 8 Pro, Snapdragon 865), arm64-v8a**

| | tgapir before | tgapir after F3 | tgnet (BoringSSL) |
|---|---|---|---|
| AES-256-IGE encrypt / decrypt | 820 / 815 | 821 / 818 | 820 / 812 |
| SHA-256 | 292 | **1257** | 1455 |
| MTProto 2.0 encrypt, 128 KiB | 214 | **489** | 518 |
| 1 KiB packet | 5.86 µs | **2.85 µs** | 2.50 µs |

**F3, fixed.** `sha2` 0.10 uses ARMv8 SHA2 on aarch64 only with the `asm` feature. It is now
enabled for aarch64 (`sha1` too). What remains is a 14% gap on small packets: the `sha2`
intrinsics against hand-written assembly in BoringSSL.

**Same phone, armeabi-v7a (Cortex-A77 in 32-bit mode)**

| | tgapir (table AES) | tgnet (BoringSSL) |
|---|---|---|
| AES-256-CTR | 115 MiB/s | 2700–2900 MiB/s |
| AES-256-IGE encrypt / decrypt | 118 / 123 MiB/s | 622–674 / 605–644 MiB/s |
| SHA-256 | 218 MiB/s | 1440 MiB/s |
| 1 KiB packet | 22.7 µs | 2.9 µs |

**O1, open.** ARMv8 cores keep the AES and SHA2 instructions in 32-bit mode too, and BoringSSL
detects them at run time (HWCAP2). Our armv7 build always uses tables. Who this hits: cheap
phones and Android Go devices (Cortex-A53/A55) whose apps run in 32-bit mode, which is exactly
the slow-device audience. A fix works on stable Rust:
- HWCAP2 detection (`getauxval`);
- AESE/AESMC/AESD/AESIMC and SHA256H/H2/SU0/SU1 through `asm!` with `.arch_extension crypto`;
- table AES as the fallback for real ARMv7 (Krait).

This is the biggest remaining gain. On a real Snapdragon 801 there are no such instructions,
and BoringSSL uses vpaes there. That comparison has not been measured: there is no such device.

## 5. Production readiness

New mock-server tests (`crates/mt-net/tests/mock.rs`, now 14) on the real runtime:

| Scenario | Result |
|---|---|
| **F1**: the server drops every connection right after it comes up | before: 64,983 connections in 3 s; after: 3 (backoff 0 → 1 → 2 s …, reset only after 5 s of stable work) |
| 10,000 parallel requests | answered in 89 ms, each reached the server exactly once |
| Two workers, Main + Download, 20% of requests cancelled while answers arrive | each of 4,000 requests ended exactly once (answer or cancel), 789 `rpc_drop_answer` sent, no late events |
| Requests made without network | nothing dials; after `set_network(true)` the answer arrives in 0.3 ms |
| Network lost while a request is in flight | the request is resent and answered after the network returns |
| After a long outage with backoff of several seconds | the answer comes in 0.4 ms after the network returns, without waiting out the old pause |
| `pause` / `resume` | nothing dials while paused, the queue goes out after resume |
| A dropped connection, `bad_server_salt`, `bad_msg` 16, `new_session_created`, gzip, updates, cancel | covered earlier |

Also:
- **F6, fixed.** `TlClient.invoke` on a closed client now throws `IllegalStateException`.
- **Mock gaps.** The mock lacked `get_future_salts` and `rpc_drop_answer`; it now answers them, and those client paths are tested too.

**Android lifecycle (how it is designed, plus recommendations for the host).**
- The library does not subscribe to `ConnectivityManager` itself. The host calls
  `setNetworkAvailable` from a `NetworkCallback` and `pause()/resume()` from its lifecycle,
  the same way `ConnectionsManager` does in the official app.
- Main connections ping every 30 s (`ping_delay_disconnect` 75 s). In Doze the system cuts the
  network anyway; on wake-up `setNetworkAvailable(true)` dials at once (see the test above).
- After process death the state comes back from what the host stored (auth keys, DC list, home DC).
  The library keeps nothing, by design.

## Open items

| # | Severity | Item |
|---|---|---|
| O1 | high for low-end | armv7: use the ARMv8 AES/SHA2 instructions in AArch32 (see section 4) |
| O2 | medium | armv7: table AES is not constant-time. Mitigation: `--preset neon` or O1 |
| O3 | low | A double or invalid `NativeClient.release(frame)` is undefined behaviour (a host bug). `TlClient` releases correctly; an alternative is a `Frame` wrapper with a flag |
| O4 | low | Raw API: if a Java callback throws before `release`, the frame leaks. `TlClient` releases in `finally` |
| O5 | low | DH: the exponent `b` and intermediate `BigUint`s are not zeroed (num-bigint has no zeroize) |
| O6 | low | A server `msgs_state_req` is not answered with `msgs_state_info` (TDLib answers, tgnet does not) |
| O7 | info | Padding is 12..75 random bytes (the spec allows up to 1024), the same class as tgnet |
| O8 | info | `dh_gen_fail`: `new_nonce_hash3` is not checked (the outcome is an error either way) |
| O9 | gap | PFS handshake, temporary key rotation, fake-TLS and SOCKS5 have no offline tests (only live ones). A server-side handshake with a test RSA key needs to be added to the mock |
| O10 | gap | Not measured on a real Krait (Snapdragon 801); no end-to-end comparison with TDLib (needs gperf to build) |

## How to reproduce

```sh
cargo test --workspace                                   # 67 tests, including mock.rs and the replay test
cargo test --release -p mt-net --test mock -- --nocapture
scripts/check-java.sh                                     # Java TL corpus
# JNI race on a desktop JVM:
javac ... CloseRace.java && java -Xcheck:jni -Djava.library.path=target/release org.tgapir.CloseRace
# Crypto comparison: device_check (tgapir) against benches/c/ssl_bench.c (OpenSSL/BoringSSL, -DTDLIB_IGE)
```
