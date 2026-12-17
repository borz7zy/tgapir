/*
 * tgapir: Telegram API transport (MTProto 2.0), C interface.
 *
 * Link with libtgapir_c (.so / .dylib / tgapir_c.dll, or the static libtgapir_c.a /
 * tgapir_c.lib plus the system libraries listed in the README).
 *
 * Scope: connecting, creating auth keys, encrypting, sending TL requests and handing back
 * results and updates as raw TL bytes (little-endian). No storage: persist the keys given
 * to on_auth_key yourself and pass them back in tgapir_params.auth_keys on the next start.
 *
 * Threads: every function may be called from any thread. Client functions never block
 * (they queue a command), except tgapir_destroy, which waits for the reactor threads, and
 * tgapir_srp_answer, which runs a slow KDF. Callbacks run on reactor threads: hand work
 * off quickly. Calling tgapir_* functions from a callback is allowed (tgapir_destroy too).
 */
#ifndef TGAPIR_H
#define TGAPIR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Bumped on incompatible changes; compare with tgapir_abi_version() at run time. */
#define TGAPIR_ABI_VERSION 1

/* Registry id of a client (not a pointer); 0 means none. Stale ids are harmless. */
typedef uint64_t tgapir_client;
/* Request id; 0 means the request was not queued (client closed). */
typedef uint64_t tgapir_request;

/* Connection kinds. */
enum { TGAPIR_KIND_MAIN = 0, TGAPIR_KIND_DOWNLOAD = 1, TGAPIR_KIND_UPLOAD = 2 };
/* Connection states (on_state). */
enum {
    TGAPIR_STATE_CONNECTING = 0,
    TGAPIR_STATE_HANDSHAKING = 1,
    TGAPIR_STATE_READY = 2,
    TGAPIR_STATE_WAITING = 3,
    TGAPIR_STATE_CLOSED = 4
};
/* Reasons a request ended without an answer (on_failed). */
enum {
    TGAPIR_FAIL_CANCELLED = 0,
    TGAPIR_FAIL_SHUTDOWN = 1,
    TGAPIR_FAIL_AUTH_KEY_INVALID = 2,
    TGAPIR_FAIL_NO_SUCH_DC = 3
};
/* tgapir_dc_option.flags */
enum { TGAPIR_DC_MEDIA_ONLY = 1, TGAPIR_DC_CDN = 2 };

/*
 * TL bytes in native packet storage. A frame passed to a callback is borrowed: valid until
 * the callback returns. tgapir_frame_retain gives an owned handle to the same bytes (no
 * copy), released with tgapir_frame_free.
 */
typedef struct tgapir_frame tgapir_frame;

typedef struct tgapir_auth_key {
    int32_t dc;
    uint8_t key[256];
} tgapir_auth_key;

/* Parameters of initConnection and the runtime. NULL or "" strings become "unknown"
 * (lang_pack stays empty). Strings are copied: they need not outlive tgapir_create. */
typedef struct tgapir_params {
    int32_t api_id;
    const char *device_model;
    const char *system_version;
    const char *app_version;
    const char *system_lang_code;
    const char *lang_pack;
    const char *lang_code;
    bool test_servers;
    int32_t workers; /* reactor threads; 0 = automatic */
    const tgapir_auth_key *auth_keys; /* known permanent keys, may be NULL */
    size_t auth_keys_len;
} tgapir_params;

/* Every callback may be NULL. All get user_data first. */
typedef struct tgapir_callbacks {
    void *user_data;
    /* TL answer of request req. */
    void (*on_result)(void *user_data, tgapir_request req, const tgapir_frame *body);
    /* rpc_error, e.g. 420 "FLOOD_WAIT_7". message is NUL-terminated, len excludes the NUL. */
    void (*on_error)(void *user_data, tgapir_request req, int32_t code, const char *message, size_t len);
    /* The request ended without an answer (TGAPIR_FAIL_*). */
    void (*on_failed)(void *user_data, tgapir_request req, int32_t reason);
    /* Update (or other unsolicited object) from datacenter dc. */
    void (*on_update)(void *user_data, int32_t dc, const tgapir_frame *body);
    /* A new permanent auth key for dc (256 bytes, valid during the call): store it. */
    void (*on_auth_key)(void *user_data, int32_t dc, const uint8_t *key);
    void (*on_state)(void *user_data, int32_t dc, int32_t kind, int32_t state);
    /* The server created a new session: fetch the update difference. */
    void (*on_new_session)(void *user_data, int32_t dc);
    /* Server time offset learned, in seconds. */
    void (*on_time_offset)(void *user_data, int32_t dc, int32_t offset);
    /* Called once, after the last callback: free user_data here. Also called when
     * tgapir_create fails after reading the callbacks. */
    void (*on_release)(void *user_data);
} tgapir_callbacks;

typedef struct tgapir_dc_option {
    int32_t id;
    const char *ip; /* IPv4 or IPv6 literal */
    uint16_t port;
    uint32_t flags; /* TGAPIR_DC_* */
} tgapir_dc_option;

uint32_t tgapir_abi_version(void);
/* TL layer of the compiled schema. */
int32_t tgapir_layer(void);

/* Start a client: 0 on failure. The callbacks table is copied. */
tgapir_client tgapir_create(const tgapir_params *params, const tgapir_callbacks *callbacks);
/* Stop it; pending requests fail with TGAPIR_FAIL_SHUTDOWN. */
void tgapir_destroy(tgapir_client client);

/* Send a TL-serialized request (copied). */
tgapir_request tgapir_invoke(tgapir_client client, int32_t dc, int32_t kind, const uint8_t *data, size_t len);
/* Send the bytes of a frame without copying them. */
tgapir_request tgapir_invoke_frame(tgapir_client client, int32_t dc, int32_t kind, const tgapir_frame *body);
void tgapir_cancel(tgapir_client client, tgapir_request req);

void tgapir_set_network(tgapir_client client, bool available);
void tgapir_pause(tgapir_client client);
void tgapir_resume(tgapir_client client);
void tgapir_reset_auth_key(tgapir_client client, int32_t dc);

/*
 * MTProxy. secret as in tg://proxy links, hex or base64: 16 bytes (plain), "dd" + 16 bytes
 * (padded) or "ee" + 16 bytes + domain (fake-TLS). host may be a name: it is resolved off
 * the calling thread, and until then nothing connects directly. False on a bad secret.
 */
bool tgapir_set_mtproxy(tgapir_client client, const char *host, uint16_t port, const char *secret);
/* SOCKS5; user NULL or "" for no authentication. */
bool tgapir_set_socks5_proxy(tgapir_client client, const char *host, uint16_t port, const char *user,
                             const char *password);
void tgapir_clear_proxy(tgapir_client client);

/* Replace datacenter addresses (from help.getConfig, CDN entries included).
 * Returns how many were accepted. */
size_t tgapir_set_dc_options(tgapir_client client, const tgapir_dc_option *options, size_t count);
/* RSA keys of CDN datacenters (public_key PEMs of help.getCdnConfig). Returns how many were accepted. */
size_t tgapir_set_cdn_keys(tgapir_client client, const char *const *pems, size_t count);

const uint8_t *tgapir_frame_data(const tgapir_frame *frame, size_t *len);
size_t tgapir_frame_len(const tgapir_frame *frame);
tgapir_frame *tgapir_frame_retain(const tgapir_frame *frame);
void tgapir_frame_free(tgapir_frame *frame);

/* Decrypt a push notification: secret is the 256-byte key given to account.registerDevice,
 * p the payload's "p" field. Returns the UTF-8 JSON as an owned frame, or NULL. */
tgapir_frame *tgapir_decrypt_push(const uint8_t *secret, const char *p);

/*
 * 2FA: A (256 bytes) and M1 (32 bytes) of inputCheckPasswordSRP for the KDF
 * passwordKdfAlgoSHA256SHA256PBKDF2HMACSHA512iter100000SHA256ModPow (salt1, salt2, g, p)
 * and account.password's srp_B. password is UTF-8. Blocks for ~100 000 PBKDF2 rounds.
 * False if the server's parameters are unsafe.
 */
bool tgapir_srp_answer(const uint8_t *password, size_t password_len, const uint8_t *salt1, size_t salt1_len,
                       const uint8_t *salt2, size_t salt2_len, int32_t g, const uint8_t *p, size_t p_len,
                       const uint8_t *srp_b, size_t srp_b_len, uint8_t out_a[256], uint8_t out_m1[32]);

#ifdef __cplusplus
}
#endif

#endif /* TGAPIR_H */
