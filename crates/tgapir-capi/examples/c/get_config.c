/* help.getConfig on the test servers through the C API.
 *
 *   cargo build -p tgapir-capi
 *   cc -I crates/tgapir-capi/include crates/tgapir-capi/examples/c/get_config.c \
 *      -L target/debug -ltgapir_c -o get_config
 *   TG_API_ID=... LD_LIBRARY_PATH=target/debug ./get_config
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>

#include "tgapir.h"

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int done;

static void finish(void) {
    pthread_mutex_lock(&mu);
    done = 1;
    pthread_cond_signal(&cv);
    pthread_mutex_unlock(&mu);
}

static void on_result(void *ud, tgapir_request req, const tgapir_frame *body) {
    (void)ud;
    size_t len;
    const uint8_t *p = tgapir_frame_data(body, &len);
    uint32_t ctor = len >= 4 ? (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24 : 0;
    printf("result of #%llu: %zu bytes, constructor %08x\n", (unsigned long long)req, len, ctor);
    finish();
}

static void on_error(void *ud, tgapir_request req, int32_t code, const char *msg, size_t len) {
    (void)ud;
    (void)len;
    printf("rpc_error of #%llu: %d %s\n", (unsigned long long)req, code, msg);
    finish();
}

static void on_failed(void *ud, tgapir_request req, int32_t reason) {
    (void)ud;
    printf("request #%llu failed: %d\n", (unsigned long long)req, reason);
    finish();
}

static void on_state(void *ud, int32_t dc, int32_t kind, int32_t state) {
    (void)ud;
    printf("dc %d kind %d state %d\n", dc, kind, state);
}

static void on_auth_key(void *ud, int32_t dc, const uint8_t *key) {
    (void)ud;
    printf("new auth key for dc %d: %02x%02x%02x%02x...\n", dc, key[0], key[1], key[2], key[3]);
}

static void on_release(void *ud) {
    (void)ud;
    printf("callbacks released\n");
}

int main(void) {
    const char *id = getenv("TG_API_ID");
    if (!id) {
        fprintf(stderr, "set TG_API_ID (from my.telegram.org)\n");
        return 2;
    }
    if (tgapir_abi_version() != TGAPIR_ABI_VERSION) {
        fprintf(stderr, "tgapir.h does not match the library\n");
        return 1;
    }
    tgapir_params params = {
        .api_id = atoi(id),
        .device_model = "tgapir C example",
        .system_version = "linux",
        .app_version = "0.1",
        .system_lang_code = "en",
        .lang_code = "en",
        .test_servers = true,
    };
    tgapir_callbacks cb = {
        .on_result = on_result,
        .on_error = on_error,
        .on_failed = on_failed,
        .on_state = on_state,
        .on_auth_key = on_auth_key,
        .on_release = on_release,
    };
    printf("layer %d\n", tgapir_layer());
    tgapir_client c = tgapir_create(&params, &cb);
    if (!c) return 1;

    static const uint8_t get_config[] = {0x6b, 0x18, 0xf9, 0xc4}; /* help.getConfig#c4f9186b */
    tgapir_invoke(c, 2, TGAPIR_KIND_MAIN, get_config, sizeof get_config);

    pthread_mutex_lock(&mu);
    while (!done) pthread_cond_wait(&cv, &mu);
    pthread_mutex_unlock(&mu);
    tgapir_destroy(c);
    return 0;
}
