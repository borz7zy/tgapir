/* The same measurements as crates/mt-crypto/examples/device_check.rs, through
 * OpenSSL/BoringSSL: the primitives tgnet (AES_ige_encrypt) and TDLib build on. */
#include <openssl/aes.h>
#include <openssl/sha.h>
#include <openssl/aes_ige.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}
static double mib(size_t bytes, double s) { return bytes / s / (1024.0 * 1024.0); }

static uint8_t key256[256];

#ifdef TDLIB_IGE
void td_ige(const uint8_t key[32], const uint8_t iv[32], uint8_t *data, size_t size, int enc);
#define IGE(data, len, key, iv, enc) td_ige(key, iv, data, len, enc)
#else
#define IGE(data, len, key, iv, enc) do { AES_KEY ak_; \
    if (enc) AES_set_encrypt_key(key, 256, &ak_); else AES_set_decrypt_key(key, 256, &ak_); \
    AES_ige_encrypt(data, data, len, &ak_, iv, enc ? AES_ENCRYPT : AES_DECRYPT); } while (0)
#endif

/* MTProto 2.0 encrypt in place: pkt = 24-byte header || data (multiple of 16). */
static void mtproto_encrypt(uint8_t *pkt, size_t data_len) {
    uint8_t *data = pkt + 24, h[32], a[32], b[32], k[32], iv[32];
    SHA256_CTX c;
    SHA256_Init(&c);
    SHA256_Update(&c, key256 + 88, 32);
    SHA256_Update(&c, data, data_len);
    SHA256_Final(h, &c);
    uint8_t *mk = h + 8;
    SHA256_Init(&c); SHA256_Update(&c, mk, 16); SHA256_Update(&c, key256, 36); SHA256_Final(a, &c);
    SHA256_Init(&c); SHA256_Update(&c, key256 + 40, 36); SHA256_Update(&c, mk, 16); SHA256_Final(b, &c);
    memcpy(k, a, 8); memcpy(k + 8, b + 8, 16); memcpy(k + 24, a + 24, 8);
    memcpy(iv, b, 8); memcpy(iv + 8, a + 8, 16); memcpy(iv + 24, b + 24, 8);
    IGE(data, data_len, k, iv, 1);
    memcpy(pkt, key256, 8);
    memcpy(pkt + 8, mk, 16);
}

int main(void) {
    static uint8_t buf[128 * 1024], pkt[24 + 128 * 1024], small[24 + 1024];
    const int rounds = 80;
    uint8_t k[32], iv[32], civ[16], ecount[16];
    unsigned num = 0;
    memset(k, 7, 32);
    memset(key256, 5, 256);
    AES_KEY ek;

    AES_set_encrypt_key(k, 256, &ek);
    memset(civ, 9, 16);
    double t = now();
    for (int i = 0; i < rounds; i++) AES_ctr128_encrypt(buf, buf, sizeof buf, &ek, civ, ecount, &num);
    printf("AES-256-CTR   128 KiB: %7.1f MiB/s\n", mib(sizeof buf * rounds, now() - t));

    memset(k, 1, 32);
    t = now();
    for (int i = 0; i < rounds; i++) { memset(iv, 2, 32); IGE(buf, sizeof buf, k, iv, 1); }
    printf("AES-256-IGE   128 KiB: %7.1f MiB/s\n", mib(sizeof buf * rounds, now() - t));
    t = now();
    for (int i = 0; i < rounds; i++) { memset(iv, 2, 32); IGE(buf, sizeof buf, k, iv, 0); }
    printf("AES-256-IGE decrypt 128 KiB: %7.1f MiB/s\n", mib(sizeof buf * rounds, now() - t));

    uint8_t acc = 0, h[32];
    t = now();
    for (int i = 0; i < rounds; i++) { SHA256(buf, sizeof buf, h); acc ^= h[0]; }
    printf("SHA-256       128 KiB: %7.1f MiB/s (%u)\n", mib(sizeof buf * rounds, now() - t), acc);

    t = now();
    for (int i = 0; i < rounds; i++) mtproto_encrypt(pkt, 128 * 1024);
    printf("MTProto 2.0 encrypt 128 KiB: %7.1f MiB/s\n", mib(128 * 1024 * rounds, now() - t));

    const int n = 20000;
    t = now();
    for (int i = 0; i < n; i++) {
        mtproto_encrypt(small, 1024);
        AES_ctr128_encrypt(small, small, sizeof small, &ek, civ, ecount, &num);
    }
    printf("1 KiB packet (encrypt + obfuscate): %6.2f us\n", (now() - t) * 1e6 / n);
    return 0;
}
