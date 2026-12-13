/* AES-256-IGE exactly as TDLib does it (tdutils/td/utils/crypto.cpp, AesIgeStateImpl):
 * encryption through EVP CBC in chunks of 31 blocks, decryption block by block through
 * EVP ECB, a fresh EVP context per call. Linked with -DTDLIB_IGE into ssl_bench.c. */
#include <stdint.h>
#include <string.h>

typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct evp_cipher_st EVP_CIPHER;
EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void);
void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *);
const EVP_CIPHER *EVP_aes_256_cbc(void);
const EVP_CIPHER *EVP_aes_256_ecb(void);
int EVP_CipherInit_ex(EVP_CIPHER_CTX *, const EVP_CIPHER *, void *, const unsigned char *, const unsigned char *, int);
int EVP_CIPHER_CTX_set_padding(EVP_CIPHER_CTX *, int);
int EVP_EncryptUpdate(EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int);
int EVP_DecryptUpdate(EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int);

typedef struct { uint64_t w[2]; } blk;
static inline blk bx(blk a, blk b) { blk r = {{a.w[0] ^ b.w[0], a.w[1] ^ b.w[1]}}; return r; }

void td_ige(const uint8_t key[32], const uint8_t iv[32], uint8_t *data, size_t size, int enc) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_CipherInit_ex(ctx, enc ? EVP_aes_256_cbc() : EVP_aes_256_ecb(), NULL, key, NULL, enc);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    blk eiv, piv;
    memcpy(&eiv, iv, 16);
    memcpy(&piv, iv + 16, 16);
    size_t len = size / 16;
    uint8_t *p = data;
    int outl;
    if (enc) {
        enum { N = 31 };
        while (len) {
            blk d[N], x[N];
            size_t c = len < N ? len : N;
            memcpy(d, p, 16 * c);
            x[0] = d[0];
            if (c > 1) {
                x[1] = bx(piv, d[1]);
                for (size_t i = 2; i < c; i++) x[i] = bx(d[i - 2], d[i]);
            }
            EVP_CipherInit_ex(ctx, NULL, NULL, NULL, (uint8_t *)&eiv, -1);
            EVP_EncryptUpdate(ctx, (uint8_t *)x, &outl, (uint8_t *)x, (int)(16 * c));
            x[0] = bx(x[0], piv);
            for (size_t i = 1; i < c; i++) x[i] = bx(x[i], d[i - 1]);
            piv = d[c - 1];
            eiv = x[c - 1];
            memcpy(p, x, 16 * c);
            len -= c;
            p += 16 * c;
        }
    } else {
        while (len--) {
            blk e;
            memcpy(&e, p, 16);
            piv = bx(piv, e);
            EVP_DecryptUpdate(ctx, (uint8_t *)&piv, &outl, (uint8_t *)&piv, 16);
            piv = bx(piv, eiv);
            memcpy(p, &piv, 16);
            eiv = e;
            p += 16;
        }
    }
    EVP_CIPHER_CTX_free(ctx);
}
