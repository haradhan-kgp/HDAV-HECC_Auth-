#ifndef HDAV_HASH_H
#define HDAV_HASH_H
#include <stdint.h>
#include <stddef.h>
typedef struct { uint32_t h[8]; uint8_t buf[64]; uint64_t len; size_t bl; } sha_ctx;
void sha_init(sha_ctx *c);
void sha_update(sha_ctx *c, const uint8_t *d, size_t n);
void sha_final(sha_ctx *c, uint8_t out[32]);
void sha256(uint8_t out[32], const uint8_t *d, size_t n);
void hmac_sha256(uint8_t out[32], const uint8_t *key, size_t kl, const uint8_t *msg, size_t ml);
/* HKDF-SHA256, output length <= 32 */
void hkdf_sha256(uint8_t *out, size_t olen, const uint8_t *salt, size_t sl,
                 const uint8_t *ikm, size_t il, const uint8_t *info, size_t infol);
int  hdav_rand(uint8_t *out, size_t n);   /* CSPRNG (/dev/urandom) */
#endif
