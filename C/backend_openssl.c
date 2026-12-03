/* backend_openssl.c -- NIST P-256 as a stand-in group, ECDSA P-256 for certificates.
 * Build:  make openssl      (needs OpenSSL 3.x development headers: libssl-dev)
 *
 * Fixed-base multiplication: EC_POINT_mul(G, R, k, NULL, NULL) uses OpenSSL's
 * precomputed table for the generator.  Variable-base: EC_POINT_mul(G, R, NULL, P, k).
 * NOTE: this backend has NOT been compiled in the environment where it was written
 * (no OpenSSL headers there); it uses only long-standing EC/BN/ECDSA calls.
 * It is meant for timing the protocol skeleton; the HECC cost needs libg2hec. */
#include "hdav_backend.h"
#include "hdav_hash.h"
#include <string.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

const char *be_name = "OpenSSL NIST P-256 (stand-in group) + ECDSA P-256 certificates";
size_t be_sc_len = 32, be_pt_len = 65;
int be_timing_only = 0;

static EC_GROUP *G; static BN_CTX *ctx; static BIGNUM *Q; static EC_KEY *ta;

int be_init(void) {
    G = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    ctx = BN_CTX_new(); Q = BN_new();
    return G && ctx && Q && EC_GROUP_get_order(G, Q, ctx);
}
void be_cleanup(void) { EC_KEY_free(ta); BN_free(Q); BN_CTX_free(ctx); EC_GROUP_free(G); }

static BIGNUM *bn_in(const uint8_t *b) { return BN_bin2bn(b, (int)be_sc_len, NULL); }
static void bn_out(uint8_t *o, const BIGNUM *x) { BN_bn2binpad(x, o, (int)be_sc_len); }

int be_sc_rand(uint8_t *out) {
    uint8_t b[32]; BIGNUM *x = BN_new(); int ok = 0;
    for (int i = 0; i < 64 && !ok; i++) {
        if (!hdav_rand(b, 32)) break;
        BN_bin2bn(b, 32, x); BN_nnmod(x, x, Q, ctx);
        if (!BN_is_zero(x)) { bn_out(out, x); ok = 1; }
    }
    BN_free(x); return ok;
}
void be_sc_from_digest(uint8_t *out, const uint8_t *d, size_t n) {
    BIGNUM *x = BN_bin2bn(d, (int)n, NULL); BN_nnmod(x, x, Q, ctx); bn_out(out, x); BN_free(x);
}
void be_sc_add(uint8_t *o, const uint8_t *a, const uint8_t *b) {
    BIGNUM *x = bn_in(a), *y = bn_in(b); BN_mod_add(x, x, y, Q, ctx); bn_out(o, x); BN_free(x); BN_free(y);
}
void be_sc_sub(uint8_t *o, const uint8_t *a, const uint8_t *b) {
    BIGNUM *x = bn_in(a), *y = bn_in(b); BN_mod_sub(x, x, y, Q, ctx); bn_out(o, x); BN_free(x); BN_free(y);
}
void be_sc_muladd(uint8_t *o, const uint8_t *a, const uint8_t *c, const uint8_t *s) {
    BIGNUM *x = bn_in(a), *y = bn_in(c), *z = bn_in(s);
    BN_mod_mul(y, y, z, Q, ctx); BN_mod_add(x, x, y, Q, ctx); bn_out(o, x);
    BN_free(x); BN_free(y); BN_free(z);
}
int be_sc_is_zero(const uint8_t *a) { BIGNUM *x = bn_in(a); int z = BN_is_zero(x); BN_free(x); return z; }

static void pt_out(uint8_t *o, const EC_POINT *P) {
    memset(o, 0, be_pt_len);
    EC_POINT_point2oct(G, P, POINT_CONVERSION_UNCOMPRESSED, o, be_pt_len, ctx);  /* infinity -> 1 byte 0x00 */
}
static EC_POINT *pt_in(const uint8_t *b) {
    EC_POINT *P = EC_POINT_new(G);
    if (!EC_POINT_oct2point(G, P, b, be_pt_len, ctx)) { EC_POINT_free(P); return NULL; }
    return P;
}
void be_mul_base(uint8_t *out, const uint8_t *k) {
    EC_POINT *R = EC_POINT_new(G); BIGNUM *x = bn_in(k);
    EC_POINT_mul(G, R, x, NULL, NULL, ctx); pt_out(out, R); EC_POINT_free(R); BN_free(x);
}
int be_mul(uint8_t *out, const uint8_t *Pb, const uint8_t *k) {
    EC_POINT *P = pt_in(Pb); if (!P) return 0;
    EC_POINT *R = EC_POINT_new(G); BIGNUM *x = bn_in(k);
    int ok = EC_POINT_mul(G, R, NULL, P, x, ctx); pt_out(out, R);
    EC_POINT_free(R); EC_POINT_free(P); BN_free(x); return ok;
}
int be_add(uint8_t *out, const uint8_t *A, const uint8_t *B) {
    EC_POINT *a = pt_in(A), *b = pt_in(B), *r = EC_POINT_new(G); int ok = 0;
    if (a && b && EC_POINT_add(G, r, a, b, ctx)) { pt_out(out, r); ok = 1; }
    EC_POINT_free(a); EC_POINT_free(b); EC_POINT_free(r); return ok;
}
int be_eq(const uint8_t *A, const uint8_t *B) { return memcmp(A, B, be_pt_len) == 0; }
int be_valid(const uint8_t *Pb) {
    EC_POINT *P = pt_in(Pb); if (!P) return 0;
    int ok = !EC_POINT_is_at_infinity(G, P) && EC_POINT_is_on_curve(G, P, ctx) == 1;
    EC_POINT_free(P); return ok;
}

int be_ta_init(void) {
    EC_KEY_free(ta); ta = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    return ta && EC_KEY_generate_key(ta);
}
int be_ta_sign(uint8_t *sig, size_t *siglen, const uint8_t *msg, size_t n) {
    uint8_t d[32]; sha256(d, msg, n);
    ECDSA_SIG *s = ECDSA_do_sign(d, 32, ta); if (!s) return 0;
    unsigned char *p = sig; int l = i2d_ECDSA_SIG(s, &p); ECDSA_SIG_free(s);
    if (l <= 0 || l > SIG_MAX) return 0;
    *siglen = (size_t)l; return 1;
}
int be_ta_verify(const uint8_t *msg, size_t n, const uint8_t *sig, size_t siglen) {
    uint8_t d[32]; sha256(d, msg, n);
    const unsigned char *p = sig; ECDSA_SIG *s = d2i_ECDSA_SIG(NULL, &p, (long)siglen); if (!s) return 0;
    int ok = ECDSA_do_verify(d, 32, s, ta) == 1; ECDSA_SIG_free(s); return ok;
}
