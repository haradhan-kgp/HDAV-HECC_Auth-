/* backend_toy.c -- 62-bit Schnorr group (order q, p=2q+1 safe prime).
 * FUNCTIONAL TESTING ONLY: the group is trivially breakable and the "TA
 * signature" is an HMAC.  Its purpose is to exercise the protocol logic and
 * to count operations; timings from this backend are meaningless. */
#include "hdav_backend.h"
#include "hdav_hash.h"
#include <string.h>

typedef unsigned __int128 u128;
static const uint64_t Q = 3468499818858707579ULL;   /* prime, 62 bit        */
static const uint64_t P = 6936999637717415159ULL;   /* 2Q+1, prime          */
static const uint64_t GEN = 4;                      /* order-Q element      */
static uint8_t ta_key[32];

const char *be_name = "TOY 62-bit Schnorr group (functional tests only, insecure)";
size_t be_sc_len = 8, be_pt_len = 8;
int be_timing_only = 0;

static uint64_t rd(const uint8_t *b) { uint64_t v = 0; for (int i = 0; i < 8; i++) v = (v<<8)|b[i]; return v; }
static void wr(uint8_t *b, uint64_t v) { for (int i = 7; i >= 0; i--) { b[i] = (uint8_t)v; v >>= 8; } }
static uint64_t mulm(uint64_t a, uint64_t b, uint64_t m) { return (uint64_t)((u128)a * b % m); }
static uint64_t powm(uint64_t a, uint64_t e, uint64_t m) {
    uint64_t r = 1; a %= m;
    while (e) { if (e & 1) r = mulm(r, a, m); a = mulm(a, a, m); e >>= 1; }
    return r;
}
int  be_init(void) { return 1; }
void be_cleanup(void) {}

int be_sc_rand(uint8_t *out) {
    uint8_t b[8];
    for (;;) {
        if (!hdav_rand(b, 8)) return 0;
        uint64_t v = rd(b) & ((1ULL << 62) - 1);
        if (v >= 1 && v < Q) { wr(out, v); return 1; }
    }
}
void be_sc_from_digest(uint8_t *out, const uint8_t *d, size_t n) {
    u128 v = 0; for (size_t i = 0; i < n && i < 16; i++) v = (v << 8) | d[i];
    wr(out, (uint64_t)(v % Q));
}
void be_sc_add(uint8_t *o, const uint8_t *a, const uint8_t *b) { wr(o, (uint64_t)(((u128)rd(a) + rd(b)) % Q)); }
void be_sc_sub(uint8_t *o, const uint8_t *a, const uint8_t *b) { wr(o, (uint64_t)(((u128)rd(a) + Q - rd(b)) % Q)); }
void be_sc_muladd(uint8_t *o, const uint8_t *a, const uint8_t *c, const uint8_t *s) {
    wr(o, (uint64_t)(((u128)rd(a) + (u128)mulm(rd(c), rd(s), Q)) % Q));
}
int be_sc_is_zero(const uint8_t *a) { return rd(a) == 0; }

void be_mul_base(uint8_t *out, const uint8_t *k) { wr(out, powm(GEN, rd(k), P)); }
int  be_mul(uint8_t *out, const uint8_t *Pt, const uint8_t *k) { wr(out, powm(rd(Pt), rd(k), P)); return 1; }
int  be_add(uint8_t *out, const uint8_t *A, const uint8_t *B) { wr(out, mulm(rd(A), rd(B), P)); return 1; }
int  be_eq(const uint8_t *A, const uint8_t *B) { return rd(A) == rd(B); }
int  be_valid(const uint8_t *Pt) { uint64_t v = rd(Pt); return v > 1 && v < P && powm(v, Q, P) == 1; }

int be_ta_init(void) { return hdav_rand(ta_key, 32); }
int be_ta_sign(uint8_t *sig, size_t *siglen, const uint8_t *msg, size_t n) {
    hmac_sha256(sig, ta_key, 32, msg, n); *siglen = 32; return 1;
}
int be_ta_verify(const uint8_t *msg, size_t n, const uint8_t *sig, size_t siglen) {
    uint8_t t[32]; if (siglen != 32) return 0;
    hmac_sha256(t, ta_key, 32, msg, n); return memcmp(t, sig, 32) == 0;
}
