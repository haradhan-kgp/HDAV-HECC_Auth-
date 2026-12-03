/* backend_g2hec.cpp -- genus-2 HECC back-end on libg2hec (https://github.com/syncom/libg2hec)
 *
 * NOT COMPILED by the author (libg2hec/NTL were not available).  The libg2hec calls
 * taken from your protocol_benchmark_hecc.cpp are certain:
 *     field_t::init(p), g2hcurve, curve.random(), divisor, base.set_curve(curve),
 *     base.random(), base.is_unit(), ZZ * divisor
 * The following are best guesses and may need renaming against g2hec_Genus2_ops.h:
 *     D1 + D2                       (divisor addition; also used for doubling R+R)
 *     D.get_upoly(), D.get_vpoly()  (Mumford polynomials; see HDAV_UPOLY/HDAV_VPOLY)
 *     curve.set_f(f), curve.update()(only used with fixed curve parameters)
 * All of them are isolated in the marked places below.
 *
 * Fixed-base multiplication k*b is implemented here with a 4-bit window and a
 * precomputed table {1..15}*b (160 doublings + about 40 additions), whereas ZZ*divisor
 * is libg2hec's generic (variable-base) routine.  Replace be_mul_base by your wNAF code
 * (odd multiples {b,3b,...,15b}) if you want to reproduce the 24.2% figure.
 *
 * Points travel as fixed-width byte strings (deg u, u0,u1, v0,v1).  Deserialisation uses
 * a registry of all divisors produced in this process (every point in the test/benchmark
 * harness is produced here), so no divisor-from-coordinates constructor is needed.
 */
#include <g2hec_Genus2_ops.h>
#include <NTL/ZZ.h>
#include <NTL/ZZ_p.h>
#include <NTL/ZZ_pX.h>

#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>

#include <string>
#include <unordered_map>
#include <cstring>
#include <cstdio>
#include <cstdlib>

extern "C" {
#include "hdav_backend.h"
#include "hdav_hash.h"
}
#if defined(__has_include)
#  if __has_include("g2hec_params.h")
#    include "g2hec_params.h"
#  endif
#endif

NS_G2_CLIENT

/* ---- isolate API guesses here ---- */
#define HDAV_UPOLY(D) ((D).get_upoly())
#define HDAV_VPOLY(D) ((D).get_vpoly())

const char *be_name = "genus-2 HECC (libg2hec) + ECDSA P-256 certificates";
size_t be_sc_len = 0, be_pt_len = 0;
int be_timing_only = 0;

static NTL::ZZ Qmod;
static size_t FE;                                  /* bytes per field element */
static divisor *BASE = nullptr;                    /* allocated after field_t::init(p) */
static divisor *TAB  = nullptr;                    /* TAB[i] = i*b            */
static std::unordered_map<std::string, divisor> REG;
static EC_KEY *ta = nullptr;

/* ---------------- helpers ---------------- */
static NTL::ZZ zz_from_be(const uint8_t *b, size_t n) {
    uint8_t t[SC_MAX + 32]; for (size_t i = 0; i < n; i++) t[i] = b[n - 1 - i];
    return NTL::ZZFromBytes(t, (long)n);
}
static void zz_to_be(uint8_t *o, size_t n, const NTL::ZZ &z) {
    uint8_t t[SC_MAX + 32]; NTL::BytesFromZZ(t, z, (long)n);
    for (size_t i = 0; i < n; i++) o[i] = t[n - 1 - i];
}
static std::string ser(const divisor &D) {
    std::string s(be_pt_len, '\0'); uint8_t *p = (uint8_t *)&s[0];
    auto u = HDAV_UPOLY(D); auto v = HDAV_VPOLY(D);
    long du = NTL::deg(u); p[0] = (uint8_t)(du < 0 ? 0 : du);
    for (int i = 0; i < 2; i++) {
        zz_to_be(p + 1 + i * FE, FE, NTL::rep(NTL::coeff(u, i)));
        zz_to_be(p + 1 + (2 + i) * FE, FE, NTL::rep(NTL::coeff(v, i)));
    }
    return s;
}
static void store(uint8_t *out, const divisor &D) {
    std::string s = ser(D); memcpy(out, s.data(), be_pt_len);
    if (!REG.count(s)) REG.emplace(s, D);
}
static const divisor *lookup(const uint8_t *P) {
    auto it = REG.find(std::string((const char *)P, be_pt_len));
    return it == REG.end() ? nullptr : &it->second;
}

/* ---------------- init ---------------- */
int be_init(void) {
    NTL::ZZ p;
#ifdef HDAV_P_DEC
    static const char *F[5] = HDAV_F_DEC;
    p = NTL::to_ZZ(HDAV_P_DEC); Qmod = NTL::to_ZZ(HDAV_Q_DEC);
    field_t::init(p);
    g2hcurve curve;
    NTL::ZZ_pX f; NTL::SetCoeff(f, 5, 1);
    for (int i = 0; i < 5; i++) NTL::SetCoeff(f, i, NTL::to_ZZ_p(NTL::to_ZZ(F[i])));
    curve.set_f(f); curve.update();                       /* h = 0; adapt to your code */
#else
    NTL::GenPrime(p, 80); field_t::init(p);
    g2hcurve curve; curve.random();
    NTL::GenPrime(Qmod, 160);                              /* fake modulus: timing only */
    be_timing_only = 1;
    fprintf(stderr, "[g2hec] random curve, group order unknown -> TIMING-ONLY mode\n");
#endif
    BASE = new divisor;                                    /* ZZ_p modulus is set by now */
    BASE->set_curve(curve);
    TAB = new divisor[16];
    do { BASE->random(); } while (BASE->is_unit());
    FE = (size_t)((NTL::NumBits(p) + 7) / 8);
    be_pt_len = 1 + 4 * FE;
    be_sc_len = (size_t)((NTL::NumBits(Qmod) + 7) / 8);
    TAB[0] = NTL::to_ZZ(0) * (*BASE);                      /* identity */
    TAB[1] = *BASE;
    for (int i = 2; i < 16; i++) TAB[i] = TAB[i - 1] + *BASE;
    return 1;
}
void be_cleanup(void) { REG.clear(); EC_KEY_free(ta); ta = nullptr; }

/* ---------------- scalars ---------------- */
int be_sc_rand(uint8_t *out) {
    uint8_t b[SC_MAX + 16];
    for (int tries = 0; tries < 64; tries++) {
        if (!hdav_rand(b, be_sc_len + 8)) return 0;
        NTL::ZZ z = zz_from_be(b, be_sc_len + 8) % Qmod;
        if (!NTL::IsZero(z)) { zz_to_be(out, be_sc_len, z); return 1; }
    }
    return 0;
}
void be_sc_from_digest(uint8_t *out, const uint8_t *d, size_t n) {
    zz_to_be(out, be_sc_len, zz_from_be(d, n) % Qmod);
}
void be_sc_add(uint8_t *o, const uint8_t *a, const uint8_t *b) {
    zz_to_be(o, be_sc_len, NTL::AddMod(zz_from_be(a, be_sc_len), zz_from_be(b, be_sc_len), Qmod));
}
void be_sc_sub(uint8_t *o, const uint8_t *a, const uint8_t *b) {
    zz_to_be(o, be_sc_len, NTL::SubMod(zz_from_be(a, be_sc_len), zz_from_be(b, be_sc_len), Qmod));
}
void be_sc_muladd(uint8_t *o, const uint8_t *a, const uint8_t *c, const uint8_t *s) {
    NTL::ZZ t = NTL::MulMod(zz_from_be(c, be_sc_len), zz_from_be(s, be_sc_len), Qmod);
    zz_to_be(o, be_sc_len, NTL::AddMod(zz_from_be(a, be_sc_len), t, Qmod));
}
int be_sc_is_zero(const uint8_t *a) { return NTL::IsZero(zz_from_be(a, be_sc_len)); }

/* ---------------- group ---------------- */
void be_mul_base(uint8_t *out, const uint8_t *kb) {        /* fixed base: 4-bit window */
    NTL::ZZ k = zz_from_be(kb, be_sc_len);
    long chunks = (NTL::NumBits(Qmod) + 3) / 4; bool started = false; divisor R;
    for (long i = chunks - 1; i >= 0; i--) {
        if (started) for (int j = 0; j < 4; j++) R = R + R;  /* doubling */
        long c = NTL::trunc_long(NTL::RightShift(k, 4 * i), 4);
        if (c) { if (!started) { R = TAB[c]; started = true; } else R = R + TAB[c]; }
    }
    if (!started) R = TAB[0];
    store(out, R);
}
int be_mul(uint8_t *out, const uint8_t *Pb, const uint8_t *kb) {   /* variable base */
    const divisor *P = lookup(Pb); if (!P) return 0;
    divisor R = zz_from_be(kb, be_sc_len) * (*P);
    store(out, R); return 1;
}
int be_add(uint8_t *out, const uint8_t *A, const uint8_t *B) {
    const divisor *a = lookup(A), *b = lookup(B); if (!a || !b) return 0;
    divisor R = *a + *b; store(out, R); return 1;
}
int be_eq(const uint8_t *A, const uint8_t *B) {
    if (be_timing_only) return 1;           /* modulus is not the group order: no valid proofs */
    return memcmp(A, B, be_pt_len) == 0;
}
int be_valid(const uint8_t *Pb) {
    const divisor *P = lookup(Pb);
    return P != nullptr && !const_cast<divisor *>(P)->is_unit();
    /* If the Jacobian order is not prime, also require q*P == identity here. */
}

/* ---------------- TA signature (ECDSA P-256, as in the paper) ---------------- */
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
    const unsigned char *p = sig; ECDSA_SIG *s = d2i_ECDSA_SIG(nullptr, &p, (long)siglen); if (!s) return 0;
    int ok = ECDSA_do_verify(d, 32, s, ta) == 1; ECDSA_SIG_free(s); return ok;
}
