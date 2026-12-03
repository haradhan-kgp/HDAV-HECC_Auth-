/* hdav.c -- HDAV v2 protocol (masked proofs Z = z + mu, derived ephemerals)
 *
 * Every primitive is wrapped by a counter so that the operation counts of
 * an execution can be compared with the analytical cost expressions:
 *   C_A = C_B = 2T_SM^b + 2T_SM^v + 7T_H + T_KDF + T_SV + T_R + 3T_M
 * Hash inputs are encoded as length-prefixed items (unambiguous '||').
 */
#include "hdav.h"
#include <string.h>

typedef struct { const uint8_t *p; size_t n; } item_t;
#define C(s) { (const uint8_t *)(s), sizeof(s) - 1 }

static const char D_ALPHA[] = "HDAV/alpha",  D_ALPHAB[] = "HDAV/alphaB", D_BETA[]  = "HDAV/beta",
                  D_BETAA[] = "HDAV/betaA",  D_BETAB[]  = "HDAV/betaB", D_GAMMA[] = "HDAV/gamma",
                  D_DELTA[] = "HDAV/delta";

static uint8_t ta_secret[32];
static uint8_t RL[64][32]; static int RLn = 0;

const char *err_str(int e) {
    static const char *s[] = {"OK","timestamp","revoked","invalid point","certificate",
                              "pid/cert mismatch","proof","key confirmation","rng"};
    return s[e];
}
static void put32(uint8_t *o, uint32_t v) { o[0]=v>>24; o[1]=v>>16; o[2]=v>>8; o[3]=v; }

static void hash_items(uint8_t out[32], const item_t *it, int n) {
    sha_ctx c; sha_init(&c);
    for (int i = 0; i < n; i++) {
        uint8_t l[4]; put32(l, (uint32_t)it[i].n);
        sha_update(&c, l, 4); sha_update(&c, it[i].p, it[i].n);
    }
    sha_final(&c, out);
}
/* H : {0,1}* -> Z_q  (counted as one T_H) */
static void H_sc(counts_t *c, uint8_t *sc, const item_t *it, int n) {
    uint8_t d[32]; c->h++; hash_items(d, it, n); be_sc_from_digest(sc, d, 32);
}
/* H : {0,1}* -> {0,1}^256 (confirmation values; counted as one T_H) */
static void H_raw(counts_t *c, uint8_t out[32], const item_t *it, int n) { c->h++; hash_items(out, it, n); }

static void SK_kdf(counts_t *c, uint8_t SK[32], const uint8_t *KDH, const uint8_t *pidA,
                   const uint8_t *pidB, const uint8_t *X, const uint8_t *Y) {
    item_t it[] = { {KDH,PTL},{pidA,32},{pidB,32},{X,PTL},{Y,PTL},C(D_BETA) };
    uint8_t ikm[PT_MAX*3 + 64 + 6*4 + 16], d[32]; size_t k = 0;
    for (int i = 0; i < 6; i++) { put32(ikm + k, (uint32_t)it[i].n); k += 4; memcpy(ikm + k, it[i].p, it[i].n); k += it[i].n; }
    (void)d; c->kdf++;
    hkdf_sha256(SK, 32, NULL, 0, ikm, k, (const uint8_t *)"HDAV/KDF", 8);
}

static int fresh(uint32_t now, uint32_t T) {
    int64_t d = (int64_t)now - (int64_t)T; if (d < 0) d = -d; return d < (int64_t)DT_SECONDS;
}
static int is_revoked(const uint8_t pid[32]) {
    for (int i = 0; i < RLn; i++) {
        if (!memcmp(RL[i], pid, 32)) return 1;
    }
    return 0;
}
void revoke(const uint8_t pid[32]) { if (RLn < 64) memcpy(RL[RLn++], pid, 32); }

static size_t cert_msg(uint8_t *m, const cert_t *c) {
    memcpy(m, c->pid, 32); memcpy(m + 32, c->P, PTL); put32(m + 32 + PTL, c->t); return 32 + PTL + 4;
}
static int verify_cert(counts_t *cn, const cert_t *c) {
    uint8_t m[32 + PT_MAX + 4]; size_t n = cert_msg(m, c); cn->sv++;
    return be_ta_verify(m, n, c->sig, c->siglen);
}

/* ------------------------------ TA / registration ------------------------------ */
int ta_setup(void) { RLn = 0; return hdav_rand(ta_secret, 32) && be_ta_init(); }

int register_entity(entity_t *E, const char *id, uint32_t t) {
    memset(E, 0, sizeof *E);
    if (!be_sc_rand(E->s)) return 0;
    be_mul_base(E->P, E->s);
    uint8_t tb[4]; put32(tb, t);
    item_t it[] = { {(const uint8_t *)id, strlen(id)}, {ta_secret, 32}, {tb, 4} };
    hash_items(E->pid, it, 3);                       /* PID = H(ID || s_TA || t) */
    memcpy(E->cert.pid, E->pid, 32); memcpy(E->cert.P, E->P, PTL); E->cert.t = t;
    uint8_t m[32 + PT_MAX + 4]; size_t n = cert_msg(m, &E->cert);
    if (!be_ta_sign(E->cert.sig, &E->cert.siglen, m, n)) return 0;
    memset(&E->cnt, 0, sizeof E->cnt);
    return 1;
}

/* ------------------------------ helpers ------------------------------ */
void hdav_derive_x(uint8_t *x, const uint8_t *s, const uint8_t *r, uint32_t T1) {
    counts_t tmp = {0}; uint8_t t1[4]; put32(t1, T1);
    item_t it[] = { {r,32},{s,SCL},{t1,4},C(D_DELTA) };
    H_sc(&tmp, x, it, 4);                            /* x = H(r || s || T1 || delta) */
}
static void chal_A(counts_t *c, uint8_t *cA, const uint8_t *pidA, const uint8_t *pidB,
                   const uint8_t *X, const uint8_t *Y, const uint8_t *t1, const uint8_t *t2) {
    item_t it[] = { {pidA,32},{pidB,32},{X,PTL},{Y,PTL},{t1,4},{t2,4},C(D_ALPHA) };
    H_sc(c, cA, it, 7);
}
static void chal_B(counts_t *c, uint8_t *cB, const uint8_t *pidA, const uint8_t *pidB,
                   const uint8_t *X, const uint8_t *Y, const uint8_t *t1, const uint8_t *t2) {
    item_t it[] = { {pidB,32},{pidA,32},{Y,PTL},{X,PTL},{t1,4},{t2,4},C(D_ALPHAB) };
    H_sc(c, cB, it, 7);
}
static void mask_key(counts_t *c, uint8_t *mu, const char *dom, size_t dl, const uint8_t *KDH,
                     const uint8_t *pidA, const uint8_t *pidB, const uint8_t *X, const uint8_t *Y,
                     const uint8_t *t1, const uint8_t *t2) {
    item_t it[] = { {KDH,PTL},{pidA,32},{pidB,32},{X,PTL},{Y,PTL},{t1,4},{t2,4},{(const uint8_t *)dom,dl} };
    H_sc(c, mu, it, 8);
}
#define MU_A(c,mu,K,S,t1,t2) mask_key(c,mu,D_BETAA,sizeof(D_BETAA)-1,K,(S)->pidA,(S)->pidB,(S)->X,(S)->Y,t1,t2)
#define MU_B(c,mu,K,S,t1,t2) mask_key(c,mu,D_BETAB,sizeof(D_BETAB)-1,K,(S)->pidA,(S)->pidB,(S)->X,(S)->Y,t1,t2)

void hdav_challenge_A(uint8_t *cA, const sess_t *S) {
    counts_t tmp = {0}; uint8_t t1[4], t2[4]; put32(t1, S->T1); put32(t2, S->T2);
    chal_A(&tmp, cA, S->pidA, S->pidB, S->X, S->Y, t1, t2);
}
static void conf_A(counts_t *c, uint8_t out[32], const sess_t *S, const uint8_t *ZA) {
    uint8_t t1[4], t2[4]; put32(t1, S->T1); put32(t2, S->T2);
    item_t it[] = { {S->SK,32},{S->pidA,32},{S->pidB,32},{S->X,PTL},{S->Y,PTL},{t1,4},{t2,4},{ZA,SCL},C(D_GAMMA) };
    H_raw(c, out, it, 9);
}
static void conf_B(counts_t *c, uint8_t out[32], const sess_t *S) {
    uint8_t t1[4], t2[4]; put32(t1, S->T1); put32(t2, S->T2);
    item_t it[] = { {S->SK,32},{S->pidB,32},{S->pidA,32},{S->Y,PTL},{S->X,PTL},{t2,4},{t1,4},C(D_GAMMA) };
    H_raw(c, out, it, 8);
}

/* ------------------------------ Message 1 (A) ------------------------------ */
int a_msg1(entity_t *A, sess_t *S, msg1_t *m, uint32_t now) {
    counts_t *c = &A->cnt;
    memset(S, 0, sizeof *S);
    c->rnd++; if (!hdav_rand(S->r, 32)) return E_RNG;
    S->T1 = now;
    uint8_t t1[4]; put32(t1, S->T1);
    item_t it[] = { {S->r,32},{A->s,SCL},{t1,4},C(D_DELTA) };
    H_sc(c, S->x, it, 4);                                   /* x = H(r||s||T1||delta) */
    c->sm_b++; be_mul_base(S->X, S->x);                     /* X = x.b                */
    memcpy(S->pidA, A->pid, 32);
    memcpy(m->pid, A->pid, 32); memcpy(m->X, S->X, PTL); m->T1 = S->T1;
    return E_OK;
}

/* ------------------------------ Message 2 (B) ------------------------------ */
int b_msg2(entity_t *B, sess_t *S, const msg1_t *m1, msg2_t *m2, uint32_t now) {
    counts_t *c = &B->cnt; uint8_t t1[4], t2[4], muB[SC_MAX], cB[SC_MAX], zB[SC_MAX];
    memset(S, 0, sizeof *S);
    if (!fresh(now, m1->T1)) return E_TIME;
    if (is_revoked(m1->pid)) return E_REVOKED;
    if (!be_valid(m1->X)) return E_POINT;
    memcpy(S->pidA, m1->pid, 32); memcpy(S->pidB, B->pid, 32);
    memcpy(S->X, m1->X, PTL); S->T1 = m1->T1; S->T2 = now;
    put32(t1, S->T1); put32(t2, S->T2);
    c->rnd++; if (!hdav_rand(S->r, 32)) return E_RNG;
    item_t it[] = { {S->r,32},{B->s,SCL},{t2,4},C(D_DELTA) };
    H_sc(c, S->x, it, 4);                                   /* y = H(r||s||T2||delta) */
    c->sm_b++; be_mul_base(S->Y, S->x);                     /* Y = y.b                */
    c->sm_v++; if (!be_mul(S->KDH, S->X, S->x)) return E_POINT;   /* K'_DH = y.X      */
    MU_B(c, muB, S->KDH, S, t1, t2);                        /* mu_B                   */
    chal_B(c, cB, S->pidA, S->pidB, S->X, S->Y, t1, t2);   /* c_B                    */
    c->mod++; be_sc_muladd(zB, S->x, cB, B->s);             /* z_B = y + c_B s_B      */
    c->mod++; be_sc_add(m2->ZB, zB, muB);                   /* Z_B = z_B + mu_B       */
    memcpy(m2->pid, B->pid, 32); memcpy(m2->Y, S->Y, PTL); m2->T2 = S->T2; m2->cert = B->cert;
    return E_OK;
}

/* ------------------------------ Message 3 (A) ------------------------------ */
int a_msg3(entity_t *A, sess_t *S, const msg2_t *m2, msg3_t *m3, uint32_t now) {
    counts_t *c = &A->cnt; uint8_t t1[4], t2[4];
    uint8_t muB[SC_MAX], muA[SC_MAX], zB[SC_MAX], cB[SC_MAX], cA[SC_MAX], zA[SC_MAX];
    uint8_t lhs[PT_MAX], cP[PT_MAX], rhs[PT_MAX];
    if (!fresh(now, m2->T2)) return E_TIME;
    if (!verify_cert(c, &m2->cert)) return E_CERT;
    if (memcmp(m2->pid, m2->cert.pid, 32)) return E_PID;
    if (is_revoked(m2->pid)) return E_REVOKED;
    if (!be_valid(m2->Y)) return E_POINT;
    memcpy(S->pidB, m2->pid, 32); memcpy(S->Y, m2->Y, PTL); S->T2 = m2->T2;
    put32(t1, S->T1); put32(t2, S->T2);
    c->sm_v++; if (!be_mul(S->KDH, S->Y, S->x)) return E_POINT;        /* K_DH = x.Y        */
    MU_B(c, muB, S->KDH, S, t1, t2);
    c->mod++; be_sc_sub(zB, m2->ZB, muB);                               /* z_B = Z_B - mu_B  */
    chal_B(c, cB, S->pidA, S->pidB, S->X, S->Y, t1, t2);
    c->sm_b++; be_mul_base(lhs, zB);                                    /* z_B.b             */
    c->sm_v++; if (!be_mul(cP, m2->cert.P, cB)) return E_POINT;         /* c_B.P_B           */
    if (!be_add(rhs, S->Y, cP) || !be_eq(lhs, rhs)) return E_PROOF;     /* z_B.b = Y + c_B.P_B */
    chal_A(c, cA, S->pidA, S->pidB, S->X, S->Y, t1, t2);
    c->mod++; be_sc_muladd(zA, S->x, cA, A->s);                         /* z_A = x + c_A s_A */
    memcpy(S->zA_dbg, zA, SCL);
    MU_A(c, muA, S->KDH, S, t1, t2);
    c->mod++; be_sc_add(m3->ZA, zA, muA);                               /* Z_A = z_A + mu_A  */
    SK_kdf(c, S->SK, S->KDH, S->pidA, S->pidB, S->X, S->Y);
    conf_A(c, m3->KA, S, m3->ZA);                                       /* K_A               */
    m3->cert = A->cert; m3->T3 = now;
    return E_OK;
}

/* ------------------------------ Message 4 (B) ------------------------------ */
int b_msg4(entity_t *B, sess_t *S, const msg3_t *m3, msg4_t *m4, uint32_t now) {
    counts_t *c = &B->cnt; uint8_t t1[4], t2[4];
    uint8_t muA[SC_MAX], zA[SC_MAX], cA[SC_MAX], KA[32];
    uint8_t lhs[PT_MAX], cP[PT_MAX], rhs[PT_MAX];
    if (!fresh(now, m3->T3)) return E_TIME;
    if (!verify_cert(c, &m3->cert)) return E_CERT;
    if (memcmp(S->pidA, m3->cert.pid, 32)) return E_PID;
    if (is_revoked(S->pidA)) return E_REVOKED;
    put32(t1, S->T1); put32(t2, S->T2);
    MU_A(c, muA, S->KDH, S, t1, t2);
    c->mod++; be_sc_sub(zA, m3->ZA, muA);                               /* z_A = Z_A - mu_A  */
    if (be_sc_is_zero(zA)) return E_PROOF;
    chal_A(c, cA, S->pidA, S->pidB, S->X, S->Y, t1, t2);
    c->sm_b++; be_mul_base(lhs, zA);                                    /* z_A.b             */
    c->sm_v++; if (!be_mul(cP, m3->cert.P, cA)) return E_POINT;         /* c_A.P_A           */
    if (!be_add(rhs, S->X, cP) || !be_eq(lhs, rhs)) return E_PROOF;     /* z_A.b = X + c_A.P_A */
    SK_kdf(c, S->SK, S->KDH, S->pidA, S->pidB, S->X, S->Y);
    conf_A(c, KA, S, m3->ZA);
    if (memcmp(KA, m3->KA, 32)) return E_CONFIRM;
    conf_B(c, m4->KB, S); m4->T4 = now;
    return E_OK;
}

/* ------------------------------ Final (A) ------------------------------ */
int a_final(entity_t *A, sess_t *S, const msg4_t *m4, uint32_t now) {
    counts_t *c = &A->cnt; uint8_t KB[32];
    if (!fresh(now, m4->T4)) return E_TIME;
    conf_B(c, KB, S);
    return memcmp(KB, m4->KB, 32) ? E_CONFIRM : E_OK;
}

void hash_bench_sample(void) {
    counts_t tmp = {0}; uint8_t o[SC_MAX], a[32] = {1}, b[PT_MAX] = {2};
    item_t it[] = { {a,32},{a,32},{b,PTL},{b,PTL},{a,4},{a,4},C(D_ALPHA) };
    H_sc(&tmp, o, it, 7);
}
