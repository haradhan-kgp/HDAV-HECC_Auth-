/* main.c -- functional verification and cost computation for HDAV v2 */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "hdav.h"

static int fails = 0;
#define CHECK(name, cond) do { int ok_ = (cond); printf("  [%s] %s\n", ok_ ? "PASS" : "FAIL", name); if (!ok_) fails++; } while (0)

static double now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e3 + t.tv_nsec / 1e6; }

typedef struct { msg1_t m1; msg2_t m2; msg3_t m3; msg4_t m4; } trans_t;

static int handshake(entity_t *A, entity_t *B, sess_t *SA, sess_t *SB, trans_t *t, uint32_t now) {
    int e;
    if ((e = a_msg1(A, SA, &t->m1, now)))            return e;
    if ((e = b_msg2(B, SB, &t->m1, &t->m2, now)))    return e;
    if ((e = a_msg3(A, SA, &t->m2, &t->m3, now)))    return e;
    if ((e = b_msg4(B, SB, &t->m3, &t->m4, now)))    return e;
    return a_final(A, SA, &t->m4, now);
}

/* ------------------------------------------------------------------ tests */
static void functional_tests(void) {
    entity_t A, B, R; sess_t SA, SB; trans_t t; uint32_t now = 1000000; int e;
    register_entity(&A, "drone-01", 1); register_entity(&B, "rsu-07", 2); register_entity(&R, "veh-99", 3);
    printf("Functional tests\n");

    e = handshake(&A, &B, &SA, &SB, &t, now);
    CHECK("1  honest handshake completes", e == E_OK);
    CHECK("1b both sides derive the same session key", e == E_OK && !memcmp(SA.SK, SB.SK, 32));
    { sess_t SA2, SB2; trans_t t2;
      handshake(&A, &B, &SA2, &SB2, &t2, now);
      CHECK("1c two sessions give different keys", memcmp(SA.SK, SA2.SK, 32) != 0); }

    a_msg1(&A, &SA, &t.m1, now); b_msg2(&B, &SB, &t.m1, &t.m2, now); a_msg3(&A, &SA, &t.m2, &t.m3, now);
    t.m3.ZA[SCL - 1] ^= 1;
    CHECK("2  tampered Z_A rejected by B", b_msg4(&B, &SB, &t.m3, &t.m4, now) != E_OK);

    a_msg1(&A, &SA, &t.m1, now); b_msg2(&B, &SB, &t.m1, &t.m2, now);
    t.m2.ZB[SCL - 1] ^= 1;
    CHECK("3  tampered Z_B rejected by A", a_msg3(&A, &SA, &t.m2, &t.m3, now) == E_PROOF);

    a_msg1(&A, &SA, &t.m1, now);
    CHECK("4  stale timestamp rejected", b_msg2(&B, &SB, &t.m1, &t.m2, now + 3600) == E_TIME);
    CHECK("5  future timestamp rejected (two-sided window)", b_msg2(&B, &SB, &t.m1, &t.m2, now - 3600) == E_TIME);

    revoke(R.pid);
    a_msg1(&R, &SA, &t.m1, now);
    CHECK("6  revoked initiator rejected", b_msg2(&B, &SB, &t.m1, &t.m2, now) == E_REVOKED);

    /* attacker replays the public Cert_B with its own Y (the flaw of the original design) */
    a_msg1(&A, &SA, &t.m1, now);
    { msg2_t f; uint8_t ys[SC_MAX]; be_sc_rand(ys);
      memcpy(f.pid, B.pid, 32); be_mul_base(f.Y, ys); f.T2 = now; f.cert = B.cert; be_sc_rand(f.ZB);
      CHECK("7  impersonation of B with replayed Cert_B rejected", a_msg3(&A, &SA, &f, &t.m3, now) == E_PROOF); }

    /* attacker replays the public Cert_A with its own X */
    { msg1_t f; sess_t SX; msg2_t m2; msg3_t g; uint8_t xs[SC_MAX];
      be_sc_rand(xs); memcpy(f.pid, A.pid, 32); be_mul_base(f.X, xs); f.T1 = now;
      b_msg2(&B, &SX, &f, &m2, now);
      be_sc_rand(g.ZA); memset(g.KA, 7, 32); g.cert = A.cert; g.T3 = now;
      msg4_t m4;
      CHECK("8  impersonation of A with replayed Cert_A rejected", b_msg4(&B, &SX, &g, &m4, now) != E_OK); }

    /* old M3 replayed into a new session */
    { trans_t old, nw; sess_t S1A, S1B, S2A, S2B;
      handshake(&A, &B, &S1A, &S1B, &old, now);
      a_msg1(&A, &S2A, &nw.m1, now); b_msg2(&B, &S2B, &nw.m1, &nw.m2, now);
      CHECK("9  replayed M3 rejected in a new session", b_msg4(&B, &S2B, &old.m3, &nw.m4, now) != E_OK); }

    /* forward secrecy / key secrecy under key compromise: masking test */
    { uint8_t cA[SC_MAX], zero[SC_MAX] = {0}, cs[SC_MAX], xg[SC_MAX], Xg[PT_MAX];
      handshake(&A, &B, &SA, &SB, &t, now);
      hdav_challenge_A(cA, &SA);
      be_sc_muladd(cs, zero, cA, A.s);                 /* c_A * s_A (attacker knows s_A) */
      be_sc_sub(xg, t.m3.ZA, cs); be_mul_base(Xg, xg);
      CHECK("10 masked: x' = Z_A - c_A s_A does NOT match X (s_A compromised)", !be_eq(Xg, SA.X));
      be_sc_sub(xg, SA.zA_dbg, cs); be_mul_base(Xg, xg);
      CHECK("10b unmasked z_A would reveal x (why masking is needed)", be_eq(Xg, SA.X)); }

    /* ESL: leaking the seed r alone does not give x */
    { uint8_t xg[SC_MAX], Xg[PT_MAX], sguess[SC_MAX];
      handshake(&A, &B, &SA, &SB, &t, now);
      be_sc_rand(sguess); hdav_derive_x(xg, sguess, SA.r, SA.T1); be_mul_base(Xg, xg);
      CHECK("11 leaked r with wrong s gives a different X", !be_eq(Xg, SA.X));
      hdav_derive_x(xg, A.s, SA.r, SA.T1); be_mul_base(Xg, xg);
      CHECK("11b r with the true s reproduces X (x is derived from s and r)", be_eq(Xg, SA.X)); }
}

/* ------------------------------------------------------------------ costs */
static void bench_prims(int N, double T[7]) {
    uint8_t k[SC_MAX], P[PT_MAX], R[PT_MAX], c[SC_MAX], a[SC_MAX], o[SC_MAX], ikm[64] = {1}, out[32], tmp[32];
    entity_t E; register_entity(&E, "bench", 1);
    be_sc_rand(k); be_sc_rand(c); be_sc_rand(a); be_mul_base(P, k);
    double t0; volatile int sink = 0;
    t0 = now_ms(); for (int i = 0; i < N; i++) { be_mul_base(R, k); k[SCL-1] ^= (uint8_t)i; } T[0] = (now_ms() - t0) / N;
    t0 = now_ms(); for (int i = 0; i < N; i++) { be_mul(R, P, k); k[SCL-1] ^= (uint8_t)i; } T[1] = (now_ms() - t0) / N;
    t0 = now_ms(); for (int i = 0; i < N * 20; i++) hash_bench_sample(); T[2] = (now_ms() - t0) / (N * 20);
    t0 = now_ms(); for (int i = 0; i < N * 20; i++) hkdf_sha256(out, 32, NULL, 0, ikm, 64, (const uint8_t *)"HDAV/KDF", 8); T[3] = (now_ms() - t0) / (N * 20);
    { uint8_t m[32 + PT_MAX + 4]; memcpy(m, E.cert.pid, 32); memcpy(m + 32, E.cert.P, PTL); m[32+PTL]=m[33+PTL]=m[34+PTL]=0; m[35+PTL]=(uint8_t)E.cert.t;
      t0 = now_ms(); for (int i = 0; i < N; i++) sink += be_ta_verify(m, 32 + PTL + 4, E.cert.sig, E.cert.siglen); T[4] = (now_ms() - t0) / N; }
    t0 = now_ms(); for (int i = 0; i < N * 20; i++) sink += hdav_rand(tmp, 32); T[5] = (now_ms() - t0) / (N * 20);
    t0 = now_ms(); for (int i = 0; i < N * 200; i++) { be_sc_muladd(o, a, c, k); a[SCL-1] ^= 1; } T[6] = (now_ms() - t0) / (N * 200);
    (void)sink;
}

static void costs(int iters) {
    entity_t A, B; sess_t SA, SB; trans_t t; uint32_t now = 1000000;
    register_entity(&A, "drone-01", 1); register_entity(&B, "rsu-07", 2);
    printf("\nCost computation  (backend: %s)\n", be_name);

    /* ---- operation counts of one run ---- */
    memset(&A.cnt, 0, sizeof A.cnt); memset(&B.cnt, 0, sizeof B.cnt);
    int e = handshake(&A, &B, &SA, &SB, &t, now);
    const counts_t X = {2, 2, 7, 1, 1, 1, 3};
    printf("  handshake status: %s\n", err_str(e));
    if (be_timing_only && e != E_OK) printf("  (status can only be E_OK; see be_eq in the back-end)\n");
    printf("  %-10s %5s %5s %5s %5s %5s %5s %5s\n", "", "SMb", "SMv", "H", "KDF", "SV", "R", "M");
    printf("  %-10s %5u %5u %5u %5u %5u %5u %5u\n", "A counted", A.cnt.sm_b, A.cnt.sm_v, A.cnt.h, A.cnt.kdf, A.cnt.sv, A.cnt.rnd, A.cnt.mod);
    printf("  %-10s %5u %5u %5u %5u %5u %5u %5u\n", "B counted", B.cnt.sm_b, B.cnt.sm_v, B.cnt.h, B.cnt.kdf, B.cnt.sv, B.cnt.rnd, B.cnt.mod);
    printf("  %-10s %5u %5u %5u %5u %5u %5u %5u\n", "formula", X.sm_b, X.sm_v, X.h, X.kdf, X.sv, X.rnd, X.mod);
    CHECK("A: counted operations equal C_A of Section 7", !memcmp(&A.cnt, &X, sizeof X));
    CHECK("B: counted operations equal C_B of Section 7", !memcmp(&B.cnt, &X, sizeof X));

    /* ---- primitive timings ---- */
    double T[7]; bench_prims(iters > 20 ? iters : 20, T);
    printf("\n  Primitive times measured on this machine (ms):\n");
    printf("    T_SM^b %.6f  T_SM^v %.6f  T_H %.6f  T_KDF %.6f  T_SV %.6f  T_R %.6f  T_M %.6f\n",
           T[0], T[1], T[2], T[3], T[4], T[5], T[6]);
    #define EXPR(T) (2*(T)[0] + 2*(T)[1] + 7*(T)[2] + (T)[3] + (T)[4] + (T)[5] + 3*(T)[6])
    double pred = EXPR(T);

    /* ---- end-to-end measurement ---- */
    double tA = 0, tB = 0, a, b;
    for (int i = 0; i < iters; i++) {
        a = now_ms(); a_msg1(&A, &SA, &t.m1, now);                      tA += now_ms() - a;
        b = now_ms(); b_msg2(&B, &SB, &t.m1, &t.m2, now);               tB += now_ms() - b;
        a = now_ms(); a_msg3(&A, &SA, &t.m2, &t.m3, now);               tA += now_ms() - a;
        b = now_ms(); b_msg4(&B, &SB, &t.m3, &t.m4, now);               tB += now_ms() - b;
        a = now_ms(); a_final(&A, &SA, &t.m4, now);                     tA += now_ms() - a;
    }
    printf("\n  Per-entity cost (ms)                predicted(counts x T)   measured end-to-end\n");
    printf("    Initiator A                        %12.6f           %12.6f\n", pred, tA / iters);
    printf("    Responder B                        %12.6f           %12.6f\n", pred, tB / iters);
    printf("    Aggregate                          %12.6f           %12.6f\n", 2 * pred, (tA + tB) / iters);

    /* ---- the same formula with the values of Table 1 of the paper ---- */
    const double TP[7] = {1.653065, 2.180000, 0.002617, 0.003541, 0.038130, 0.000362, 0.000106};
    printf("\n  Formula with the primitive times of the paper (T_SM^v = 2.18 ms, upper bound):\n");
    printf("    C_A = C_B = %.6f ms,  C_total = %.6f ms\n", EXPR(TP), 2 * EXPR(TP));
    { double lb[7]; memcpy(lb, TP, sizeof lb); lb[1] = TP[0];
      printf("    lower bound (variable-base at fixed-base speed): C_A = %.6f ms, C_total = %.6f ms\n", EXPR(lb), 2 * EXPR(lb)); }

    /* ---- communication cost ---- */
    unsigned pid = 256, G = (unsigned)PTL * 8, Tt = 32, q = (unsigned)SCL * 8, H = 256;
    unsigned cert = 256 + G + 32 + (unsigned)A.cert.siglen * 8;
    unsigned m1 = pid + G + Tt, m2 = pid + G + Tt + cert + q, m3 = q + H + cert + Tt, m4 = H + Tt;
    printf("\n  Communication, actual back-end sizes (bits): |G|=%u |q|=%u |Cert|=%u\n", G, q, cert);
    printf("    M1=%u M2=%u M3=%u M4=%u   A=%u B=%u total=%u\n", m1, m2, m3, m4, m1 + m3, m2 + m4, m1 + m2 + m3 + m4);
    { unsigned G2 = 80, q2 = 128, c2 = 256;
      unsigned a1 = pid + G2 + Tt, a2 = pid + G2 + Tt + c2 + q2, a3 = q2 + H + c2 + Tt, a4 = H + Tt;
      printf("  Communication, parameters of the paper (|G|=80, |q|=128, |Cert|=256):\n");
      printf("    M1=%u M2=%u M3=%u M4=%u   A=%u B=%u total=%u\n", a1, a2, a3, a4, a1 + a3, a2 + a4, a1 + a2 + a3 + a4);
      CHECK("paper parameters give 1040 + 1040 = 2080 bits", a1 + a3 == 1040 && a2 + a4 == 1040); }
    { unsigned G2 = 160, q2 = 160, c2 = 256 + 160 + 32 + 512;
      unsigned a1 = pid + G2 + Tt, a2 = pid + G2 + Tt + c2 + q2, a3 = q2 + H + c2 + Tt, a4 = H + Tt;
      printf("  Communication, |G|=160, |q|=160, |Cert|=%u (ECDSA P-256 signature):\n", c2);
      printf("    M1=%u M2=%u M3=%u M4=%u   A=%u B=%u total=%u\n", a1, a2, a3, a4, a1 + a3, a2 + a4, a1 + a2 + a3 + a4); }
}

int main(int argc, char **argv) {
    int iters = argc > 1 ? atoi(argv[1]) : 200;
    if (!be_init() || !ta_setup()) { fprintf(stderr, "init failed\n"); return 2; }
    printf("HDAV v2 verification  |  backend: %s\n\n", be_name);
    if (be_timing_only)
        printf("TIMING-ONLY back-end: group order unknown, so the proof/equality checks are not\n"
               "meaningful; functional tests are skipped and only costs are reported.\n");
    else
        functional_tests();
    costs(iters);
    printf("\n%s (%d failed check(s))\n", fails ? "SOME CHECKS FAILED" : "ALL CHECKS PASSED", fails);
    be_cleanup();
    return fails ? 1 : 0;
}
