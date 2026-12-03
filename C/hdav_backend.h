/* hdav_backend.h -- group / scalar / TA-signature back-end interface.
 *
 * The protocol code (hdav.c) is independent of the group.  Three back-ends:
 *   backend_toy.c      62-bit Schnorr group: FUNCTIONAL TESTING ONLY, insecure.
 *   backend_openssl.c  NIST P-256 + ECDSA (stand-in group for cost studies).
 *   backend_g2hec.cpp  (yours) genus-2 HECC via libg2hec: implement the same
 *                      functions; see the comment block at the end of this file.
 *
 * Scalars (elements of Z_q) and group elements are fixed-length byte strings:
 *   scalar: be_sc_len bytes, big-endian, value in [0,q-1]
 *   point : be_pt_len bytes, canonical serialisation (same point => same bytes)
 */
#ifndef HDAV_BACKEND_H
#define HDAV_BACKEND_H
#include <stdint.h>
#include <stddef.h>

#define SC_MAX  64
#define PT_MAX  136
#define SIG_MAX 80

extern const char *be_name;
extern size_t be_sc_len, be_pt_len;
extern int be_timing_only;   /* 1: group order unknown, proof checks are not meaningful (cost runs only) */

int  be_init(void);
void be_cleanup(void);

/* ---- scalars (mod q) ---- */
int  be_sc_rand(uint8_t *out);                                  /* uniform in [1,q-1] */
void be_sc_from_digest(uint8_t *out, const uint8_t *d, size_t n);/* hash -> Z_q       */
void be_sc_add(uint8_t *out, const uint8_t *a, const uint8_t *b);/* a+b mod q         */
void be_sc_sub(uint8_t *out, const uint8_t *a, const uint8_t *b);/* a-b mod q         */
void be_sc_muladd(uint8_t *out, const uint8_t *a,
                  const uint8_t *c, const uint8_t *s);          /* a + c*s mod q      */
int  be_sc_is_zero(const uint8_t *a);

/* ---- group ---- */
void be_mul_base(uint8_t *out, const uint8_t *k);               /* k*b  (fixed base)  */
int  be_mul(uint8_t *out, const uint8_t *P, const uint8_t *k);  /* k*P  (variable)    */
int  be_add(uint8_t *out, const uint8_t *A, const uint8_t *B);  /* A+B                */
int  be_eq(const uint8_t *A, const uint8_t *B);                 /* 1 if equal         */
int  be_valid(const uint8_t *P);   /* 1 if P is a valid, non-identity group element  */

/* ---- TA signature on certificates (ECDSA P-256 in the paper) ---- */
int  be_ta_init(void);
int  be_ta_sign(uint8_t *sig, size_t *siglen, const uint8_t *msg, size_t n);
int  be_ta_verify(const uint8_t *msg, size_t n, const uint8_t *sig, size_t siglen);

/*
 * libg2hec adapter (backend_g2hec.cpp) -- what each function must do:
 *   be_init        field_t::init(p) and curve setup; fix generator divisor b;
 *                  precompute the odd multiples {b,3b,...,15b} for fixed-base wNAF.
 *   be_mul_base    fixed-base wNAF scalar multiplication of b      (counted as T_SM^b)
 *   be_mul         variable-base scalar multiplication of a divisor (counted as T_SM^v)
 *   be_add         Cantor divisor addition
 *   be_eq / valid  Mumford-representation compare / validity (and != identity);
 *                  if the Jacobian order is not prime also test q*P == identity
 *   be_pt_len      fixed-width serialisation of (u1,u0,v1,v0) (or a compressed form)
 *   scalars        arithmetic mod the 160-bit group order q (e.g. with NTL ZZ_p)
 *   TA signature   ECDSA P-256 via OpenSSL (as in your current implementation)
 */
#endif
