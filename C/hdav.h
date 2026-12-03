/* hdav.h -- HDAV v2 (masked proofs, derived ephemerals): protocol API */
#ifndef HDAV_H
#define HDAV_H
#include "hdav_backend.h"
#include "hdav_hash.h"

#define DT_SECONDS 60u               /* acceptance window Delta T */
#define SCL (be_sc_len)
#define PTL (be_pt_len)

typedef struct { unsigned sm_b, sm_v, h, kdf, sv, rnd, mod; } counts_t;

typedef struct {
    uint8_t  pid[32];
    uint8_t  P[PT_MAX];
    uint32_t t;
    uint8_t  sig[SIG_MAX]; size_t siglen;
} cert_t;

typedef struct {
    uint8_t  s[SC_MAX];              /* long-term secret key */
    uint8_t  P[PT_MAX];              /* long-term public key */
    uint8_t  pid[32];
    cert_t   cert;
    counts_t cnt;                    /* operation counters of this entity */
} entity_t;

typedef struct {                     /* per-session state (either role) */
    uint8_t  r[32];                  /* local random seed                 */
    uint8_t  x[SC_MAX];              /* own ephemeral exponent (x or y)   */
    uint8_t  X[PT_MAX], Y[PT_MAX], KDH[PT_MAX];
    uint8_t  pidA[32], pidB[32];
    uint32_t T1, T2;
    uint8_t  SK[32];
    uint8_t  zA_dbg[SC_MAX];         /* unmasked proof, kept ONLY for the test of the leak */
} sess_t;

typedef struct { uint8_t pid[32]; uint8_t X[PT_MAX]; uint32_t T1; } msg1_t;
typedef struct { uint8_t pid[32]; uint8_t Y[PT_MAX]; uint32_t T2; cert_t cert; uint8_t ZB[SC_MAX]; } msg2_t;
typedef struct { uint8_t ZA[SC_MAX]; uint8_t KA[32]; cert_t cert; uint32_t T3; } msg3_t;
typedef struct { uint8_t KB[32]; uint32_t T4; } msg4_t;

enum { E_OK = 0, E_TIME, E_REVOKED, E_POINT, E_CERT, E_PID, E_PROOF, E_CONFIRM, E_RNG };
const char *err_str(int e);

/* TA / registration */
int  ta_setup(void);
int  register_entity(entity_t *E, const char *id, uint32_t t);
void revoke(const uint8_t pid[32]);

/* protocol steps (see Fig. 1 / Algorithm 2 of the paper) */
int a_msg1 (entity_t *A, sess_t *S, msg1_t *m1, uint32_t now);
int b_msg2 (entity_t *B, sess_t *S, const msg1_t *m1, msg2_t *m2, uint32_t now);
int a_msg3 (entity_t *A, sess_t *S, const msg2_t *m2, msg3_t *m3, uint32_t now);
int b_msg4 (entity_t *B, sess_t *S, const msg3_t *m3, msg4_t *m4, uint32_t now);
int a_final(entity_t *A, sess_t *S, const msg4_t *m4, uint32_t now);

/* helpers used by the tests */
void hdav_derive_x(uint8_t *x, const uint8_t *s, const uint8_t *r, uint32_t T1);
void hdav_challenge_A(uint8_t *cA, const sess_t *S);          /* public value c_A */
void hash_bench_sample(void);                                   /* one 7-item hash, for timing */
#endif
