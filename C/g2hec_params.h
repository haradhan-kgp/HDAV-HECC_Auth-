/* g2hec_params.h -- curve parameters for backend_g2hec.cpp
 *
 * Fill these in from your existing implementation (the one that already passes
 * the five functional tests) to get a CORRECT protocol run (proof checks valid).
 * Requirements: Jacobian J(F_p) of PRIME order q, curve y^2 = x^5 + f4 x^4 + ... + f0.
 *
 * If HDAV_P_DEC is NOT defined, backend_g2hec.cpp falls back to a random curve over
 * a random 80-bit prime (like your protocol_benchmark_hecc.cpp).  Then the group
 * order is unknown, the back-end runs in TIMING-ONLY mode, and only the operation
 * counts and timings are meaningful.
 */
#ifndef G2HEC_PARAMS_H
#define G2HEC_PARAMS_H

/* #define HDAV_P_DEC   "....."          prime p of the base field (decimal string)      */
/* #define HDAV_Q_DEC   "....."          prime order q of the Jacobian (decimal string)  */
/* #define HDAV_F_DEC   { "f0","f1","f2","f3","f4" }   coefficients, decimal strings     */

#endif
