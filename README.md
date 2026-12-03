# HDAV: HECC-based authentication for drone-assisted vehicular networks

Reference implementation (C) and ProVerif models accompanying the paper

> **HDAV: Revisiting HECC-Based Authentication for Drone-Assisted Vehicular Networks**
> Haradhan Ghosh (2026).

The repository contains

| Directory | Content |
|---|---|
| `c/` | C implementation of the four-message protocol (masked Schnorr-style proofs, derived ephemeral exponents, TA certificates, revocation list), operation counters, functional tests and a cost harness. Three interchangeable group back-ends. |
| `proverif/` | ProVerif models: the original design, the intermediate variant (v1) and the proposed protocol (v2), with the attack and secrecy queries used in the paper. |

## The protocol in one paragraph

`A -> B: (PID_A, X, T1)`; `B -> A: (PID_B, Y, T2, Cert_B, Z_B)`; `A -> B: (Z_A, K_A, Cert_A, T3)`; `B -> A: (K_B, T4)`.
Ephemerals are derived as `x = H(r_A || s_A || T1 || delta)`, `y = H(r_B || s_B || T2 || delta)`.
Each party proves knowledge of its long-term key with a Schnorr-style proof `z = e + c*s`, transmitted **masked** as `Z = z + mu mod q` with `mu = H(K_DH || transcript || beta_*)`. Without masking, a later compromise of `s` would reveal `e = z - c*s` and hence the session key.

## C implementation (`c/`)

```
hdav.c / hdav.h          protocol steps a_msg1, b_msg2, a_msg3, b_msg4, a_final; registration; revocation; counters
hdav_hash.c / .h         self-contained SHA-256, HMAC, HKDF-SHA256 (no dependencies)
hdav_backend.h           group / scalar / TA-signature interface
backend_toy.c            62-bit Schnorr group: functional tests only, INSECURE
backend_openssl.c        NIST P-256 + ECDSA P-256 (stand-in group for timing)
backend_g2hec.cpp        genus-2 HECC via libg2hec (see g2hec_params.h)
main.c                   functional tests, operation counting, primitive benchmarks, communication cost
```

### Build and run

```bash
sudo apt install -y build-essential libssl-dev        # Ubuntu / WSL
cd c
make toy        # 15 functional checks + operation counts, no dependencies
make openssl    # same checks on P-256, timings
```

Expected last line: `ALL CHECKS PASSED (0 failed check(s))`.

### Genus-2 HECC back-end (libg2hec)

`make g2hec` links against libg2hec and NTL built **in place** (variables `G2HEC_DIR` and `NTL_DIR`, default `~/libg2hec` and `~/ntl-5.5.2`).

```bash
sudo apt install -y build-essential autoconf automake libtool git libgmp-dev texinfo
git clone https://github.com/syncom/libg2hec.git ~/libg2hec
cd ~/libg2hec && autoreconf -vi && ./scripts/build.sh
cp -r /tmp/ntl-5.5.2 ~/ntl-5.5.2          # NTL is built under /tmp by build.sh
cd /path/to/this/repo/c && make g2hec
```

* With `g2hec_params.h` unchanged the back-end uses a random curve over a random 80-bit prime. The group order is then unknown, so the back-end runs in **timing-only mode**: operation counts and timings are valid, but proof equalities (and the functional tests) are skipped.
* To run the full functional tests on HECC, uncomment `HDAV_P_DEC`, `HDAV_Q_DEC` and `HDAV_F_DEC` in `g2hec_params.h` with a curve `y^2 = x^5 + f4 x^4 + ... + f0` over `F_p` whose Jacobian has prime order `q`.
* The calls `get_upoly()`, `get_vpoly()`, `set_f()`, `update()` are isolated in `backend_g2hec.cpp`; rename them if your libg2hec version differs.
* The fixed-base multiplication is a 4-bit window method and is a stand-in for the wNAF routine used in the paper's measurements.

### What the tests check

Honest handshake and equal session keys; tampered `Z_A`, `Z_B` rejected; stale and future timestamps rejected; revoked initiator rejected; impersonation of either party with a replayed certificate rejected; replayed `M3` rejected; **masking test** (`x' = Z_A - c_A s_A` does not reproduce `X`, while the unmasked `z_A` would); **ESL test** (leaked seed `r` with a wrong `s` does not reproduce `X`).
The cost harness counts every primitive and compares the counts with the analytical expression
`C_A = C_B = 2 T_SM^b + 2 T_SM^v + 7 T_H + T_KDF + T_SV + T_R + 3 T_M`.

### Example results (WSL2, not the paper machine)

| Back-end | Primitive times (ms) | Per party (measured) | Messages |
|---|---|---|---|
| P-256 | SM^b 0.018, SM^v 0.075, SV 0.093 | 0.41-0.46 | 5440 bit total |
| libg2hec, random 80-bit curve | SM^b 4.31 (4-bit window), SM^v 4.99, SV 0.061 | about 19.2 | 4496 bit total |

Absolute HECC timings depend on the machine and on the NTL build (the NTL 5.5.2 built here has no GMP acceleration). Counts are exact; ratios are more reliable than absolute values.

## ProVerif models (`proverif/`)

Install ProVerif (`sudo apt install proverif`, or from https://bblanche.gitlabpages.inria.fr/proverif/) and run

```bash
cd proverif
./run_all.sh          # all models, RESULT lines only
./check.sh            # decided models vs. expected.txt (exit code 1 on mismatch)
```

| Model | Scenario | Query | Result |
|---|---|---|---|
| `01_original_no_zB` | original design, active | responder authenticated to initiator; key secrecy of the initiator | **attack found** (replayed `Cert_B`) |
| `02_v1_auth` | v1 (with `z_B`, unmasked), active | mutual authentication | proved |
| `03_v1_pfs_active` | v1, long-term keys leaked later | key secrecy (both roles) | **attack found** (`x = z_A - c_A s_A`) |
| `04_v1_kci_B_active` | v1, `s_B` leaked | key secrecy of B | **attack found** |
| `05_v1_kci_A_passive`, `06_v1_pfs_passive` | v1, passive | key secrecy | **attack found** |
| `07a_..._random_ephemerals` | v1, random `x`,`y`, ephemeral leaked | key and long-term key secrecy | **attack found** |
| `07b_..._derived_ephemerals` | v1, derived ephemerals, seed leaked | secrecy | proved |
| `08_v2_esl_derived_ephemerals` | v2, active, seeds leaked | 6 secrecy queries + both authentications | proved |
| `09_v2_kci_B_active` | v2, `s_B` leaked, active | secrecy of B, authentication | proved |
| `10_v2_pfs_passive` | v2, both keys leaked, passive | key secrecy | proved |
| `11_v2_kci_A_passive` | v2, `s_A` leaked, passive | key secrecy | proved |
| `12_..._UNDECIDED`, `13_..._UNDECIDED` | v2, active PFS / active KCI of A | secrecy, authentication | **not decided** by ProVerif (no termination / "cannot be proved") |

Notes. `v1` = protocol with the responder proof `z_B` and derived ephemerals, but unmasked proofs; `v2` = proposed protocol. `v2` files `10`-`11` use a private channel for the honest parties and give the attacker copies of all messages (passive adversary). The proof `z = e + c*s` is modelled with the rewrite rules `extractS` and `extractX`, which encode its linearity. Models `12` and `13` are included for completeness; the paper treats those two properties by the game-based argument and not by ProVerif.

## Limitations

* The C code is a verification and costing harness, not a hardened library: confirmation values are compared with `memcmp`, the SHA-256/HKDF implementation is minimal, and `/dev/urandom` is opened on every call.
* The toy back-end is insecure by design.
* Security claims of the paper rest on the proofs given there and on the ProVerif results above, including the stated assumptions (commit-first Schnorr, gap HECDH).

## License and citation

MIT License (see `LICENSE`). If you use this code, please cite the paper; see `CITATION.cff`.
