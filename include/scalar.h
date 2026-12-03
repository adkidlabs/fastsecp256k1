#ifndef SCALAR_H
#define SCALAR_H

#include "fastk1.h"

/* secp256k1 group order N */
#define SECP256K1_N_LIMBS \
    {0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL}

/* Scalar: 256-bit unsigned integer modulo N, 4x64 little-endian limbs. */
typedef struct {
    uint64_t n[4];
} scalar;

extern const scalar scalar_zero;
extern const scalar scalar_n;

void scalar_set_zero(scalar *r);
void scalar_from_bytes(scalar *r, const uint8_t in[32]);
void scalar_to_bytes(uint8_t out[32], const scalar *a);
int  scalar_is_zero(const scalar *a);
int  scalar_is_one(const scalar *a);

/* Add a small integer (0 ≤ v < 2³¹) to a scalar, with modular reduction by N.
 * v must be non-negative and fit in 31 bits for correctness of the reduction logic. */
void scalar_add_int(scalar *r, const scalar *a, int v);

/* wNAF recoding. Returns length (number of digits), writes to out[0..len-1].
 * For window size w, digits are in {0, ±1, ±3, ..., ±(2^{w-1}-1)}.
 * out[0] is the least significant digit. */
int wnaf_recode(int8_t *out, const scalar *k, int w);

#endif /* SCALAR_H */
