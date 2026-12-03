#ifndef GROUP_H
#define GROUP_H

#include "fastk1.h"
#include "field.h"

/* ---------- point representations ---------- */

/* Jacobian point: (X, Y, Z) with affine equivalent (X/Z^2, Y/Z^3) */
typedef struct {
    fe x;
    fe y;
    fe z;
} ge;

/* Affine point: (x, y) with Z implicitly 1 */
typedef struct {
    fe x;
    fe y;
} ge_affine;

/* ---------- curve constants ---------- */

extern const ge_affine ge_g;       /* generator G in affine form */
extern const fe      fe_curve_b;   /* curve parameter b = 7 mod p */

/* ---------- initialization ---------- */

void ge_set_inf(ge *r);               /* set to point at infinity (z=0) */
int  ge_is_inf(const ge *a);          /* 1 if point at infinity */
int  ge_affine_is_inf(const ge_affine *a);

/* ---------- Jacobian operations ---------- */

void ge_double(ge *r, const ge *a);                        /* r = 2*a */
void ge_add(ge *r, const ge *a, const ge *b);              /* r = a + b  (full Jacobian) */
void ge_mixed_add(ge *r, const ge *a, const ge_affine *b);    /* r = a + b  (b affine, checks for equal/negated inputs) */
void ge_mixed_add_raw(ge *r, const ge *a, const ge_affine *b); /* r = a + b  (no equality check, assumes distinct points) */
void ge_neg(ge *r, const ge *a);                            /* r = -a */
void ge_neg_affine(ge_affine *r, const ge_affine *a);

/* ---------- conversion ---------- */

void ge_to_affine(ge_affine *r, const ge *a);               /* single point */
void ge_from_affine(ge *r, const ge_affine *a);             /* wrap affine in Jacobian */

/* Batch convert Jacobian → affine using Montgomery's batch inversion.
 * Cost: 1 inversion + 3*(n-1) multiplications + per-point normalization work.
 */
void ge_batch_to_affine(ge_affine *r, const ge *a, int n);

/* ---------- serialization ---------- */

/* Compressed: 02/03 prefix + x-coordinate (32 bytes) = 33 bytes */
void ge_serialize_compressed(uint8_t out[33], const ge_affine *a);

/* Uncompressed: 04 prefix + x (32) + y (32) = 65 bytes */
void ge_serialize_uncompressed(uint8_t out[65], const ge_affine *a);

#endif /* GROUP_H */
