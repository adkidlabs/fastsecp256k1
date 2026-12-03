#include "group.h"
#include <string.h>
#include <stdlib.h>

/* secp256k1 generator G in affine form */
const ge_affine ge_g = {
    {{0x59F2815B16F81798ULL, 0x029BFCDB2DCE28D9ULL, 0x55A06295CE870B07ULL, 0x79BE667EF9DCBBACULL}},
    {{0x9C47D08FFB10D4B8ULL, 0xFD17B448A6855419ULL, 0x5DA4FBFC0E1108A8ULL, 0x483ADA7726A3C465ULL}}
};

/* curve parameter b = 7 mod p */
const fe fe_curve_b = {{7, 0, 0, 0}};

/* ------------------------------------------------------------------ */
/*  initialization / predicates                                        */
/* ------------------------------------------------------------------ */

void ge_set_inf(ge *r) {
    fe_set_zero(&r->x);
    fe_set_one(&r->y);
    fe_set_zero(&r->z);
}

int ge_is_inf(const ge *a) {
    return fe_is_zero(&a->z);
}

int ge_affine_is_inf(const ge_affine *a) {
    return fe_is_zero(&a->x) && fe_is_zero(&a->y);
}

/* ------------------------------------------------------------------ */
/*  negation                                                           */
/* ------------------------------------------------------------------ */

void ge_neg(ge *r, const ge *a) {
    fe_copy(&r->x, &a->x);
    fe_neg(&r->y, &a->y);
    fe_copy(&r->z, &a->z);
}

void ge_neg_affine(ge_affine *r, const ge_affine *a) {
    fe_copy(&r->x, &a->x);
    fe_neg(&r->y, &a->y);
}

/* ------------------------------------------------------------------ */
/*  Jacobian doubling  (2*P for a=0 curves)                            */
/* ------------------------------------------------------------------ */

void ge_double(ge *r, const ge *a) {
    if (ge_is_inf(a)) {
        ge_set_inf(r);
        return;
    }

    fe t1, t2, t3, m, s;

    fe_sqr(&t1, &a->x);
    fe_add(&m, &t1, &t1);
    fe_add(&m, &m, &t1);

    fe_sqr(&t1, &a->y);
    fe_mul(&s, &a->x, &t1);
    fe_add(&s, &s, &s);
    fe_add(&s, &s, &s);

    fe_sqr(&t2, &t1);
    fe_add(&t2, &t2, &t2);
    fe_add(&t2, &t2, &t2);
    fe_add(&t2, &t2, &t2);

    fe_mul(&r->z, &a->y, &a->z);
    fe_add(&r->z, &r->z, &r->z);

    fe_sqr(&r->x, &m);
    fe_add(&t3, &s, &s);
    fe_sub(&r->x, &r->x, &t3);

    fe_sub(&t3, &s, &r->x);
    fe_mul(&t3, &m, &t3);
    fe_sub(&r->y, &t3, &t2);
}

/* ------------------------------------------------------------------ */
/*  Mixed addition: Jacobian + Affine  → Jacobian                      */
/* ------------------------------------------------------------------ */

static void ge_mixed_add_internal(ge *r, const ge *a, const ge_affine *b, int check_inf) {
    if (ge_is_inf(a)) {
        ge_from_affine(r, b);
        return;
    }

    fe z1sq, z1cu, u2, s2, h, r2, h2, h3, u1h2, t1;

    fe_sqr(&z1sq, &a->z);
    fe_mul(&z1cu, &z1sq, &a->z);
    fe_mul(&u2, &b->x, &z1sq);
    fe_mul(&s2, &b->y, &z1cu);
    fe_sub(&h, &u2, &a->x);
    fe_sub(&r2, &s2, &a->y);

    if (check_inf) {
        fe h_norm, r_norm;
        fe_copy(&h_norm, &h); fe_normalize(&h_norm);
        fe_copy(&r_norm, &r2); fe_normalize(&r_norm);
        int h_zero = fe_is_zero(&h_norm);
        int r_zero = fe_is_zero(&r_norm);
        if (h_zero && r_zero) {
            ge_double(r, a);
            return;
        }
        if (h_zero) {
            ge_set_inf(r);
            return;
        }
    }

    fe_sqr(&h2, &h);
    fe_mul(&h3, &h2, &h);
    fe_mul(&u1h2, &a->x, &h2);
    fe_add(&t1, &u1h2, &u1h2);

    fe_sqr(&r->x, &r2);
    fe_sub(&r->x, &r->x, &h3);
    fe_sub(&r->x, &r->x, &t1);

    fe_sub(&t1, &u1h2, &r->x);
    fe_mul(&t1, &r2, &t1);
    fe_mul(&r->y, &a->y, &h3);
    fe_sub(&r->y, &t1, &r->y);

    fe_mul(&r->z, &a->z, &h);
}

void ge_mixed_add(ge *r, const ge *a, const ge_affine *b) {
    ge_mixed_add_internal(r, a, b, 1);
}

void ge_mixed_add_raw(ge *r, const ge *a, const ge_affine *b) {
    ge_mixed_add_internal(r, a, b, 0);
}

/* ------------------------------------------------------------------ */
/*  Full Jacobian + Jacobian addition                                  */
/* ------------------------------------------------------------------ */

void ge_add(ge *r, const ge *a, const ge *b) {
    if (ge_is_inf(a)) {
        fe_copy(&r->x, &b->x);
        fe_copy(&r->y, &b->y);
        fe_copy(&r->z, &b->z);
        return;
    }
    if (ge_is_inf(b)) {
        fe_copy(&r->x, &a->x);
        fe_copy(&r->y, &a->y);
        fe_copy(&r->z, &a->z);
        return;
    }

    fe z1sq, z2sq, z1cu, z2cu;
    fe u1, u2, s1, s2, h, r2, h2, h3, u1h2, t1;

    fe_sqr(&z1sq, &a->z);
    fe_sqr(&z2sq, &b->z);
    fe_mul(&z1cu, &z1sq, &a->z);
    fe_mul(&z2cu, &z2sq, &b->z);

    fe_mul(&u1, &a->x, &z2sq);
    fe_mul(&u2, &b->x, &z1sq);

    fe_mul(&s1, &a->y, &z2cu);
    fe_mul(&s2, &b->y, &z1cu);

    fe_sub(&h, &u2, &u1);
    fe_sub(&r2, &s2, &s1);

    fe h_norm, r_norm;
    fe_copy(&h_norm, &h); fe_normalize(&h_norm);
    fe_copy(&r_norm, &r2); fe_normalize(&r_norm);
    int h_zero = fe_is_zero(&h_norm);
    int r_zero = fe_is_zero(&r_norm);
    if (h_zero && r_zero) {
        ge_double(r, a);
        return;
    }
    if (h_zero) {
        ge_set_inf(r);
        return;
    }

    fe_sqr(&h2, &h);
    fe_mul(&h3, &h2, &h);
    fe_mul(&u1h2, &u1, &h2);
    fe_add(&t1, &u1h2, &u1h2);

    fe_sqr(&r->x, &r2);
    fe_sub(&r->x, &r->x, &h3);
    fe_sub(&r->x, &r->x, &t1);

    fe_sub(&t1, &u1h2, &r->x);
    fe_mul(&t1, &r2, &t1);

    fe_mul(&r->y, &s1, &h3);
    fe_sub(&r->y, &t1, &r->y);

    fe_mul(&r->z, &a->z, &b->z);
    fe_mul(&r->z, &r->z, &h);
}

/* ------------------------------------------------------------------ */
/*  conversion                                                         */
/* ------------------------------------------------------------------ */

void ge_to_affine(ge_affine *r, const ge *a) {
    fe inv_z, inv_z2;
    fe_inv(&inv_z, &a->z);
    fe_sqr(&inv_z2, &inv_z);
    fe_mul(&r->x, &a->x, &inv_z2);
    fe_mul(&r->y, &a->y, &inv_z2);
    fe_mul(&r->y, &r->y, &inv_z);
}

void ge_from_affine(ge *r, const ge_affine *a) {
    fe_copy(&r->x, &a->x);
    fe_copy(&r->y, &a->y);
    fe_set_one(&r->z);
}

void ge_batch_to_affine(ge_affine *r, const ge *a, int n) {
    if (n <= 0) return;
    if (n == 1) {
        if (ge_is_inf(&a[0])) {
            fe_set_zero(&r[0].x);
            fe_set_zero(&r[0].y);
        } else {
            ge_to_affine(&r[0], &a[0]);
        }
        return;
    }

    /* Collect non-infinity z values for batch inversion */
    int *idx = (int *)malloc(n * sizeof(int));
    int m = 0;
    for (int i = 0; i < n; i++) {
        if (!ge_is_inf(&a[i])) {
            idx[m++] = i;
        } else {
            fe_set_zero(&r[i].x);
            fe_set_zero(&r[i].y);
        }
    }
    if (m == 0) { free(idx); return; }

    fe *z_vals = (fe *)malloc(m * sizeof(fe));
    for (int j = 0; j < m; j++) {
        fe_copy(&z_vals[j], &a[idx[j]].z);
    }

    fe *inv_z = (fe *)malloc(m * sizeof(fe));
    fe_batch_inv(inv_z, z_vals, m);

    for (int j = 0; j < m; j++) {
        int i = idx[j];
        fe inv_z2, inv_z3;
        fe_sqr(&inv_z2, &inv_z[j]);
        fe_mul(&inv_z3, &inv_z2, &inv_z[j]);
        fe_normalize_weak(&inv_z2);
        fe_normalize_weak(&inv_z3);
        fe_mul(&r[i].x, &a[i].x, &inv_z2);
        fe_mul(&r[i].y, &a[i].y, &inv_z3);
    }
    free(idx);
    free(z_vals);
    free(inv_z);
}

/* ------------------------------------------------------------------ */
/*  serialization                                                      */
/* ------------------------------------------------------------------ */

void ge_serialize_compressed(uint8_t out[33], const ge_affine *a) {
    fe y = a->y;
    fe_normalize(&y);
    out[0] = (y.n[0] & 1) ? 0x03 : 0x02;
    fe_to_bytes(out + 1, &a->x);
}

void ge_serialize_uncompressed(uint8_t out[65], const ge_affine *a) {
    out[0] = 0x04;
    fe_to_bytes(out + 1, &a->x);
    fe_to_bytes(out + 33, &a->y);
}
