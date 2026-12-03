#include "ecmult.h"

/* Precomputed odd multiples of G for w=4 wNAF:
 * T[0] = 1*G, T[1] = 3*G, T[2] = 5*G, T[3] = 7*G (affine). */
const ecmult_gen_table ecmult_gen_table_g = {
    .pt = {
        {.x = {.n = {0x59F2815B16F81798ULL, 0x029BFCDB2DCE28D9ULL, 0x55A06295CE870B07ULL, 0x79BE667EF9DCBBACULL}},
         .y = {.n = {0x9C47D08FFB10D4B8ULL, 0xFD17B448A6855419ULL, 0x5DA4FBFC0E1108A8ULL, 0x483ADA7726A3C465ULL}}},
        {.x = {.n = {0x8601f113bce036f9ULL, 0xb531c845836f99b0ULL, 0x49344f85f89d5229ULL, 0xf9308a019258c310ULL}},
         .y = {.n = {0x6cb9fd7584b8e672ULL, 0x6500a99934c2231bULL, 0x0fe337e62a37f356ULL, 0x388f7b0f632de814ULL}}},
        {.x = {.n = {0xcba8d569b240efe4ULL, 0xe88b84bddc619ab7ULL, 0x55b4a7250a5c5128ULL, 0x2f8bde4d1a072093ULL}},
         .y = {.n = {0xdca87d3aa6ac62d6ULL, 0xf788271bab0d6840ULL, 0xd4dba9dda6c9c426ULL, 0xd8ac222636e5e3d6ULL}}},
        {.x = {.n = {0xe92bddedcac4f9bcULL, 0x3d419b7e0330e39cULL, 0xa398f365f2ea7a0eULL, 0x5cbdf0646e5db4eaULL}},
         .y = {.n = {0xa5082628087264daULL, 0xa813d0b813fde7b5ULL, 0xa3178d6d861a54dbULL, 0x6aebca40ba255960ULL}}},
    }
};

void ecmult_gen(ge *r, const scalar *k) {
    int8_t digits[257];
    int len = wnaf_recode(digits, k, ECMULT_WNAF_W);

    ge_set_inf(r);

    for (int i = len - 1; i >= 0; i--) {
        ge_double(r, r);

        int8_t d = digits[i];
        if (d > 0) {
            int idx = (d - 1) >> 1;
            ge_mixed_add(r, r, &ecmult_gen_table_g.pt[idx]);
        } else if (d < 0) {
            int idx = ((-d) - 1) >> 1;
            ge_affine neg;
            fe_copy(&neg.x, &ecmult_gen_table_g.pt[idx].x);
            fe_neg(&neg.y, &ecmult_gen_table_g.pt[idx].y);
            ge_mixed_add(r, r, &neg);
        }
    }
}
