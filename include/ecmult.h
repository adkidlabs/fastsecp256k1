#ifndef ECMULT_H
#define ECMULT_H

#include "group.h"
#include "scalar.h"

/* Precomputed table: odd multiples 1*G, 3*G, 5*G, ..., (2^{w-1}-1)*G in affine form.
 * For w=4 wNAF, entries are G, 3G, 5G, 7G. */
#define ECMULT_WNAF_W 4
#define ECMULT_TABLE_SIZE ((1 << (ECMULT_WNAF_W - 2)))

typedef struct {
    ge_affine pt[ECMULT_TABLE_SIZE];
} ecmult_gen_table;

extern const ecmult_gen_table ecmult_gen_table_g;

/* Compute r = k * G using wNAF with precomputed generator table. */
void ecmult_gen(ge *r, const scalar *k);

#endif /* ECMULT_H */
