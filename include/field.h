#ifndef FIELD_H
#define FIELD_H

#include "fastk1.h"
#include <stdlib.h>

#define ALWAYS_INLINE __attribute__((always_inline))

/* secp256k1 field element: 4x64 little-endian limbs.
 * Represents an integer modulo p = 2^256 - 2^32 - 977.
 * Limb layout: n[0] = bits 0-63, n[1] = bits 64-127, n[2] = bits 128-191, n[3] = bits 192-255.
 */
typedef struct {
    uint64_t n[4];
} fe;

/* Static constants */
extern const fe fe_zero;
extern const fe fe_one;
extern const fe fe_p;
extern const fe fe_beta;

/* ------------------------------------------------------------------ */
/*  All field operations are static inline for maximum performance.    */
/* ------------------------------------------------------------------ */

typedef unsigned __int128 uint128_t;

/* ---------- internal helpers ---------- */

static inline ALWAYS_INLINE void fold_carry(fe *r, uint64_t carry) {
    while (carry) {
        uint128_t s = (uint128_t)r->n[0] + 0x1000003D1ULL;
        r->n[0] = (uint64_t)s;
        carry = (uint64_t)(s >> 64);
        s = (uint128_t)r->n[1] + carry; r->n[1] = (uint64_t)s; carry = (uint64_t)(s >> 64);
        s = (uint128_t)r->n[2] + carry; r->n[2] = (uint64_t)s; carry = (uint64_t)(s >> 64);
        s = (uint128_t)r->n[3] + carry; r->n[3] = (uint64_t)s; carry = (uint64_t)(s >> 64);
    }
}

static inline ALWAYS_INLINE void sub_p(uint64_t r[4], const uint64_t a[4]) {
    uint128_t s;
    s = (uint128_t)a[0] - 0xFFFFFFFEFFFFFC2FULL; r[0] = (uint64_t)s;
    uint64_t borrow = (uint64_t)(s >> 64);
    s = (uint128_t)a[1] - 0xFFFFFFFFFFFFFFFFULL - borrow; r[1] = (uint64_t)s; borrow = (uint64_t)(s >> 64);
    s = (uint128_t)a[2] - 0xFFFFFFFFFFFFFFFFULL - borrow; r[2] = (uint64_t)s; borrow = (uint64_t)(s >> 64);
    s = (uint128_t)a[3] - 0xFFFFFFFFFFFFFFFFULL - borrow; r[3] = (uint64_t)s;
}

static inline ALWAYS_INLINE void mul_256x64(uint64_t r[5], const uint64_t a[4], uint64_t b) {
    uint128_t p[4] = {(uint128_t)a[0]*b, (uint128_t)a[1]*b, (uint128_t)a[2]*b, (uint128_t)a[3]*b};
    r[0] = (uint64_t)p[0];
    uint128_t t = p[0] >> 64; t += (uint64_t)p[1]; r[1] = (uint64_t)t;
    uint64_t c = (uint64_t)(t >> 64);
    t = (uint128_t)c + (p[1] >> 64) + (uint64_t)p[2]; r[2] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (uint128_t)c + (p[2] >> 64) + (uint64_t)p[3]; r[3] = (uint64_t)t; c = (uint64_t)(t >> 64);
    t = (uint128_t)c + (p[3] >> 64); r[4] = (uint64_t)t;
}

static inline ALWAYS_INLINE void add_320_to_256(uint64_t r[5], const uint64_t a[4], const uint64_t b[5]) {
    uint128_t s;
    s = (uint128_t)a[0] + b[0]; r[0] = (uint64_t)s; uint64_t c = (uint64_t)(s >> 64);
    s = (uint128_t)a[1] + b[1] + c; r[1] = (uint64_t)s; c = (uint64_t)(s >> 64);
    s = (uint128_t)a[2] + b[2] + c; r[2] = (uint64_t)s; c = (uint64_t)(s >> 64);
    s = (uint128_t)a[3] + b[3] + c; r[3] = (uint64_t)s; c = (uint64_t)(s >> 64);
    s = (uint128_t)c + b[4]; r[4] = (uint64_t)s;
}

static inline ALWAYS_INLINE void reduce_512(fe *r, const uint64_t t[8]) {
    const uint64_t c = 0x1000003D1ULL;
    uint64_t L[4] = {t[0], t[1], t[2], t[3]};
    uint64_t H[4] = {t[4], t[5], t[6], t[7]};
    uint64_t M[5]; mul_256x64(M, H, c);
    uint64_t R1[5]; add_320_to_256(R1, L, M);
    uint64_t R1_low[4] = {R1[0], R1[1], R1[2], R1[3]};
    uint64_t R1_high = R1[4];
    if (R1_high) {
        uint128_t prod = (uint128_t)R1_high * c;
        uint128_t s = (uint128_t)R1_low[0] + (uint64_t)prod;
        R1_low[0] = (uint64_t)s; uint64_t carry = (uint64_t)(s >> 64);
        s = (uint128_t)R1_low[1] + (uint64_t)(prod >> 64) + carry; R1_low[1] = (uint64_t)s; carry = (uint64_t)(s >> 64);
        s = (uint128_t)R1_low[2] + carry; R1_low[2] = (uint64_t)s; carry = (uint64_t)(s >> 64);
        s = (uint128_t)R1_low[3] + carry; R1_low[3] = (uint64_t)s;
        if (s >> 64) {
            uint128_t s2 = (uint128_t)(uint64_t)(s >> 64) * c;
            s = (uint128_t)R1_low[0] + (uint64_t)s2; R1_low[0] = (uint64_t)s; carry = (uint64_t)(s >> 64);
            s = (uint128_t)R1_low[1] + (uint64_t)(s2 >> 64) + carry; R1_low[1] = (uint64_t)s; carry = (uint64_t)(s >> 64);
            s = (uint128_t)R1_low[2] + carry; R1_low[2] = (uint64_t)s; carry = (uint64_t)(s >> 64);
            s = (uint128_t)R1_low[3] + carry; R1_low[3] = (uint64_t)s;
        }
    }
    r->n[0] = R1_low[0]; r->n[1] = R1_low[1]; r->n[2] = R1_low[2]; r->n[3] = R1_low[3];
    if (r->n[3] != 0xFFFFFFFFFFFFFFFFULL) return;
    if (r->n[2] != 0xFFFFFFFFFFFFFFFFULL) return;
    if (r->n[1] != 0xFFFFFFFFFFFFFFFFULL) return;
    if (r->n[0] < 0xFFFFFFFEFFFFFC2FULL) return;
    { uint64_t s2[4]; sub_p(s2, r->n); r->n[0]=s2[0]; r->n[1]=s2[1]; r->n[2]=s2[2]; r->n[3]=s2[3]; }
}

/* ---------- initialization / copy ---------- */

static inline ALWAYS_INLINE void fe_set_zero(fe *r) { r->n[0] = 0; r->n[1] = 0; r->n[2] = 0; r->n[3] = 0; }
static inline ALWAYS_INLINE void fe_set_one(fe *r)  { r->n[0] = 1; r->n[1] = 0; r->n[2] = 0; r->n[3] = 0; }
static inline ALWAYS_INLINE void fe_copy(fe *r, const fe *a) { r->n[0]=a->n[0]; r->n[1]=a->n[1]; r->n[2]=a->n[2]; r->n[3]=a->n[3]; }
static inline ALWAYS_INLINE int  fe_is_zero(const fe *a) { return (a->n[0] | a->n[1] | a->n[2] | a->n[3]) == 0; }
static inline ALWAYS_INLINE int  fe_is_one(const fe *a)  { return a->n[0]==1 && a->n[1]==0 && a->n[2]==0 && a->n[3]==0; }

/* ---------- normalization ---------- */

static inline ALWAYS_INLINE int fe_normalized(const fe *a) {
    if (a->n[3] != 0xFFFFFFFFFFFFFFFFULL) return 1;
    if (a->n[2] != 0xFFFFFFFFFFFFFFFFULL) return 1;
    if (a->n[1] != 0xFFFFFFFFFFFFFFFFULL) return 1;
    if (a->n[0] < 0xFFFFFFFEFFFFFC2FULL) return 1;
    return 0;
}

static inline ALWAYS_INLINE void fe_normalize_var(fe *r) {
    if (!fe_normalized(r)) {
        uint64_t t[4]; sub_p(t, r->n);
        r->n[0]=t[0]; r->n[1]=t[1]; r->n[2]=t[2]; r->n[3]=t[3];
        if (!fe_normalized(r)) {
            sub_p(t, r->n);
            r->n[0]=t[0]; r->n[1]=t[1]; r->n[2]=t[2]; r->n[3]=t[3];
        }
    }
}

static inline ALWAYS_INLINE void fe_normalize(fe *r) { fe_normalize_var(r); }
static inline ALWAYS_INLINE void fe_normalize_weak(fe *r) {
    uint64_t check = 0;
    if (r->n[3] > 0xFFFFFFFFFFFFFFFFULL) check = 1;
    else if (r->n[3]==0xFFFFFFFFFFFFFFFFULL && r->n[2]==0xFFFFFFFFFFFFFFFFULL
          && r->n[1]==0xFFFFFFFFFFFFFFFFULL && r->n[0]>=0xFFFFFFFEFFFFFC2FULL) check = 1;
    if (check) { uint64_t t[4]; sub_p(t, r->n); r->n[0]=t[0]; r->n[1]=t[1]; r->n[2]=t[2]; r->n[3]=t[3]; }
}

/* ---------- serialization ---------- */

static inline ALWAYS_INLINE void fe_to_bytes(uint8_t out[32], const fe *a) {
    fe tmp; fe_copy(&tmp, a); fe_normalize(&tmp);
    for (int i = 0; i < 4; i++) {
        uint64_t v = tmp.n[3 - i];
        out[8*i+0]=(uint8_t)(v>>56); out[8*i+1]=(uint8_t)(v>>48);
        out[8*i+2]=(uint8_t)(v>>40); out[8*i+3]=(uint8_t)(v>>32);
        out[8*i+4]=(uint8_t)(v>>24); out[8*i+5]=(uint8_t)(v>>16);
        out[8*i+6]=(uint8_t)(v>>8);  out[8*i+7]=(uint8_t)(v);
    }
}

static inline ALWAYS_INLINE void fe_from_bytes(fe *r, const uint8_t in[32]) {
    for (int i = 0; i < 4; i++) {
        uint64_t v = 0;
        v |= (uint64_t)in[8*i+0]<<56; v |= (uint64_t)in[8*i+1]<<48;
        v |= (uint64_t)in[8*i+2]<<40; v |= (uint64_t)in[8*i+3]<<32;
        v |= (uint64_t)in[8*i+4]<<24; v |= (uint64_t)in[8*i+5]<<16;
        v |= (uint64_t)in[8*i+6]<<8;  v |= (uint64_t)in[8*i+7];
        r->n[3 - i] = v;
    }
}

/* ---------- addition / subtraction / negation ---------- */

static inline ALWAYS_INLINE void fe_add(fe *r, const fe *a, const fe *b) {
    uint128_t s;
    s = (uint128_t)a->n[0] + b->n[0]; r->n[0] = (uint64_t)s; uint64_t carry = (uint64_t)(s >> 64);
    s = (uint128_t)a->n[1] + b->n[1] + carry; r->n[1] = (uint64_t)s; carry = (uint64_t)(s >> 64);
    s = (uint128_t)a->n[2] + b->n[2] + carry; r->n[2] = (uint64_t)s; carry = (uint64_t)(s >> 64);
    s = (uint128_t)a->n[3] + b->n[3] + carry; r->n[3] = (uint64_t)s; carry = (uint64_t)(s >> 64);
    if (carry) fold_carry(r, carry);
}

static inline ALWAYS_INLINE void fe_sub(fe *r, const fe *a, const fe *b) {
    fe neg_b;
    uint128_t s;
    s = (uint128_t)0xFFFFFFFEFFFFFC2FULL - b->n[0]; neg_b.n[0] = (uint64_t)s;
    uint64_t borrow = (uint64_t)(s >> 64);
    s = (uint128_t)0xFFFFFFFFFFFFFFFFULL - b->n[1] - borrow; neg_b.n[1] = (uint64_t)s; borrow = (uint64_t)(s >> 64);
    s = (uint128_t)0xFFFFFFFFFFFFFFFFULL - b->n[2] - borrow; neg_b.n[2] = (uint64_t)s; borrow = (uint64_t)(s >> 64);
    s = (uint128_t)0xFFFFFFFFFFFFFFFFULL - b->n[3] - borrow; neg_b.n[3] = (uint64_t)s;
    fe_add(r, a, &neg_b);
}

static inline ALWAYS_INLINE void fe_neg(fe *r, const fe *a) {
    uint128_t s;
    s = (uint128_t)0xFFFFFFFEFFFFFC2FULL - a->n[0]; r->n[0] = (uint64_t)s;
    uint64_t borrow = (uint64_t)(s >> 64);
    s = (uint128_t)0xFFFFFFFFFFFFFFFFULL - a->n[1] - borrow; r->n[1] = (uint64_t)s; borrow = (uint64_t)(s >> 64);
    s = (uint128_t)0xFFFFFFFFFFFFFFFFULL - a->n[2] - borrow; r->n[2] = (uint64_t)s; borrow = (uint64_t)(s >> 64);
    s = (uint128_t)0xFFFFFFFFFFFFFFFFULL - a->n[3] - borrow; r->n[3] = (uint64_t)s;
}

/* ---------- multiplication / squaring ---------- */

static inline ALWAYS_INLINE void fe_mul(fe *r, const fe *a, const fe *b) {
    uint64_t t[8];
    const uint64_t *ap = a->n, *bp = b->n;
    uint64_t p_lo[4][4], p_hi[4][4];
    for (int i = 0; i < 4; i++)
        for (int j = 0; j < 4; j++) {
            uint128_t prod = (uint128_t)ap[i] * bp[j];
            p_lo[i][j] = (uint64_t)prod; p_hi[i][j] = (uint64_t)(prod >> 64);
        }
    uint128_t s[8] = {0};
    s[0] = (uint128_t)p_lo[0][0];
    s[1] = (uint128_t)p_hi[0][0] + p_lo[0][1] + p_lo[1][0];
    s[2] = (uint128_t)p_hi[0][1] + p_hi[1][0] + p_lo[0][2] + p_lo[1][1] + p_lo[2][0];
    s[3] = (uint128_t)p_hi[0][2] + p_hi[1][1] + p_hi[2][0] + p_lo[0][3] + p_lo[1][2] + p_lo[2][1] + p_lo[3][0];
    s[4] = (uint128_t)p_hi[0][3] + p_hi[1][2] + p_hi[2][1] + p_hi[3][0] + p_lo[1][3] + p_lo[2][2] + p_lo[3][1];
    s[5] = (uint128_t)p_hi[1][3] + p_hi[2][2] + p_hi[3][1] + p_lo[2][3] + p_lo[3][2];
    s[6] = (uint128_t)p_hi[2][3] + p_hi[3][2] + p_lo[3][3];
    s[7] = (uint128_t)p_hi[3][3];
    t[0] = (uint64_t)s[0]; uint128_t carry = s[0] >> 64;
    s[1] += carry; t[1] = (uint64_t)s[1]; carry = s[1] >> 64;
    s[2] += carry; t[2] = (uint64_t)s[2]; carry = s[2] >> 64;
    s[3] += carry; t[3] = (uint64_t)s[3]; carry = s[3] >> 64;
    s[4] += carry; t[4] = (uint64_t)s[4]; carry = s[4] >> 64;
    s[5] += carry; t[5] = (uint64_t)s[5]; carry = s[5] >> 64;
    s[6] += carry; t[6] = (uint64_t)s[6]; carry = s[6] >> 64;
    s[7] += carry; t[7] = (uint64_t)s[7];
    reduce_512(r, t);
}

static inline ALWAYS_INLINE void fe_sqr(fe *r, const fe *a) {
    uint64_t t[8];
    const uint64_t *ap = a->n;
    uint64_t p_lo[4][4], p_hi[4][4];
    for (int i = 0; i < 4; i++)
        for (int j = i; j < 4; j++) {
            uint128_t prod = (uint128_t)ap[i] * ap[j];
            p_lo[i][j] = (uint64_t)prod; p_hi[i][j] = (uint64_t)(prod >> 64);
            if (i != j) { p_lo[j][i] = p_lo[i][j]; p_hi[j][i] = p_hi[i][j]; }
        }
    uint128_t s[8] = {0};
    s[0] = (uint128_t)p_lo[0][0];
    s[1] = (uint128_t)p_hi[0][0] + p_lo[0][1] + p_lo[1][0];
    s[2] = (uint128_t)p_hi[0][1] + p_hi[1][0] + p_lo[0][2] + p_lo[1][1] + p_lo[2][0];
    s[3] = (uint128_t)p_hi[0][2] + p_hi[1][1] + p_hi[2][0] + p_lo[0][3] + p_lo[1][2] + p_lo[2][1] + p_lo[3][0];
    s[4] = (uint128_t)p_hi[0][3] + p_hi[1][2] + p_hi[2][1] + p_hi[3][0] + p_lo[1][3] + p_lo[2][2] + p_lo[3][1];
    s[5] = (uint128_t)p_hi[1][3] + p_hi[2][2] + p_hi[3][1] + p_lo[2][3] + p_lo[3][2];
    s[6] = (uint128_t)p_hi[2][3] + p_hi[3][2] + p_lo[3][3];
    s[7] = (uint128_t)p_hi[3][3];
    t[0] = (uint64_t)s[0]; uint128_t carry = s[0] >> 64;
    s[1] += carry; t[1] = (uint64_t)s[1]; carry = s[1] >> 64;
    s[2] += carry; t[2] = (uint64_t)s[2]; carry = s[2] >> 64;
    s[3] += carry; t[3] = (uint64_t)s[3]; carry = s[3] >> 64;
    s[4] += carry; t[4] = (uint64_t)s[4]; carry = s[4] >> 64;
    s[5] += carry; t[5] = (uint64_t)s[5]; carry = s[5] >> 64;
    s[6] += carry; t[6] = (uint64_t)s[6]; carry = s[6] >> 64;
    s[7] += carry; t[7] = (uint64_t)s[7];
    reduce_512(r, t);
}

/* ---------- other operations ---------- */

static inline ALWAYS_INLINE void fe_from_u64(fe *r, uint64_t v) { r->n[0] = v; r->n[1] = 0; r->n[2] = 0; r->n[3] = 0; }
static inline ALWAYS_INLINE int fe_equal(const fe *a, const fe *b) { return a->n[0]==b->n[0] && a->n[1]==b->n[1] && a->n[2]==b->n[2] && a->n[3]==b->n[3]; }

/* Big-endian byte serialization (wire format) */

static inline ALWAYS_INLINE void fe_from_be_bytes(fe *r, const uint8_t in[32]) {
    r->n[3] = (uint64_t)in[ 0] << 56 | (uint64_t)in[ 1] << 48 | (uint64_t)in[ 2] << 40 | (uint64_t)in[ 3] << 32
            | (uint64_t)in[ 4] << 24 | (uint64_t)in[ 5] << 16 | (uint64_t)in[ 6] <<  8 | (uint64_t)in[ 7];
    r->n[2] = (uint64_t)in[ 8] << 56 | (uint64_t)in[ 9] << 48 | (uint64_t)in[10] << 40 | (uint64_t)in[11] << 32
            | (uint64_t)in[12] << 24 | (uint64_t)in[13] << 16 | (uint64_t)in[14] <<  8 | (uint64_t)in[15];
    r->n[1] = (uint64_t)in[16] << 56 | (uint64_t)in[17] << 48 | (uint64_t)in[18] << 40 | (uint64_t)in[19] << 32
            | (uint64_t)in[20] << 24 | (uint64_t)in[21] << 16 | (uint64_t)in[22] <<  8 | (uint64_t)in[23];
    r->n[0] = (uint64_t)in[24] << 56 | (uint64_t)in[25] << 48 | (uint64_t)in[26] << 40 | (uint64_t)in[27] << 32
            | (uint64_t)in[28] << 24 | (uint64_t)in[29] << 16 | (uint64_t)in[30] <<  8 | (uint64_t)in[31];
}

static inline ALWAYS_INLINE void fe_to_be_bytes(uint8_t out[32], const fe *a) {
    out[ 0] = (uint8_t)(a->n[3] >> 56); out[ 1] = (uint8_t)(a->n[3] >> 48);
    out[ 2] = (uint8_t)(a->n[3] >> 40); out[ 3] = (uint8_t)(a->n[3] >> 32);
    out[ 4] = (uint8_t)(a->n[3] >> 24); out[ 5] = (uint8_t)(a->n[3] >> 16);
    out[ 6] = (uint8_t)(a->n[3] >>  8); out[ 7] = (uint8_t)(a->n[3]);
    out[ 8] = (uint8_t)(a->n[2] >> 56); out[ 9] = (uint8_t)(a->n[2] >> 48);
    out[10] = (uint8_t)(a->n[2] >> 40); out[11] = (uint8_t)(a->n[2] >> 32);
    out[12] = (uint8_t)(a->n[2] >> 24); out[13] = (uint8_t)(a->n[2] >> 16);
    out[14] = (uint8_t)(a->n[2] >>  8); out[15] = (uint8_t)(a->n[2]);
    out[16] = (uint8_t)(a->n[1] >> 56); out[17] = (uint8_t)(a->n[1] >> 48);
    out[18] = (uint8_t)(a->n[1] >> 40); out[19] = (uint8_t)(a->n[1] >> 32);
    out[20] = (uint8_t)(a->n[1] >> 24); out[21] = (uint8_t)(a->n[1] >> 16);
    out[22] = (uint8_t)(a->n[1] >>  8); out[23] = (uint8_t)(a->n[1]);
    out[24] = (uint8_t)(a->n[0] >> 56); out[25] = (uint8_t)(a->n[0] >> 48);
    out[26] = (uint8_t)(a->n[0] >> 40); out[27] = (uint8_t)(a->n[0] >> 32);
    out[28] = (uint8_t)(a->n[0] >> 24); out[29] = (uint8_t)(a->n[0] >> 16);
    out[30] = (uint8_t)(a->n[0] >>  8); out[31] = (uint8_t)(a->n[0]);
}

/* ---------- inversion ---------- */

static inline ALWAYS_INLINE void fe_inv(fe *r, const fe *a) {
    if (fe_is_zero(a)) { fe_set_zero(r); return; }
    fe base, res; fe_copy(&base, a); fe_set_one(&res);
    static const uint8_t exp[32] = {255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,254,255,255,252,45};
    for (int i = 0; i < 256; i++) {
        int byte_idx = i / 8, bit_idx = 7 - (i % 8);
        int bit = (exp[byte_idx] >> bit_idx) & 1;
        fe_sqr(&res, &res);
        if (bit) fe_mul(&res, &res, &base);
    }
    fe_copy(r, &res);
}

static inline ALWAYS_INLINE void fe_batch_inv(fe *r, const fe *a, int n) {
    if (n <= 0) return;
    if (n == 1) { fe_inv(&r[0], &a[0]); return; }
    fe *prod = (fe *)malloc(n * sizeof(fe));
    fe acc; fe_set_one(&acc);
    for (int i = 0; i < n; i++) { fe_copy(&prod[i], &acc); fe_mul(&acc, &acc, &a[i]); }
    fe_inv(&acc, &acc);
    for (int i = n - 1; i >= 0; i--) { fe_mul(&r[i], &acc, &prod[i]); fe_mul(&acc, &acc, &a[i]); }
    free(prod);
}

#endif /* FIELD_H */
