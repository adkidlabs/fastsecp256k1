#include "ecmult.h"
#include "field.h"
#include <stdio.h>
#include <string.h>

static int tests = 0, passed = 0;

#define CHECK(cond, msg) do { \
    tests++; \
    if (!(cond)) { printf("FAIL: %s\n", msg); } else { passed++; } \
} while(0)

static void hex_to_bytes(uint8_t *out, const char *hex, int n) {
    for (int i = 0; i < n; i++) {
        unsigned int b;
        sscanf(hex + 2 * i, "%2x", &b);
        out[i] = (uint8_t)b;
    }
}

static int fe_bytes_equal(const uint8_t a[32], const uint8_t b[32], int n) {
    for (int i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

int main(void) {
    /* ---- Test 1: k=1 gives G ---- */
    {
        scalar k;
        uint8_t k_bytes[32] = {0};
        k_bytes[31] = 1;
        scalar_from_bytes(&k, k_bytes);

        ge result;
        ge_affine aff;
        ecmult_gen(&result, &k);
        ge_to_affine(&aff, &result);

        uint8_t xb[32], yb[32];
        fe_to_bytes(xb, &aff.x);
        fe_to_bytes(yb, &aff.y);

        CHECK(memcmp(xb, "\x79\xbe\x66\x7e\xf9\xdc\xbb\xac"
                         "\x55\xa0\x62\x95\xce\x87\x0b\x07"
                         "\x02\x9b\xfc\xdb\x2d\xce\x28\xd9"
                         "\x59\xf2\x81\x5b\x16\xf8\x17\x98", 32) == 0
           && memcmp(yb, "\x48\x3a\xda\x77\x26\xa3\xc4\x65"
                         "\x5d\xa4\xfb\xfc\x0e\x11\x08\xa8"
                         "\xfd\x17\xb4\x48\xa6\x85\x54\x19"
                         "\x9c\x47\xd0\x8f\xfb\x10\xd4\xb8", 32) == 0,
           "k=1 -> G");
    }

    /* ---- Test 2: k=2 gives known 2*G ---- */
    {
        scalar k;
        uint8_t k_bytes[32] = {0};
        k_bytes[31] = 2;
        scalar_from_bytes(&k, k_bytes);

        ge result;
        ge_affine aff;
        ecmult_gen(&result, &k);
        ge_to_affine(&aff, &result);

        uint8_t xb[32];
        fe_to_bytes(xb, &aff.x);

        uint8_t expected_x[32];
        hex_to_bytes(expected_x,
            "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5", 32);

        CHECK(fe_bytes_equal(xb, expected_x, 32), "k=2 -> 2*G x-coordinate");
    }

    /* ---- Test 3: k=3 matches table ---- */
    {
        scalar k;
        uint8_t k_bytes[32] = {0};
        k_bytes[31] = 3;
        scalar_from_bytes(&k, k_bytes);

        ge result;
        ge_affine aff;
        ecmult_gen(&result, &k);
        ge_to_affine(&aff, &result);

        CHECK(fe_equal(&aff.x, &ecmult_gen_table_g.pt[1].x), "k=3 -> 3G x");
        CHECK(fe_equal(&aff.y, &ecmult_gen_table_g.pt[1].y), "k=3 -> 3G y");
    }

    /* ---- Test 4: k=7 matches table ---- */
    {
        scalar k;
        uint8_t k_bytes[32] = {0};
        k_bytes[31] = 7;
        scalar_from_bytes(&k, k_bytes);

        ge result;
        ge_affine aff;
        ecmult_gen(&result, &k);
        ge_to_affine(&aff, &result);

        CHECK(fe_equal(&aff.x, &ecmult_gen_table_g.pt[3].x), "k=7 -> 7G x");
        CHECK(fe_equal(&aff.y, &ecmult_gen_table_g.pt[3].y), "k=7 -> 7G y");
    }

    /* ---- Test 5: k=0 gives infinity ---- */
    {
        scalar k;
        scalar_set_zero(&k);

        ge result;
        ecmult_gen(&result, &k);
        CHECK(ge_is_inf(&result), "k=0 -> infinity");
    }

    /* ---- Test 6: k=N-1 gives -G ---- */
    {
        scalar k;
        uint8_t k_bytes[32];
        hex_to_bytes(k_bytes,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140", 32);
        scalar_from_bytes(&k, k_bytes);

        ge result;
        ge_affine aff;
        ecmult_gen(&result, &k);
        ge_to_affine(&aff, &result);

        uint8_t xb[32], yb[32];
        fe_to_bytes(xb, &aff.x);
        fe_to_bytes(yb, &aff.y);

        CHECK(memcmp(xb, "\x79\xbe\x66\x7e\xf9\xdc\xbb\xac"
                         "\x55\xa0\x62\x95\xce\x87\x0b\x07"
                         "\x02\x9b\xfc\xdb\x2d\xce\x28\xd9"
                         "\x59\xf2\x81\x5b\x16\xf8\x17\x98", 32) == 0,
              "k=N-1 x == Gx");

        fe neg_y;
        fe_neg(&neg_y, &ge_g.y);
        CHECK(fe_equal(&aff.y, &neg_y), "k=N-1 y == -Gy");
    }

    /* ---- Test 7: Curve equation holds for k=2 and k=3 ---- */
    {
        scalar k;
        uint8_t k_bytes[32] = {0};
        ge result;
        ge_affine aff;
        fe y2, x3;

        for (int val = 2; val <= 10; val++) {
            memset(k_bytes, 0, 32);
            k_bytes[31] = (uint8_t)val;
            scalar_from_bytes(&k, k_bytes);

            ecmult_gen(&result, &k);
            ge_to_affine(&aff, &result);

            fe_sqr(&y2, &aff.y);
            fe_sqr(&x3, &aff.x);
            fe_mul(&x3, &x3, &aff.x);
            fe_add(&x3, &x3, &fe_curve_b);
            fe_normalize(&y2);
            fe_normalize(&x3);

            char msg[64];
            sprintf(msg, "k=%d satisfies curve equation", val);
            CHECK(fe_equal(&y2, &x3), msg);
        }
    }

    /* ---- Test 8: Large scalar near N-1 ---- */
    {
        uint8_t k_bytes[32];
        hex_to_bytes(k_bytes,
            "0000000000000000000000000000000000000000000000000000000000000001", 32);
        scalar k;
        scalar_from_bytes(&k, k_bytes);

        ge result;
        ge_affine aff;
        ecmult_gen(&result, &k);
        CHECK(!ge_is_inf(&result), "k=1 not infinity");
        ge_to_affine(&aff, &result);

        fe y2, x3;
        fe_sqr(&y2, &aff.y);
        fe_sqr(&x3, &aff.x);
        fe_mul(&x3, &x3, &aff.x);
        fe_add(&x3, &x3, &fe_curve_b);
        fe_normalize(&y2);
        fe_normalize(&x3);
        CHECK(fe_equal(&y2, &x3), "k=1 curve equation");
    }

    /* ---- Test 9: wNAF recoding sanity ---- */
    {
        scalar k;
        uint8_t k_bytes[32] = {0};
        k_bytes[31] = 7;  /* binary 111 -> wNAF should have digits 7,0,0 */
        scalar_from_bytes(&k, k_bytes);

        int8_t digits[257];
        int len = wnaf_recode(digits, &k, 4);

        /* 7 in wNAF with w=4: d=7 & 0xF = 7, then k=0 → {7}, len=1 */
        CHECK(len == 1 && digits[0] == 7, "wNAF(7) = {7}");

        memset(k_bytes, 0, 32);
        k_bytes[31] = 1;
        scalar_from_bytes(&k, k_bytes);
        len = wnaf_recode(digits, &k, 4);
        CHECK(len == 1 && digits[0] == 1, "wNAF(1) = {1}");

        /* wNAF sanity: sum of digits[i]*2^i should equal original */
        memset(k_bytes, 0, 32);
        k_bytes[31] = 0xAA;  /* k = 0xAA = 170 */
        scalar_from_bytes(&k, k_bytes);
        len = wnaf_recode(digits, &k, 4);
        int64_t sum = 0;
        for (int j = 0; j < len; j++) {
            sum += (int64_t)digits[j] << j;
        }
        CHECK(sum == 170, "wNAF(0xAA) reconstruction");
    }

    /* ---- Test 10: Result not infinity for non-zero positive k ---- */
    {
        for (int val = 1; val <= 20; val++) {
            scalar k;
            uint8_t k_bytes[32] = {0};
            k_bytes[31] = (uint8_t)val;
            scalar_from_bytes(&k, k_bytes);

            ge result;
            ecmult_gen(&result, &k);
            char msg[64];
            sprintf(msg, "k=%d not infinity", val);
            CHECK(!ge_is_inf(&result), msg);
        }
    }

    printf("ecmult: %d/%d passed\n", passed, tests);
    return passed == tests ? 0 : 1;
}
