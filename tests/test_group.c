#include "group.h"
#include <stdio.h>
#include <string.h>

static int tests = 0, passed = 0;

#define CHECK(cond, msg) do { \
    tests++; \
    if (!(cond)) { printf("FAIL: %s\n", msg); } else { passed++; } \
} while(0)

static int fe_bytes_equal(const uint8_t *a, const uint8_t *b, int len) {
    return memcmp(a, b, len) == 0;
}

int main(void) {
    /* ---------------------------------------------------------------- */
    /*  Test 1: Generator G identity                                    */
    /* ---------------------------------------------------------------- */
    {
        ge p;
        ge_affine pa;
        ge_from_affine(&p, &ge_g);
        ge_to_affine(&pa, &p);
        CHECK(fe_equal(&pa.x, &ge_g.x) && fe_equal(&pa.y, &ge_g.y), "G from/to affine matches G");
    }

    /* ---------------------------------------------------------------- */
    /*  Test 2: 2*G via ge_double                                       */
    /* ---------------------------------------------------------------- */
    {
        ge g, g2;
        ge_affine g2_affine;
        ge_from_affine(&g, &ge_g);
        ge_double(&g2, &g);
        ge_to_affine(&g2_affine, &g2);

        /* Known x-coordinate of 2*G (compressed: 02C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5) */
        uint8_t expected_x[32] = {
            0xC6, 0x04, 0x7F, 0x94, 0x41, 0xED, 0x7D, 0x6D,
            0x30, 0x45, 0x40, 0x6E, 0x95, 0xC0, 0x7C, 0xD8,
            0x5C, 0x77, 0x8E, 0x4B, 0x8C, 0xEF, 0x3C, 0xA7,
            0xAB, 0xAC, 0x09, 0xB9, 0x5C, 0x70, 0x9E, 0xE5
        };
        uint8_t x_bytes[32], y_bytes[32];
        fe_to_bytes(x_bytes, &g2_affine.x);
        fe_to_bytes(y_bytes, &g2_affine.y);

        CHECK(fe_bytes_equal(x_bytes, expected_x, 32), "2*G x-coordinate matches known value");

        /* Verify point is on curve: y^2 = x^3 + 7 mod p */
        fe y2, x3;
        fe_sqr(&y2, &g2_affine.y);
        fe_sqr(&x3, &g2_affine.x);
        fe_mul(&x3, &x3, &g2_affine.x);
        fe_add(&x3, &x3, &fe_curve_b);
        fe_normalize(&y2);
        fe_normalize(&x3);
        CHECK(fe_equal(&y2, &x3), "2*G satisfies curve equation");
    }

    /* ---------------------------------------------------------------- */
    /*  Test 3: Mixed add: G + G = 2*G                                  */
    /* ---------------------------------------------------------------- */
    {
        ge g, sum;
        ge_affine sum_affine, g2_double_affine;
        ge_from_affine(&g, &ge_g);
        ge_mixed_add(&sum, &g, &ge_g);
        ge_to_affine(&sum_affine, &sum);

        ge_double(&g, &g);
        ge_to_affine(&g2_double_affine, &g);
        CHECK(fe_equal(&sum_affine.x, &g2_double_affine.x)
           && fe_equal(&sum_affine.y, &g2_double_affine.y), "G + G = 2*G");
    }

    /* ---------------------------------------------------------------- */
    /*  Test 4: Full Jacobian add matches mixed add                      */
    /* ---------------------------------------------------------------- */
    {
        ge a, b, sum_full, sum_mixed;
        ge_affine aff_full, aff_mixed;
        ge_from_affine(&a, &ge_g);
        ge_from_affine(&b, &ge_g);
        ge_add(&sum_full, &a, &b);
        ge_from_affine(&a, &ge_g);
        ge_mixed_add(&sum_mixed, &a, &ge_g);

        ge_to_affine(&aff_full, &sum_full);
        ge_to_affine(&aff_mixed, &sum_mixed);
        CHECK(fe_equal(&aff_full.x, &aff_mixed.x) && fe_equal(&aff_full.y, &aff_mixed.y), "full add == mixed add for G+G");
    }

    /* ---------------------------------------------------------------- */
    /*  Test 5: Batch affine conversion matches individual               */
    /* ---------------------------------------------------------------- */
    {
        ge points[4];
        ge_affine indiv[4], batched[4];
        ge_from_affine(&points[0], &ge_g);
        ge_double(&points[1], &points[0]);
        ge_double(&points[2], &points[1]);
        ge_double(&points[3], &points[2]);

        for (int i = 0; i < 4; i++) {
            ge_to_affine(&indiv[i], &points[i]);
        }
        ge_batch_to_affine(batched, points, 4);

        for (int i = 0; i < 4; i++) {
            CHECK(fe_equal(&indiv[i].x, &batched[i].x)
               && fe_equal(&indiv[i].y, &batched[i].y), "batch affine matches individual");
        }
    }

    /* ---------------------------------------------------------------- */
    /*  Test 6: Serialization                                           */
    /* ---------------------------------------------------------------- */
    {
        ge_affine aff;
        ge g;
        uint8_t compressed[33], uncompressed[65];
        ge_from_affine(&g, &ge_g);
        ge_to_affine(&aff, &g);

        ge_serialize_compressed(compressed, &aff);
        ge_serialize_uncompressed(uncompressed, &aff);

        CHECK(compressed[0] == 0x02 || compressed[0] == 0x03, "compressed prefix is 02 or 03");
        CHECK(uncompressed[0] == 0x04, "uncompressed prefix is 04");

        /* G is even y, so prefix should be 02 */
        CHECK(compressed[0] == 0x02, "G compressed prefix is 02");

        uint8_t expected_g_compressed[33] = {
            0x02,
            0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC,
            0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B, 0x07,
            0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9,
            0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17, 0x98
        };
        CHECK(fe_bytes_equal(compressed, expected_g_compressed, 33), "G compressed serialization matches expected");
    }

    /* ---------------------------------------------------------------- */
    /*  Test 7: Negation: P + (-P) = infinity                           */
    /* ---------------------------------------------------------------- */
    {
        ge a, neg_a, sum;
        ge_from_affine(&a, &ge_g);
        ge_neg(&neg_a, &a);
        ge_add(&sum, &a, &neg_a);
        CHECK(ge_is_inf(&sum), "P + (-P) = infinity");
    }

    /* ---------------------------------------------------------------- */
    /*  Test 8: ge_mixed_add handles doubling case                       */
    /* ---------------------------------------------------------------- */
    {
        ge g, result;
        ge_affine result_affine, expected_affine;
        ge_from_affine(&g, &ge_g);
        ge_mixed_add(&result, &g, &ge_g);
        ge_to_affine(&result_affine, &result);

        ge_from_affine(&g, &ge_g);
        ge_double(&g, &g);
        ge_to_affine(&expected_affine, &g);
        CHECK(fe_equal(&result_affine.x, &expected_affine.x), "mixed_add doubles correctly when inputs equal");
    }

    printf("group: %d/%d passed\n", passed, tests);
    return passed == tests ? 0 : 1;
}
