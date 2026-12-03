#include "field.h"
#include <stdio.h>
#include <string.h>

static int tests = 0, passed = 0;

#define CHECK(cond, msg) do { \
    tests++; \
    if (!(cond)) { printf("FAIL: %s\n", msg); } else { passed++; } \
} while(0)

int main(void) {
    fe a, b, c, d;

    /* fe_add, fe_sub round-trip */
    fe_from_u64(&a, 5);
    fe_from_u64(&b, 3);
    fe_add(&c, &a, &b);
    fe_sub(&d, &c, &b);
    fe_normalize(&d);
    CHECK(fe_equal(&d, &a), "add/sub round-trip");

    /* fe_neg: a + (-a) = 0 */
    fe_neg(&b, &a);
    fe_add(&c, &a, &b);
    fe_normalize(&c);
    CHECK(fe_is_zero(&c), "neg + add = 0");

    /* fe_mul: 3 * 5 = 15 */
    fe_from_u64(&a, 3);
    fe_from_u64(&b, 5);
    fe_mul(&c, &a, &b);
    fe_from_u64(&d, 15);
    CHECK(fe_equal(&c, &d), "3 * 5 = 15");

    /* fe_sqr: 7^2 = 49 */
    fe_from_u64(&a, 7);
    fe_sqr(&c, &a);
    fe_from_u64(&d, 49);
    CHECK(fe_equal(&c, &d), "7^2 = 49");

    /* fe_inv: a * a^(-1) = 1 */
    fe_from_u64(&a, 42);
    fe_inv(&b, &a);
    fe_mul(&c, &a, &b);
    fe_normalize(&c);
    CHECK(fe_is_one(&c), "a * inv(a) = 1");

    /* fe_inv of zero is zero */
    fe_set_zero(&a);
    fe_inv(&b, &a);
    CHECK(fe_is_zero(&b), "inv(0) = 0");

    /* fe_batch_inv: (a,b,c) all invert correctly */
    fe vals[3], invs[3];
    fe_from_u64(&vals[0], 2);
    fe_from_u64(&vals[1], 3);
    fe_from_u64(&vals[2], 5);
    fe_batch_inv(invs, vals, 3);
    for (int i = 0; i < 3; i++) {
        fe_mul(&c, &vals[i], &invs[i]);
        fe_normalize(&c);
        CHECK(fe_is_one(&c), "batch_inv element is correct");
    }

    /* serialization round-trip */
    uint8_t buf[32];
    fe_from_u64(&a, 0xDEADBEEFCAFEBABEULL);
    fe_to_bytes(buf, &a);
    fe_from_bytes(&b, buf);
    CHECK(fe_equal(&a, &b), "serialization round-trip");

    /* big number mul: (p-1) * (p-1) mod p = 1 */
    fe_sub(&a, &fe_p, &fe_one);
    fe_mul(&b, &a, &a);
    fe_normalize(&b);
    CHECK(fe_is_one(&b), "(p-1)^2 mod p = 1");

    /* normalize check */
    fe_add(&a, &fe_p, &fe_one);
    fe_normalize(&a);
    CHECK(fe_is_one(&a), "p + 1 normalized = 1");

    printf("field: %d/%d passed\n", passed, tests);
    return passed == tests ? 0 : 1;
}
