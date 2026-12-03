#include "walker.h"
#include "ecmult.h"
#include "field.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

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

static int pubkey_equal(const uint8_t a[33], const uint8_t b[33]) {
    return memcmp(a, b, 33) == 0;
}

/* Generate a compressed pubkey for a single scalar using ecmult_gen. */
static void ref_pubkey(uint8_t out[33], const scalar *k) {
    ge pt;
    ge_affine aff;
    ecmult_gen(&pt, k);
    ge_to_affine(&aff, &pt);
    ge_serialize_compressed(out, &aff);
}

int main(void) {
    /* ---- Test 1: walk from k=1, 5 points vs individual ecmult_gen ---- */
    {
        scalar start;
        uint8_t bytes[32] = {0};
        bytes[31] = 1;
        scalar_from_bytes(&start, bytes);

        uint8_t walk_out[5 * 33];
        walker_gen_keys(walk_out, &start, 5);

        for (int i = 0; i < 5; i++) {
            scalar k;
            memset(bytes, 0, 32);
            bytes[31] = (uint8_t)(1 + i);
            scalar_from_bytes(&k, bytes);

            uint8_t ref[33];
            ref_pubkey(ref, &k);

            char msg[64];
            sprintf(msg, "walk k=%d matches reference", 1 + i);
            CHECK(pubkey_equal(walk_out + i * 33, ref), msg);
        }
    }

    /* ---- Test 2: walk from k=N-3, 5 points (tests wrap-around) ---- */
    {
        /* N-3 in bytes = FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD036413E */
        uint8_t n_minus_3[32];
        hex_to_bytes(n_minus_3,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD036413E", 32);
        scalar start;
        scalar_from_bytes(&start, n_minus_3);

        uint8_t walk_out[5 * 33];
        walker_gen_keys(walk_out, &start, 5);

        for (int i = 0; i < 5; i++) {
            /* k = N-3 + i, wrapping past N */
            scalar k;
            uint8_t k_bytes[32];
            hex_to_bytes(k_bytes,
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD036413E", 32);
            /* Add i to the scalar (big-endian) */
            int carry = i;
            for (int b = 31; b >= 0 && carry; b--) {
                int v = k_bytes[b] + carry;
                k_bytes[b] = v & 0xFF;
                carry = v >> 8;
            }
            scalar_from_bytes(&k, k_bytes);

            uint8_t ref[33];
            ref_pubkey(ref, &k);

            char msg[64];
            sprintf(msg, "walk N-3+%d matches reference", i);
            CHECK(pubkey_equal(walk_out + i * 33, ref), msg);
        }
    }

    /* ---- Test 3: walk from k=0, 1 point (infinity) ---- */
    {
        scalar start;
        scalar_set_zero(&start);

        uint8_t walk_out[33];
        walker_gen_keys(walk_out, &start, 1);

        uint8_t ref[33];
        ref_pubkey(ref, &start);

        CHECK(pubkey_equal(walk_out, ref), "walk k=0");
    }

    /* ---- Test 4: curve equation for walked points ---- */
    {
        scalar start;
        uint8_t bytes[32] = {0};
        bytes[31] = 0x42;
        scalar_from_bytes(&start, bytes);

        /* Use walker_walk to get Jacobian points directly */
        ge points[10];
        walker_walk(points, &start, 10);

        for (int i = 0; i < 10; i++) {
            ge_affine aff;
            fe y2, x3;
            ge_to_affine(&aff, &points[i]);

            fe_sqr(&y2, &aff.y);
            fe_sqr(&x3, &aff.x);
            fe_mul(&x3, &x3, &aff.x);
            fe_add(&x3, &x3, &fe_curve_b);
            fe_normalize(&y2);
            fe_normalize(&x3);

            char msg[64];
            sprintf(msg, "walked point %d on curve", i);
            CHECK(fe_equal(&y2, &x3), msg);
        }
    }

    /* ---- Test 5: large count exceeding chunk size ---- */
    {
        scalar start;
        uint8_t bytes[32] = {0};
        bytes[31] = 7;
        scalar_from_bytes(&start, bytes);

        int n = 5000;
        uint8_t *walk_out = (uint8_t *)malloc(n * 33);
        walker_gen_keys(walk_out, &start, n);

        /* Spot-check first, middle, last */
        for (int i = 0; i < n; i += n / 4) {
            scalar k;
            uint8_t k_bytes[32] = {0};
            uint64_t val = 7 + i;
            k_bytes[31] = (uint8_t)(val & 0xFF);
            k_bytes[30] = (uint8_t)((val >> 8) & 0xFF);
            k_bytes[29] = (uint8_t)((val >> 16) & 0xFF);
            k_bytes[28] = (uint8_t)((val >> 24) & 0xFF);
            scalar_from_bytes(&k, k_bytes);

            uint8_t ref[33];
            ref_pubkey(ref, &k);

            char msg[64];
            sprintf(msg, "chunked walk[%d] matches reference", i);
            CHECK(pubkey_equal(walk_out + i * 33, ref), msg);
        }

        free(walk_out);
    }

    /* ---- Test 6: large count exceeding chunk size with full verification ---- */
    {
        scalar start;
        uint8_t bytes[32] = {0};
        bytes[31] = 3;
        scalar_from_bytes(&start, bytes);

        int n = 50000;
        uint8_t *walk_out = (uint8_t *)malloc((size_t)n * 33);
        walker_gen_keys(walk_out, &start, n);

        int ok = 1;
        int first_bad = -1;
        for (int i = 0; i < n; i++) {
            scalar k;
            uint8_t k_bytes[32] = {0};
            uint64_t val = 3 + i;
            k_bytes[31] = (uint8_t)(val & 0xFF);
            k_bytes[30] = (uint8_t)((val >> 8) & 0xFF);
            k_bytes[29] = (uint8_t)((val >> 16) & 0xFF);
            k_bytes[28] = (uint8_t)((val >> 24) & 0xFF);
            scalar_from_bytes(&k, k_bytes);

            uint8_t ref[33];
            ref_pubkey(ref, &k);

            if (!pubkey_equal(walk_out + i * 33, ref)) {
                ok = 0;
                first_bad = i;
                break;
            }
        }
        {
            char msg[64];
            sprintf(msg, "chunked walk[%d..%d] all match reference", 0, n - 1);
            CHECK(ok, msg);
            if (!ok) {
                char detail[64];
                sprintf(detail, "  first mismatch at i=%d", first_bad);
                printf("%s\n", detail);
            }
        }

        free(walk_out);
    }

    /* ---- Test 7: zero count is a no-op ---- */
    {
        scalar start;
        uint8_t bytes[32] = {0};
        bytes[31] = 1;
        scalar_from_bytes(&start, bytes);

        walker_gen_keys(NULL, &start, 0);
        CHECK(1, "zero count no-op");
    }

    /* ---- Test 8: scalar_add_int ---- */
    {
        scalar a, b;
        uint8_t bytes[32] = {0};
        bytes[31] = 5;
        scalar_from_bytes(&a, bytes);
        scalar_add_int(&b, &a, 3);
        uint8_t ref[32] = {0};
        ref[31] = 8;
        scalar expected;
        scalar_from_bytes(&expected, ref);
        char msg[64];
        int ok = 1;
        for (int i = 0; i < 4; i++) ok = ok && (b.n[i] == expected.n[i]);
        sprintf(msg, "scalar_add_int 5+3=8");
        CHECK(ok, msg);
    }

    /* ---- Test 9: MT walk matches single-threaded ---- */
    {
        scalar start;
        uint8_t bytes[32] = {0};
        bytes[30] = 0x01;
        bytes[31] = 0x23;
        scalar_from_bytes(&start, bytes);

        int n = 500;
        uint8_t ref[500 * 33];
        walker_gen_keys(ref, &start, n);

        uint8_t mt_out[500 * 33];
        walker_gen_keys_mt(mt_out, &start, n, 4);

        int ok = 1;
        for (int i = 0; i < n * 33; i++) ok = ok && (mt_out[i] == ref[i]);
        CHECK(ok, "MT walk 4-thread matches ST");
    }

    /* ---- Test 10: MT walk with 2 threads ---- */
    {
        scalar start;
        uint8_t bytes[32] = {0};
        bytes[31] = 0x42;
        scalar_from_bytes(&start, bytes);

        int n = 2000;
        uint8_t ref[2000 * 33];
        walker_gen_keys(ref, &start, n);

        uint8_t mt_out[2000 * 33];
        walker_gen_keys_mt(mt_out, &start, n, 2);

        int ok = 1;
        for (int i = 0; i < n * 33; i++) ok = ok && (mt_out[i] == ref[i]);
        CHECK(ok, "MT walk 2-thread matches ST");
    }

    /* ---- Test 11: MT walk with num_threads=1 falls back to ST ---- */
    {
        scalar start;
        uint8_t bytes[32] = {0};
        bytes[31] = 0x99;
        scalar_from_bytes(&start, bytes);

        int n = 100;
        uint8_t ref[100 * 33];
        walker_gen_keys(ref, &start, n);

        uint8_t mt_out[100 * 33];
        walker_gen_keys_mt(mt_out, &start, n, 1);

        int ok = 1;
        for (int i = 0; i < n * 33; i++) ok = ok && (mt_out[i] == ref[i]);
        CHECK(ok, "MT walk 1-thread matches ST");
    }

    /* ---- Test 12: MT wrap-around across N ---- */
    {
        uint8_t n_minus_7[32];
        hex_to_bytes(n_minus_7,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD036413A", 32);
        scalar start;
        scalar_from_bytes(&start, n_minus_7);

        int n = 10;
        uint8_t ref[10 * 33];
        walker_gen_keys(ref, &start, n);

        uint8_t mt_out[10 * 33];
        walker_gen_keys_mt(mt_out, &start, n, 3);

        int ok = 1;
        for (int i = 0; i < n * 33; i++) ok = ok && (mt_out[i] == ref[i]);
        CHECK(ok, "MT walk wrap-around matches ST");
    }

    printf("walker: %d/%d passed\n", passed, tests);
    return passed == tests ? 0 : 1;
}
