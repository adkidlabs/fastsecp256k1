#include "field.h"
#include "group.h"
#include "scalar.h"
#include "ecmult.h"
#include "walker.h"
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>

static double now_sec(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec + tv.tv_usec / 1000000.0;
}

int main(void) {
    int count = 4096;
    scalar start;
    uint8_t bytes[32] = {0};
    bytes[31] = 1;
    scalar_from_bytes(&start, bytes);

    /* Profile: walker_walk only (no batch conversion, no serialization) */
    ge *points = (ge *)malloc(count * sizeof(ge));
    double t0 = now_sec();
    walker_walk(points, &start, count);
    double t1 = now_sec();
    printf("walker_walk (%d): %.4f s  (%.0f keys/s)\n", count, t1 - t0, count / (t1 - t0));

    /* Profile: batch_to_affine only */
    ge_affine *affine = (ge_affine *)malloc(count * sizeof(ge_affine));
    t0 = now_sec();
    ge_batch_to_affine(affine, points, count);
    t1 = now_sec();
    printf("batch_to_affine: %.4f s\n", t1 - t0);

    /* Profile: serialize only */
    uint8_t *out = (uint8_t *)malloc(count * 33);
    t0 = now_sec();
    for (int i = 0; i < count; i++)
        ge_serialize_compressed(out + i * 33, &affine[i]);
    t1 = now_sec();
    printf("serialize: %.4f s\n", t1 - t0);

    /* Profile: fe_mul (isolated) */
    fe a, b, c;
    fe_from_u64(&a, 0x1234567890ABCDEFULL);
    fe_from_u64(&b, 0xFEDCBA0987654321ULL);
    int N = 200000;
    t0 = now_sec();
    for (int i = 0; i < N; i++) fe_mul(&c, &a, &b);
    t1 = now_sec();
    printf("fe_mul x%d: %.4f s  (%.0f ops/s)\n", N, t1 - t0, N / (t1 - t0));

    t0 = now_sec();
    for (int i = 0; i < N; i++) fe_sqr(&c, &a);
    t1 = now_sec();
    printf("fe_sqr x%d: %.4f s  (%.0f ops/s)\n", N, t1 - t0, N / (t1 - t0));

    free(points);
    free(affine);
    free(out);
    return 0;
}
