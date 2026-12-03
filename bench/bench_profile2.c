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
    int n = 100000;
    scalar start;
    uint8_t bytes[32] = {0};
    bytes[31] = 1;
    scalar_from_bytes(&start, bytes);

    ge *p = (ge *)malloc(n * sizeof(ge));

    /* walk */
    double t0 = now_sec();
    walker_walk(p, &start, n);
    double t1 = now_sec();
    printf("walk %d: %.4f s  (%.0f keys/s)\n", n, t1 - t0, n / (t1 - t0));

    /* batch affine in chunks of 4096 */
    ge_affine *a = (ge_affine *)malloc(4096 * sizeof(ge_affine));
    t0 = now_sec();
    for (int i = 0; i < n; i += 4096) {
        int todo = n - i;
        if (todo > 4096) todo = 4096;
        ge_batch_to_affine(a, p + i, todo);
    }
    t1 = now_sec();
    printf("batch_affine %d (chunked): %.4f s\n", n, t1 - t0);
    free(a);

    /* serialize */
    uint8_t *out = (uint8_t *)malloc(n * 33);
    /* Re-do batch to get fresh affine data */
    a = (ge_affine *)malloc(4096 * sizeof(ge_affine));
    for (int i = 0; i < n; i += 4096) {
        int todo = n - i;
        if (todo > 4096) todo = 4096;
        ge_batch_to_affine(a, p + i, todo);
        t0 = now_sec();
        for (int j = 0; j < todo; j++)
            ge_serialize_compressed(out + (i + j) * 33, &a[j]);
        t1 = now_sec();
    }
    printf("serialize %d (chunked): %.4f s\n", n, t1 - t0);

    /* full pipeline */
    t0 = now_sec();
    walker_gen_keys(out, &start, n);
    t1 = now_sec();
    printf("full %d: %.4f s  (%.0f keys/s)\n", n, t1 - t0, n / (t1 - t0));

    free(p); free(a); free(out);
    return 0;
}
