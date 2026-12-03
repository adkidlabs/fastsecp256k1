#include "walker.h"
#include "scalar.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <sys/time.h>

static double now_sec(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec + tv.tv_usec / 1000000.0;
}

int main(int argc, char **argv) {
    int count = 100000;
    if (argc > 1) count = atoi(argv[1]);

    scalar start;
    uint8_t bytes[32] = {0};
    bytes[31] = 1;
    scalar_from_bytes(&start, bytes);

    uint8_t *out = (uint8_t *)malloc(count * 33);

    /* Warm-up run */
    walker_gen_keys(out, &start, 1000);

    double t0 = now_sec();
    walker_gen_keys(out, &start, count);
    double t1 = now_sec();

    double elapsed = t1 - t0;
    double rate = count / elapsed;

    /* Verify first and last key prefix */
    printf("count   : %d\n", count);
    printf("elapsed : %.4f s\n", elapsed);
    printf("rate    : %.0f keys/s\n", rate);
    printf("first   : %02x%02x...\n", out[0], out[1]);
    printf("last    : %02x%02x...\n", out[(count - 1) * 33], out[(count - 1) * 33 + 1]);

    free(out);
    return 0;
}
