#include "walker.h"
#include "scalar.h"
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>

static double now_sec(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec + tv.tv_usec / 1000000.0;
}

int main(int argc, char **argv) {
    int count = 100000;
    int threads = 4;
    if (argc > 1) count = atoi(argv[1]);
    if (argc > 2) threads = atoi(argv[2]);

    scalar start;
    uint8_t bytes[32] = {0};
    bytes[31] = 1;
    scalar_from_bytes(&start, bytes);

    uint8_t *out = (uint8_t *)malloc(count * 33);

    walker_gen_keys_mt(out, &start, 1000, threads);
    double t0 = now_sec();
    walker_gen_keys_mt(out, &start, count, threads);
    double t1 = now_sec();

    double elapsed = t1 - t0;
    double rate = count / elapsed;

    printf("count=%d threads=%d elapsed=%.4fs rate=%.0f keys/s\n",
           count, threads, elapsed, rate);

    free(out);
    return 0;
}
