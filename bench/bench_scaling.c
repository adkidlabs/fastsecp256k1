#include "walker.h"
#include "address.h"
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
    int count = 500000;
    if (argc > 1) count = atoi(argv[1]);

    scalar start;
    uint8_t bytes[32] = {0};
    bytes[31] = 1;
    scalar_from_bytes(&start, bytes);

    printf("=== Thread scaling benchmark (n=%d) ===\n", count);

    int max_threads[] = {1, 2, 4, 6, 8};
    int n_modes = sizeof(max_threads) / sizeof(max_threads[0]);

    /* Key generation scaling */
    printf("\n--- Key generation (compressed) ---\n");
    double st_rate = 0;
    for (int m = 0; m < n_modes; m++) {
        int t = max_threads[m];
        uint8_t *out = (uint8_t *)malloc(count * 33);
        walker_gen_keys_mt(out, &start, 1000, t);
        double t0 = now_sec();
        walker_gen_keys_mt(out, &start, count, t);
        double t1 = now_sec();
        double rate = count / (t1 - t0);
        if (m == 0) st_rate = rate;
        printf("  %2d thread%s: %.0f keys/s  (%.1fx)\n", t, t == 1 ? " " : "s", rate, rate / st_rate);
        free(out);
    }

    /* Address generation scaling */
    printf("\n--- Address generation (P2PKH compressed) ---\n");
    uint8_t start_bytes[32] = {0};
    start_bytes[31] = 1;
    for (int m = 0; m < n_modes; m++) {
        int t = max_threads[m];
        char *addrs = (char *)malloc(count * ADDRESS_MAX_STR_LEN);
        fastk1_generate_addresses(addrs, start_bytes, 1000, ADDR_P2PKH, t);
        double t0 = now_sec();
        fastk1_generate_addresses(addrs, start_bytes, count, ADDR_P2PKH, t);
        double t1 = now_sec();
        double rate = count / (t1 - t0);
        if (m == 0) st_rate = rate;
        printf("  %2d thread%s: %.0f addrs/s  (%.1fx)\n", t, t == 1 ? " " : "s", rate, rate / st_rate);
        free(addrs);
    }

    return 0;
}
