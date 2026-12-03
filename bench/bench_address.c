#include "address.h"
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

static double bench(const uint8_t *start_bytes, int count, int addr_type, int coin, int threads, int compressed) {
    char *addrs = (char *)malloc(count * ADDRESS_MAX_STR_LEN);
    fastk1_generate_addresses_ex(addrs, start_bytes, 1000, addr_type, coin, 1, compressed);
    double t0 = now_sec();
    fastk1_generate_addresses_ex(addrs, start_bytes, count, addr_type, coin, threads, compressed);
    double t1 = now_sec();
    free(addrs);
    return (count / (t1 - t0));
}

int main(int argc, char **argv) {
    int count = 100000;
    if (argc > 1) count = atoi(argv[1]);

    uint8_t start_bytes[32] = {0};
    start_bytes[31] = 1;

    printf("=== Address generation benchmark (n=%d) ===\n", count);

    /* ST */
    double st = bench(start_bytes, count, ADDR_P2PKH, COIN_BTC, 1, 1);
    printf("P2PKH compressed ST:  %.0f addrs/s\n", st);

    /* MT */
    double mt = bench(start_bytes, count, ADDR_P2PKH, COIN_BTC, 4, 1);
    printf("P2PKH compressed MT4: %.0f addrs/s  (%.1fx)\n", mt, mt / st);

    /* ST uncompressed */
    double stu = bench(start_bytes, count, ADDR_P2PKH, COIN_BTC, 1, 0);
    printf("P2PKH uncompressed ST: %.0f addrs/s\n", stu);

    /* MT uncompressed */
    double mtu = bench(start_bytes, count, ADDR_P2PKH, COIN_BTC, 4, 0);
    printf("P2PKH uncompressed MT4: %.0f addrs/s  (%.1fx)\n", mtu, mtu / stu);

    return 0;
}
