#include "bindings.h"
#include "walker.h"
#include "scalar.h"

void fastk1_generate(uint8_t *out, const uint8_t start_32bytes[32], int count) {
    scalar start;
    scalar_from_bytes(&start, start_32bytes);
    walker_gen_keys(out, &start, count);
}

void fastk1_generate_mt(uint8_t *out, const uint8_t start_32bytes[32], int count, int num_threads) {
    scalar start;
    scalar_from_bytes(&start, start_32bytes);
    walker_gen_keys_mt(out, &start, count, num_threads);
}

void fastk1_generate_ex(uint8_t *out, const uint8_t start_32bytes[32], int count, int compressed) {
    scalar start;
    scalar_from_bytes(&start, start_32bytes);
    walker_gen_keys_ex(out, &start, count, compressed);
}

void fastk1_generate_mt_ex(uint8_t *out, const uint8_t start_32bytes[32], int count, int num_threads, int compressed) {
    scalar start;
    scalar_from_bytes(&start, start_32bytes);
    walker_gen_keys_mt_ex(out, &start, count, num_threads, compressed);
}
