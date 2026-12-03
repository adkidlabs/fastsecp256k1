#include "scalar.h"

const scalar scalar_zero = {{0, 0, 0, 0}};
const scalar scalar_n = {{0xBFD25E8CD0364141ULL, 0xBAAEDCE6AF48A03BULL,
                           0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL}};

void scalar_set_zero(scalar *r) {
    r->n[0] = 0; r->n[1] = 0; r->n[2] = 0; r->n[3] = 0;
}

void scalar_from_bytes(scalar *r, const uint8_t in[32]) {
    r->n[3] = (uint64_t)in[0] << 56 | (uint64_t)in[1] << 48
            | (uint64_t)in[2] << 40 | (uint64_t)in[3] << 32
            | (uint64_t)in[4] << 24 | (uint64_t)in[5] << 16
            | (uint64_t)in[6] <<  8 | (uint64_t)in[7];
    r->n[2] = (uint64_t)in[8] << 56 | (uint64_t)in[9] << 48
            | (uint64_t)in[10] << 40 | (uint64_t)in[11] << 32
            | (uint64_t)in[12] << 24 | (uint64_t)in[13] << 16
            | (uint64_t)in[14] <<  8 | (uint64_t)in[15];
    r->n[1] = (uint64_t)in[16] << 56 | (uint64_t)in[17] << 48
            | (uint64_t)in[18] << 40 | (uint64_t)in[19] << 32
            | (uint64_t)in[20] << 24 | (uint64_t)in[21] << 16
            | (uint64_t)in[22] <<  8 | (uint64_t)in[23];
    r->n[0] = (uint64_t)in[24] << 56 | (uint64_t)in[25] << 48
            | (uint64_t)in[26] << 40 | (uint64_t)in[27] << 32
            | (uint64_t)in[28] << 24 | (uint64_t)in[29] << 16
            | (uint64_t)in[30] <<  8 | (uint64_t)in[31];
}

void scalar_to_bytes(uint8_t out[32], const scalar *a) {
    out[0]  = (uint8_t)(a->n[3] >> 56);
    out[1]  = (uint8_t)(a->n[3] >> 48);
    out[2]  = (uint8_t)(a->n[3] >> 40);
    out[3]  = (uint8_t)(a->n[3] >> 32);
    out[4]  = (uint8_t)(a->n[3] >> 24);
    out[5]  = (uint8_t)(a->n[3] >> 16);
    out[6]  = (uint8_t)(a->n[3] >>  8);
    out[7]  = (uint8_t)(a->n[3]);
    out[8]  = (uint8_t)(a->n[2] >> 56);
    out[9]  = (uint8_t)(a->n[2] >> 48);
    out[10] = (uint8_t)(a->n[2] >> 40);
    out[11] = (uint8_t)(a->n[2] >> 32);
    out[12] = (uint8_t)(a->n[2] >> 24);
    out[13] = (uint8_t)(a->n[2] >> 16);
    out[14] = (uint8_t)(a->n[2] >>  8);
    out[15] = (uint8_t)(a->n[2]);
    out[16] = (uint8_t)(a->n[1] >> 56);
    out[17] = (uint8_t)(a->n[1] >> 48);
    out[18] = (uint8_t)(a->n[1] >> 40);
    out[19] = (uint8_t)(a->n[1] >> 32);
    out[20] = (uint8_t)(a->n[1] >> 24);
    out[21] = (uint8_t)(a->n[1] >> 16);
    out[22] = (uint8_t)(a->n[1] >>  8);
    out[23] = (uint8_t)(a->n[1]);
    out[24] = (uint8_t)(a->n[0] >> 56);
    out[25] = (uint8_t)(a->n[0] >> 48);
    out[26] = (uint8_t)(a->n[0] >> 40);
    out[27] = (uint8_t)(a->n[0] >> 32);
    out[28] = (uint8_t)(a->n[0] >> 24);
    out[29] = (uint8_t)(a->n[0] >> 16);
    out[30] = (uint8_t)(a->n[0] >>  8);
    out[31] = (uint8_t)(a->n[0]);
}

int scalar_is_zero(const scalar *a) {
    return (a->n[0] | a->n[1] | a->n[2] | a->n[3]) == 0;
}

int scalar_is_one(const scalar *a) {
    return a->n[0] == 1 && a->n[1] == 0 && a->n[2] == 0 && a->n[3] == 0;
}

void scalar_add_int(scalar *r, const scalar *a, int v) {
    uint64_t carry = (uint64_t)v;
    r->n[0] = a->n[0] + carry;
    carry = (r->n[0] < carry) ? 1 : 0;
    uint64_t prev;
    prev = a->n[1]; r->n[1] = prev + carry; carry = (r->n[1] < prev) ? 1 : 0;
    prev = a->n[2]; r->n[2] = prev + carry; carry = (r->n[2] < prev) ? 1 : 0;
    prev = a->n[3]; r->n[3] = prev + carry; carry = (r->n[3] < prev) ? 1 : 0;
    if (carry) goto sub_n;
    if (r->n[3] < scalar_n.n[3]) return;
    if (r->n[3] > scalar_n.n[3]) goto sub_n;
    if (r->n[2] < scalar_n.n[2]) return;
    if (r->n[2] > scalar_n.n[2]) goto sub_n;
    if (r->n[1] < scalar_n.n[1]) return;
    if (r->n[1] > scalar_n.n[1]) goto sub_n;
    if (r->n[0] < scalar_n.n[0]) return;
sub_n:
    prev = r->n[0]; r->n[0] -= scalar_n.n[0]; carry = (r->n[0] > prev) ? 1 : 0;
    prev = r->n[1]; r->n[1] -= scalar_n.n[1] + carry; carry = (r->n[1] > prev) ? 1 : 0;
    prev = r->n[2]; r->n[2] -= scalar_n.n[2] + carry; carry = (r->n[2] > prev) ? 1 : 0;
    prev = r->n[3]; r->n[3] -= scalar_n.n[3] + carry;
}

int wnaf_recode(int8_t *out, const scalar *k, int w) {
    uint64_t buf[4] = {k->n[0], k->n[1], k->n[2], k->n[3]};
    int i = 0;
    uint64_t mask = (1ULL << w) - 1;
    uint64_t half = 1ULL << (w - 1);

    while (buf[0] | buf[1] | buf[2] | buf[3]) {
        if (buf[0] & 1) {
            int8_t d = (int8_t)(buf[0] & mask);
            if (d >= (int8_t)half) d -= (1 << w);

            out[i] = d;

            if (d > 0) {
                uint64_t d64 = (uint64_t)d;
                uint64_t old = buf[0];
                buf[0] -= d64;
                if (buf[0] > old) {
                    old = buf[1];
                    buf[1]--;
                    if (buf[1] > old) {
                        old = buf[2];
                        buf[2]--;
                        if (buf[2] > old) buf[3]--;
                    }
                }
            } else if (d < 0) {
                uint64_t d64 = (uint64_t)(-d);
                uint64_t old = buf[0];
                buf[0] += d64;
                if (buf[0] < old) {
                    old = buf[1];
                    buf[1]++;
                    if (buf[1] < old) {
                        old = buf[2];
                        buf[2]++;
                        if (buf[2] < old) buf[3]++;
                    }
                }
            }
        } else {
            out[i] = 0;
        }

        buf[0] = (buf[0] >> 1) | (buf[1] << 63);
        buf[1] = (buf[1] >> 1) | (buf[2] << 63);
        buf[2] = (buf[2] >> 1) | (buf[3] << 63);
        buf[3] = buf[3] >> 1;
        i++;
    }
    return i;
}
