#include "keccak.h"
#include <string.h>

#define KECCAK_ROUNDS 24

static const uint64_t RC[KECCAK_ROUNDS] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL,
    0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008AULL,
    0x0000000000000088ULL, 0x8000000000008009ULL, 0x800000000000000AULL,
    0x800000000000808BULL, 0x800000000000808BULL, 0x8000000000000009ULL,
    0x8000000000000083ULL, 0x8000000000008003ULL, 0x8000000000008002ULL,
    0x8000000000000080ULL, 0x000000000000800AULL, 0x800000008000000AULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL,
};

#define ROTL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

static void keccak_f1600(uint64_t st[25]) {
    for (int r = 0; r < KECCAK_ROUNDS; r++) {
        /* Theta */
        uint64_t C[5], D[5];
        for (int i = 0; i < 5; i++)
            C[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++)
            D[i] = ROTL64(C[(i + 1) % 5], 1) ^ C[(i + 4) % 5];
        for (int i = 0; i < 25; i++)
            st[i] ^= D[i % 5];

        /* Rho + Pi */
        uint64_t tmp = st[1];
        uint64_t cur = st[1];
        int x = 1, y = 0;
        static const int R[25] = {
            0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
            25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14
        };
        for (int i = 0; i < 24; i++) {
            int nx = y, ny = (2 * x + 3 * y) % 5;
            tmp = st[nx + ny * 5];
            st[nx + ny * 5] = ROTL64(cur, R[i]);
            cur = tmp;
            x = nx; y = ny;
        }

        /* Chi */
        for (int y = 0; y < 5; y++) {
            int b = y * 5;
            uint64_t t0 = st[b], t1 = st[b + 1], t2 = st[b + 2];
            uint64_t t3 = st[b + 3], t4 = st[b + 4];
            st[b]     = t0 ^ ((~t1) & t2);
            st[b + 1] = t1 ^ ((~t2) & t3);
            st[b + 2] = t2 ^ ((~t3) & t4);
            st[b + 3] = t3 ^ ((~t4) & t0);
            st[b + 4] = t4 ^ ((~t0) & t1);
        }

        /* Iota */
        st[0] ^= RC[r];
    }
}

void keccak256(uint8_t out[32], const uint8_t *data, int len) {
    uint64_t st[25] = {0};

    /* Absorb */
    int rate = 136;
    int remaining = len;
    const uint8_t *p = data;
    while (remaining >= rate) {
        for (int i = 0; i < rate / 8; i++)
            st[i] ^= (uint64_t)p[8*i] | ((uint64_t)p[8*i+1] << 8)
                   | ((uint64_t)p[8*i+2] << 16) | ((uint64_t)p[8*i+3] << 24)
                   | ((uint64_t)p[8*i+4] << 32) | ((uint64_t)p[8*i+5] << 40)
                   | ((uint64_t)p[8*i+6] << 48) | ((uint64_t)p[8*i+7] << 56);
        keccak_f1600(st);
        p += rate;
        remaining -= rate;
    }

    /* Absorb last block + padding (0x01 ... 0x80 for keccak) */
    uint8_t block[136] = {0};
    memcpy(block, p, remaining);
    block[remaining] = 0x01;
    block[rate - 1] |= 0x80;

    for (int i = 0; i < rate / 8; i++)
        st[i] ^= (uint64_t)block[8*i] | ((uint64_t)block[8*i+1] << 8)
               | ((uint64_t)block[8*i+2] << 16) | ((uint64_t)block[8*i+3] << 24)
               | ((uint64_t)block[8*i+4] << 32) | ((uint64_t)block[8*i+5] << 40)
               | ((uint64_t)block[8*i+6] << 48) | ((uint64_t)block[8*i+7] << 56);
    keccak_f1600(st);

    /* Squeeze (32 bytes = 4 uint64_t) */
    for (int i = 0; i < 4; i++) {
        out[8*i]     = (uint8_t)(st[i]);
        out[8*i + 1] = (uint8_t)(st[i] >> 8);
        out[8*i + 2] = (uint8_t)(st[i] >> 16);
        out[8*i + 3] = (uint8_t)(st[i] >> 24);
        out[8*i + 4] = (uint8_t)(st[i] >> 32);
        out[8*i + 5] = (uint8_t)(st[i] >> 40);
        out[8*i + 6] = (uint8_t)(st[i] >> 48);
        out[8*i + 7] = (uint8_t)(st[i] >> 56);
    }
}
