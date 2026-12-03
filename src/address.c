#include "address.h"
#include "walker.h"
#include "group.h"
#include "scalar.h"
#include "ecmult.h"
#include "keccak.h"
#include <string.h>
#include <stdlib.h>
#include <pthread.h>
#include "sha256.h"

/* ------------------------------------------------------------------ */
/*  RIPEMD-160 — Bosselaers reference implementation                   */
/*  https://homes.esat.kuleuven.be/~bosselae/ripemd160/ps/AB-9601/     */
/* ------------------------------------------------------------------ */

#define ROL(x,n) (((x)<<(n))|((x)>>(32-(n))))
#define F(x,y,z) ((x)^(y)^(z))
#define G(x,y,z) (((x)&(y))|(~(x)&(z)))
#define H(x,y,z) (((x)|~(y))^(z))
#define I(x,y,z) (((x)&(z))|((y)&~(z)))
#define J(x,y,z) ((x)^((y)|~(z)))

#define FF(a,b,c,d,e,x,s) { a += F(b,c,d) + x; a = ROL(a,s) + e; c = ROL(c,10); }
#define GG(a,b,c,d,e,x,s) { a += G(b,c,d) + x + 0x5a827999U; a = ROL(a,s) + e; c = ROL(c,10); }
#define HH(a,b,c,d,e,x,s) { a += H(b,c,d) + x + 0x6ed9eba1U; a = ROL(a,s) + e; c = ROL(c,10); }
#define II(a,b,c,d,e,x,s) { a += I(b,c,d) + x + 0x8f1bbcdcU; a = ROL(a,s) + e; c = ROL(c,10); }
#define JJ(a,b,c,d,e,x,s) { a += J(b,c,d) + x + 0xa953fd4eU; a = ROL(a,s) + e; c = ROL(c,10); }
#define FFF(a,b,c,d,e,x,s) { a += F(b,c,d) + x; a = ROL(a,s) + e; c = ROL(c,10); }
#define GGG(a,b,c,d,e,x,s) { a += G(b,c,d) + x + 0x7a6d76e9U; a = ROL(a,s) + e; c = ROL(c,10); }
#define HHH(a,b,c,d,e,x,s) { a += H(b,c,d) + x + 0x6d703ef3U; a = ROL(a,s) + e; c = ROL(c,10); }
#define III(a,b,c,d,e,x,s) { a += I(b,c,d) + x + 0x5c4dd124U; a = ROL(a,s) + e; c = ROL(c,10); }
#define JJJ(a,b,c,d,e,x,s) { a += J(b,c,d) + x + 0x50a28be6U; a = ROL(a,s) + e; c = ROL(c,10); }

static inline void ripemd160_compress(uint32_t MDbuf[5], const uint8_t block[64]) {
    uint32_t X[16];
    for (int i = 0; i < 16; i++)
        X[i] = (uint32_t)block[4*i] | ((uint32_t)block[4*i+1] << 8)
             | ((uint32_t)block[4*i+2] << 16) | ((uint32_t)block[4*i+3] << 24);

    uint32_t aa = MDbuf[0], bb = MDbuf[1], cc = MDbuf[2],
             dd = MDbuf[3], ee = MDbuf[4];
    uint32_t aaa = MDbuf[0], bbb = MDbuf[1], ccc = MDbuf[2],
             ddd = MDbuf[3], eee = MDbuf[4];

    /* round 1 */
    FF(aa, bb, cc, dd, ee, X[ 0], 11);
    FF(ee, aa, bb, cc, dd, X[ 1], 14);
    FF(dd, ee, aa, bb, cc, X[ 2], 15);
    FF(cc, dd, ee, aa, bb, X[ 3], 12);
    FF(bb, cc, dd, ee, aa, X[ 4],  5);
    FF(aa, bb, cc, dd, ee, X[ 5],  8);
    FF(ee, aa, bb, cc, dd, X[ 6],  7);
    FF(dd, ee, aa, bb, cc, X[ 7],  9);
    FF(cc, dd, ee, aa, bb, X[ 8], 11);
    FF(bb, cc, dd, ee, aa, X[ 9], 13);
    FF(aa, bb, cc, dd, ee, X[10], 14);
    FF(ee, aa, bb, cc, dd, X[11], 15);
    FF(dd, ee, aa, bb, cc, X[12],  6);
    FF(cc, dd, ee, aa, bb, X[13],  7);
    FF(bb, cc, dd, ee, aa, X[14],  9);
    FF(aa, bb, cc, dd, ee, X[15],  8);

    /* round 2 */
    GG(ee, aa, bb, cc, dd, X[ 7],  7);
    GG(dd, ee, aa, bb, cc, X[ 4],  6);
    GG(cc, dd, ee, aa, bb, X[13],  8);
    GG(bb, cc, dd, ee, aa, X[ 1], 13);
    GG(aa, bb, cc, dd, ee, X[10], 11);
    GG(ee, aa, bb, cc, dd, X[ 6],  9);
    GG(dd, ee, aa, bb, cc, X[15],  7);
    GG(cc, dd, ee, aa, bb, X[ 3], 15);
    GG(bb, cc, dd, ee, aa, X[12],  7);
    GG(aa, bb, cc, dd, ee, X[ 0], 12);
    GG(ee, aa, bb, cc, dd, X[ 9], 15);
    GG(dd, ee, aa, bb, cc, X[ 5],  9);
    GG(cc, dd, ee, aa, bb, X[ 2], 11);
    GG(bb, cc, dd, ee, aa, X[14],  7);
    GG(aa, bb, cc, dd, ee, X[11], 13);
    GG(ee, aa, bb, cc, dd, X[ 8], 12);

    /* round 3 */
    HH(dd, ee, aa, bb, cc, X[ 3], 11);
    HH(cc, dd, ee, aa, bb, X[10], 13);
    HH(bb, cc, dd, ee, aa, X[14],  6);
    HH(aa, bb, cc, dd, ee, X[ 4],  7);
    HH(ee, aa, bb, cc, dd, X[ 9], 14);
    HH(dd, ee, aa, bb, cc, X[15],  9);
    HH(cc, dd, ee, aa, bb, X[ 8], 13);
    HH(bb, cc, dd, ee, aa, X[ 1], 15);
    HH(aa, bb, cc, dd, ee, X[ 2], 14);
    HH(ee, aa, bb, cc, dd, X[ 7],  8);
    HH(dd, ee, aa, bb, cc, X[ 0], 13);
    HH(cc, dd, ee, aa, bb, X[ 6],  6);
    HH(bb, cc, dd, ee, aa, X[13],  5);
    HH(aa, bb, cc, dd, ee, X[11], 12);
    HH(ee, aa, bb, cc, dd, X[ 5],  7);
    HH(dd, ee, aa, bb, cc, X[12],  5);

    /* round 4 */
    II(cc, dd, ee, aa, bb, X[ 1], 11);
    II(bb, cc, dd, ee, aa, X[ 9], 12);
    II(aa, bb, cc, dd, ee, X[11], 14);
    II(ee, aa, bb, cc, dd, X[10], 15);
    II(dd, ee, aa, bb, cc, X[ 0], 14);
    II(cc, dd, ee, aa, bb, X[ 8], 15);
    II(bb, cc, dd, ee, aa, X[12],  9);
    II(aa, bb, cc, dd, ee, X[ 4],  8);
    II(ee, aa, bb, cc, dd, X[13],  9);
    II(dd, ee, aa, bb, cc, X[ 3], 14);
    II(cc, dd, ee, aa, bb, X[ 7],  5);
    II(bb, cc, dd, ee, aa, X[15],  6);
    II(aa, bb, cc, dd, ee, X[14],  8);
    II(ee, aa, bb, cc, dd, X[ 5],  6);
    II(dd, ee, aa, bb, cc, X[ 6],  5);
    II(cc, dd, ee, aa, bb, X[ 2], 12);

    /* round 5 */
    JJ(bb, cc, dd, ee, aa, X[ 4],  9);
    JJ(aa, bb, cc, dd, ee, X[ 0], 15);
    JJ(ee, aa, bb, cc, dd, X[ 5],  5);
    JJ(dd, ee, aa, bb, cc, X[ 9], 11);
    JJ(cc, dd, ee, aa, bb, X[ 7],  6);
    JJ(bb, cc, dd, ee, aa, X[12],  8);
    JJ(aa, bb, cc, dd, ee, X[ 2], 13);
    JJ(ee, aa, bb, cc, dd, X[10], 12);
    JJ(dd, ee, aa, bb, cc, X[14],  5);
    JJ(cc, dd, ee, aa, bb, X[ 1], 12);
    JJ(bb, cc, dd, ee, aa, X[ 3], 13);
    JJ(aa, bb, cc, dd, ee, X[ 8], 14);
    JJ(ee, aa, bb, cc, dd, X[11], 11);
    JJ(dd, ee, aa, bb, cc, X[ 6],  8);
    JJ(cc, dd, ee, aa, bb, X[15],  5);
    JJ(bb, cc, dd, ee, aa, X[13],  6);

    /* parallel round 1 */
    JJJ(aaa, bbb, ccc, ddd, eee, X[ 5],  8);
    JJJ(eee, aaa, bbb, ccc, ddd, X[14],  9);
    JJJ(ddd, eee, aaa, bbb, ccc, X[ 7],  9);
    JJJ(ccc, ddd, eee, aaa, bbb, X[ 0], 11);
    JJJ(bbb, ccc, ddd, eee, aaa, X[ 9], 13);
    JJJ(aaa, bbb, ccc, ddd, eee, X[ 2], 15);
    JJJ(eee, aaa, bbb, ccc, ddd, X[11], 15);
    JJJ(ddd, eee, aaa, bbb, ccc, X[ 4],  5);
    JJJ(ccc, ddd, eee, aaa, bbb, X[13],  7);
    JJJ(bbb, ccc, ddd, eee, aaa, X[ 6],  7);
    JJJ(aaa, bbb, ccc, ddd, eee, X[15],  8);
    JJJ(eee, aaa, bbb, ccc, ddd, X[ 8], 11);
    JJJ(ddd, eee, aaa, bbb, ccc, X[ 1], 14);
    JJJ(ccc, ddd, eee, aaa, bbb, X[10], 14);
    JJJ(bbb, ccc, ddd, eee, aaa, X[ 3], 12);
    JJJ(aaa, bbb, ccc, ddd, eee, X[12],  6);

    /* parallel round 2 */
    III(eee, aaa, bbb, ccc, ddd, X[ 6],  9);
    III(ddd, eee, aaa, bbb, ccc, X[11], 13);
    III(ccc, ddd, eee, aaa, bbb, X[ 3], 15);
    III(bbb, ccc, ddd, eee, aaa, X[ 7],  7);
    III(aaa, bbb, ccc, ddd, eee, X[ 0], 12);
    III(eee, aaa, bbb, ccc, ddd, X[13],  8);
    III(ddd, eee, aaa, bbb, ccc, X[ 5],  9);
    III(ccc, ddd, eee, aaa, bbb, X[10], 11);
    III(bbb, ccc, ddd, eee, aaa, X[14],  7);
    III(aaa, bbb, ccc, ddd, eee, X[15],  7);
    III(eee, aaa, bbb, ccc, ddd, X[ 8], 12);
    III(ddd, eee, aaa, bbb, ccc, X[12],  7);
    III(ccc, ddd, eee, aaa, bbb, X[ 4],  6);
    III(bbb, ccc, ddd, eee, aaa, X[ 9], 15);
    III(aaa, bbb, ccc, ddd, eee, X[ 1], 13);
    III(eee, aaa, bbb, ccc, ddd, X[ 2], 11);

    /* parallel round 3 */
    HHH(ddd, eee, aaa, bbb, ccc, X[15],  9);
    HHH(ccc, ddd, eee, aaa, bbb, X[ 5],  7);
    HHH(bbb, ccc, ddd, eee, aaa, X[ 1], 15);
    HHH(aaa, bbb, ccc, ddd, eee, X[ 3], 11);
    HHH(eee, aaa, bbb, ccc, ddd, X[ 7],  8);
    HHH(ddd, eee, aaa, bbb, ccc, X[14],  6);
    HHH(ccc, ddd, eee, aaa, bbb, X[ 6],  6);
    HHH(bbb, ccc, ddd, eee, aaa, X[ 9], 14);
    HHH(aaa, bbb, ccc, ddd, eee, X[11], 12);
    HHH(eee, aaa, bbb, ccc, ddd, X[ 8], 13);
    HHH(ddd, eee, aaa, bbb, ccc, X[12],  5);
    HHH(ccc, ddd, eee, aaa, bbb, X[ 2], 14);
    HHH(bbb, ccc, ddd, eee, aaa, X[10], 13);
    HHH(aaa, bbb, ccc, ddd, eee, X[ 0], 13);
    HHH(eee, aaa, bbb, ccc, ddd, X[ 4],  7);
    HHH(ddd, eee, aaa, bbb, ccc, X[13],  5);

    /* parallel round 4 */
    GGG(ccc, ddd, eee, aaa, bbb, X[ 8], 15);
    GGG(bbb, ccc, ddd, eee, aaa, X[ 6],  5);
    GGG(aaa, bbb, ccc, ddd, eee, X[ 4],  8);
    GGG(eee, aaa, bbb, ccc, ddd, X[ 1], 11);
    GGG(ddd, eee, aaa, bbb, ccc, X[ 3], 14);
    GGG(ccc, ddd, eee, aaa, bbb, X[11], 14);
    GGG(bbb, ccc, ddd, eee, aaa, X[15],  6);
    GGG(aaa, bbb, ccc, ddd, eee, X[ 0], 14);
    GGG(eee, aaa, bbb, ccc, ddd, X[ 5],  6);
    GGG(ddd, eee, aaa, bbb, ccc, X[12],  9);
    GGG(ccc, ddd, eee, aaa, bbb, X[ 2], 12);
    GGG(bbb, ccc, ddd, eee, aaa, X[13],  9);
    GGG(aaa, bbb, ccc, ddd, eee, X[ 9], 12);
    GGG(eee, aaa, bbb, ccc, ddd, X[ 7],  5);
    GGG(ddd, eee, aaa, bbb, ccc, X[10], 15);
    GGG(ccc, ddd, eee, aaa, bbb, X[14],  8);

    /* parallel round 5 */
    FFF(bbb, ccc, ddd, eee, aaa, X[12],  8);
    FFF(aaa, bbb, ccc, ddd, eee, X[15],  5);
    FFF(eee, aaa, bbb, ccc, ddd, X[10], 12);
    FFF(ddd, eee, aaa, bbb, ccc, X[ 4],  9);
    FFF(ccc, ddd, eee, aaa, bbb, X[ 1], 12);
    FFF(bbb, ccc, ddd, eee, aaa, X[ 5],  5);
    FFF(aaa, bbb, ccc, ddd, eee, X[ 8], 14);
    FFF(eee, aaa, bbb, ccc, ddd, X[ 7],  6);
    FFF(ddd, eee, aaa, bbb, ccc, X[ 6],  8);
    FFF(ccc, ddd, eee, aaa, bbb, X[ 2], 13);
    FFF(bbb, ccc, ddd, eee, aaa, X[13],  6);
    FFF(aaa, bbb, ccc, ddd, eee, X[14],  5);
    FFF(eee, aaa, bbb, ccc, ddd, X[ 0], 15);
    FFF(ddd, eee, aaa, bbb, ccc, X[ 3], 13);
    FFF(ccc, ddd, eee, aaa, bbb, X[ 9], 11);
    FFF(bbb, ccc, ddd, eee, aaa, X[11], 11);

    /* combine results */
    ddd += cc + MDbuf[1];
    MDbuf[1] = MDbuf[2] + dd + eee;
    MDbuf[2] = MDbuf[3] + ee + aaa;
    MDbuf[3] = MDbuf[4] + aa + bbb;
    MDbuf[4] = MDbuf[0] + bb + ccc;
    MDbuf[0] = ddd;
}

static void ripemd160(uint8_t out[20], const uint8_t *data, int len) {
    uint32_t h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    uint32_t X[16];

    int remaining = len;
    while (remaining >= 64) {
        ripemd160_compress(h, data);
        data += 64;
        remaining -= 64;
    }

    memset(X, 0, sizeof(X));
    for (int i = 0; i < remaining; i++)
        X[i>>2] ^= (uint32_t)data[i] << (8 * (i&3));
    X[(remaining>>2)&15] ^= (uint32_t)1 << (8*(remaining&3) + 7);

    if ((remaining & 63) > 55) {
        ripemd160_compress(h, (const uint8_t *)X);
        memset(X, 0, sizeof(X));
    }

    X[14] = (uint32_t)len << 3;
    X[15] = 0;
    ripemd160_compress(h, (const uint8_t *)X);

    for (int i = 0; i < 5; i++) {
        out[4*i]   = (uint8_t)(h[i]);
        out[4*i+1] = (uint8_t)(h[i] >> 8);
        out[4*i+2] = (uint8_t)(h[i] >> 16);
        out[4*i+3] = (uint8_t)(h[i] >> 24);
    }
}

/* ------------------------------------------------------------------ */
/*  Coin configuration table                                           */
/* ------------------------------------------------------------------ */

typedef struct {
    uint8_t p2pkh_version;
    uint8_t p2sh_version;
    const char *hrp;
} coin_config;

static const coin_config COINS[] = {
    { 0x00, 0x05, "bc"   },  /* COIN_BTC  */
    { 0x30, 0x32, "ltc"  },  /* COIN_LTC  */
    { 0x1e, 0x16, "doge" },  /* COIN_DOGE */
    { 0x4c, 0x10, "dash" },  /* COIN_DASH */
    { 0x3c, 0x7a, "rvn"  },  /* COIN_RVN  */
};
#define COIN_COUNT (sizeof(COINS) / sizeof(COINS[0]))

static inline const coin_config *coin_lookup(int coin) {
    if (coin < 0 || coin >= (int)COIN_COUNT) coin = 0;
    return &COINS[coin];
}

/* ------------------------------------------------------------------ */
/*  HASH160 = RIPEMD160(SHA256(data))                                  */
/* ------------------------------------------------------------------ */

void fastk1_hash160(uint8_t out[20], const uint8_t *data, int len) {
    uint8_t sha256_buf[32];
    sha256(sha256_buf, data, len);
    ripemd160(out, sha256_buf, 32);
}

/* ------------------------------------------------------------------ */
/*  Base58                                                             */
/* ------------------------------------------------------------------ */

static const char BASE58_ALPHABET[] =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

static int base58_encode(char *out, const uint8_t *data, int len) {
    int zeros = 0;
    while (zeros < len && data[zeros] == 0) zeros++;

    int out_max = len * 138 / 100 + 2;
    uint8_t buf[out_max];
    memset(buf, 0, out_max);

    for (int i = zeros; i < len; i++) {
        int carry = data[i];
        for (int j = out_max - 1; j >= 0; j--) {
            carry += 256 * buf[j];
            buf[j] = carry % 58;
            carry /= 58;
        }
    }

    int first = 0;
    while (first < out_max && buf[first] == 0) first++;

    int pos = 0;
    for (int i = 0; i < zeros; i++) out[pos++] = '1';
    for (int i = first; i < out_max; i++) out[pos++] = BASE58_ALPHABET[buf[i]];
    out[pos] = '\0';
    return pos;
}

/* ------------------------------------------------------------------ */
/*  Base58Check for P2PKH                                              */
/* ------------------------------------------------------------------ */

static void base58check_address(char *out, const uint8_t hash160[20], uint8_t version) {
    uint8_t buf[1 + 20 + 4];
    buf[0] = version;
    memcpy(buf + 1, hash160, 20);

    uint8_t hash[32];
    sha256(hash, buf, 21);
    sha256(hash, hash, 32);
    memcpy(buf + 21, hash, 4);

    base58_encode(out, buf, 25);
}

static void p2pkh_address(char *out, const uint8_t hash160[20], uint8_t version) {
    base58check_address(out, hash160, version);
}

/* ------------------------------------------------------------------ */
/*  P2SH-P2WPKH (nested segwit)                                        */
/*  witness program = 0x00 0x14 {hash160}                             */
/*  address = base58check(version + hash160(witness_program))          */
/* ------------------------------------------------------------------ */

static void p2sh_address(char *out, const uint8_t hash160[20], uint8_t version) {
    uint8_t witness_program[22];
    witness_program[0] = 0x00;   /* OP_0 (witness version 0) */
    witness_program[1] = 0x14;   /* push 20 bytes */
    memcpy(witness_program + 2, hash160, 20);

    uint8_t p2sh_h160[20];
    fastk1_hash160(p2sh_h160, witness_program, 22);
    base58check_address(out, p2sh_h160, version);
}

/* ------------------------------------------------------------------ */
/*  Bech32 (BIP-173) for P2WPKH (witness v0, 20-byte program)          */
/* ------------------------------------------------------------------ */

static const char BECH32_CHARSET[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

static uint32_t bech32_polymod(const uint8_t *values, int len) {
    uint32_t chk = 1;
    for (int i = 0; i < len; i++) {
        uint32_t top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ values[i];
        if (top & 1)    chk ^= 0x3b6a57b2UL;
        if (top & 2)    chk ^= 0x26508e6dUL;
        if (top & 4)    chk ^= 0x1ea119faUL;
        if (top & 8)    chk ^= 0x3d4233ddUL;
        if (top & 16)   chk ^= 0x2a1462b3UL;
    }
    return chk;
}

static int bech32_convert_bits(uint8_t *out, int out_bits, int in_bits, const uint8_t *in, int in_len) {
    uint32_t val = 0;
    int bits = 0;
    int pos = 0;
    uint32_t max_val = (1 << out_bits) - 1;
    for (int i = 0; i < in_len; i++) {
        val = (val << in_bits) | in[i];
        bits += in_bits;
        while (bits >= out_bits) {
            bits -= out_bits;
            out[pos++] = (val >> bits) & max_val;
        }
    }
    return pos;
}

static int bech32_encode(char *out, const char *hrp, const uint8_t *data_5bit, int data_len) {
    int hrp_len = (int)strlen(hrp);

    /* Compute checksum */
    int total = hrp_len * 2 + 1 + data_len + 6;
    uint8_t values[total];
    int pos = 0;
    for (int i = 0; i < hrp_len; i++) {
        values[pos++] = hrp[i] >> 5;
    }
    values[pos++] = 0;
    for (int i = 0; i < hrp_len; i++) {
        values[pos++] = hrp[i] & 31;
    }
    for (int i = 0; i < data_len; i++) {
        values[pos++] = data_5bit[i];
    }
    for (int i = 0; i < 6; i++) {
        values[pos++] = 0;
    }

    uint32_t polymod = bech32_polymod(values, total);
    uint8_t checksum[6];
    for (int i = 0; i < 6; i++) {
        checksum[i] = (polymod >> (5 * (5 - i))) & 31;
    }

    /* Write output: hrp + '1' + data + checksum */
    pos = 0;
    for (int i = 0; i < hrp_len; i++) out[pos++] = hrp[i];
    out[pos++] = '1';
    for (int i = 0; i < data_len; i++) out[pos++] = BECH32_CHARSET[data_5bit[i]];
    for (int i = 0; i < 6; i++) out[pos++] = BECH32_CHARSET[checksum[i]];
    out[pos] = '\0';
    return pos;
}

static void p2wpkh_address(char *out, const uint8_t hash160[20], const char *hrp) {
    /* Witness program = hash160, witness version = 0 */
    uint8_t bits[32];
    int bits_len = bech32_convert_bits(bits, 5, 8, hash160, 20);
    uint8_t data[1 + bits_len];
    data[0] = 0; /* witness version 0 */
    memcpy(data + 1, bits, bits_len);
    bech32_encode(out, hrp, data, 1 + bits_len);
}

/* ------------------------------------------------------------------ */
/*  Single pubkey to address (coin-aware)                              */
/* ------------------------------------------------------------------ */

static int pubkey_is_uncompressed(const uint8_t *pubkey) {
    return pubkey[0] == 0x04;
}

static int pubkey_len(const uint8_t *pubkey) {
    return pubkey_is_uncompressed(pubkey) ? 65 : 33;
}

/* Forward declarations for functions defined later */
static int fe_sqrt_var(fe *r, const fe *a);
static int pubkey_decompress(ge_affine *out, const uint8_t pubkey[33]);
static void p2tr_address_for_point(char *out, const ge_affine *P, const coin_config *cc);
static void eth_address_for_point(char *out, const ge_affine *P);
static int bech32m_encode(char *out, const char *hrp, const uint8_t *data_5bit, int data_len);
static void tagged_hash(uint8_t out[32], const char *tag, const uint8_t *msg, int msg_len);

static void pubkey_to_address_ex(char *out, const uint8_t *pubkey, int addr_type, int coin) {
    const coin_config *cc = coin_lookup(coin);

    /* P2TR and ETH need the full (x,y) point — decompress if compressed */
    if (addr_type == ADDR_P2TR || addr_type == ADDR_ETH) {
        if (pubkey_is_uncompressed(pubkey)) {
            ge_affine P;
            fe_from_be_bytes(&P.x, pubkey + 1);
            fe_from_be_bytes(&P.y, pubkey + 33);
            if (addr_type == ADDR_P2TR)
                p2tr_address_for_point(out, &P, cc);
            else
                eth_address_for_point(out, &P);
        } else {
            ge_affine P;
            if (pubkey_decompress(&P, pubkey)) {
                if (addr_type == ADDR_P2TR)
                    p2tr_address_for_point(out, &P, cc);
                else
                    eth_address_for_point(out, &P);
            } else {
                out[0] = '\0';
            }
        }
        return;
    }

    int pk_len = pubkey_len(pubkey);
    uint8_t h160[20];
    fastk1_hash160(h160, pubkey, pk_len);
    switch (addr_type) {
        case ADDR_P2SH:
            p2sh_address(out, h160, cc->p2sh_version);
            break;
        case ADDR_BECH32:
            p2wpkh_address(out, h160, cc->hrp);
            break;
        default:
            p2pkh_address(out, h160, cc->p2pkh_version);
            break;
    }
}

void fastk1_pubkey_to_address(char *out, const uint8_t pubkey[33], int addr_type) {
    pubkey_to_address_ex(out, pubkey, addr_type, COIN_BTC);
}

void fastk1_pubkey_to_address_for_coin(char *out, const uint8_t pubkey[33], int addr_type, int coin) {
    pubkey_to_address_ex(out, pubkey, addr_type, coin);
}

/* ------------------------------------------------------------------ */
/*  WIF private key export                                             */
/* ------------------------------------------------------------------ */

static const uint8_t WIF_VERSIONS[] = {
    0x80,  /* COIN_BTC  */
    0xB0,  /* COIN_LTC  */
    0x9E,  /* COIN_DOGE */
    0xCC,  /* COIN_DASH */
    0x80,  /* COIN_RVN  */
};

void fastk1_private_key_to_wif(char *out, const uint8_t key_32bytes[32], int compressed, int coin) {
    uint8_t ver;
    if (coin < 0 || coin >= (int)(sizeof(WIF_VERSIONS) / sizeof(WIF_VERSIONS[0])))
        ver = WIF_VERSIONS[0];
    else
        ver = WIF_VERSIONS[coin];

    int payload_len = compressed ? 34 : 33;
    uint8_t payload[34]; /* 1 version + 32 key + 1 compressed flag */
    payload[0] = ver;
    memcpy(payload + 1, key_32bytes, 32);
    if (compressed) payload[33] = 0x01;

    uint8_t hash[32];
    sha256(hash, payload, payload_len);
    sha256(hash, hash, 32);

    uint8_t buf[38]; /* payload + 4 checksum */
    memcpy(buf, payload, payload_len);
    memcpy(buf + payload_len, hash, 4);

    base58_encode(out, buf, payload_len + 4);
}

/* ------------------------------------------------------------------ */
/*  Bech32m (BIP-350) — same encoding as Bech32, different constant    */
/* ------------------------------------------------------------------ */

static int bech32m_encode(char *out, const char *hrp, const uint8_t *data_5bit, int data_len) {
    int hrp_len = (int)strlen(hrp);

    int total = hrp_len * 2 + 1 + data_len + 6;
    uint8_t values[total];
    int pos = 0;
    for (int i = 0; i < hrp_len; i++) {
        values[pos++] = hrp[i] >> 5;
    }
    values[pos++] = 0;
    for (int i = 0; i < hrp_len; i++) {
        values[pos++] = hrp[i] & 31;
    }
    for (int i = 0; i < data_len; i++) {
        values[pos++] = data_5bit[i];
    }
    for (int i = 0; i < 6; i++) {
        values[pos++] = 0;
    }

    uint32_t polymod = bech32_polymod(values, total) ^ 0x2bc830a3;
    uint8_t checksum[6];
    for (int i = 0; i < 6; i++) {
        checksum[i] = (polymod >> (5 * (5 - i))) & 31;
    }

    pos = 0;
    for (int i = 0; i < hrp_len; i++) out[pos++] = hrp[i];
    out[pos++] = '1';
    for (int i = 0; i < data_len; i++) out[pos++] = BECH32_CHARSET[data_5bit[i]];
    for (int i = 0; i < 6; i++) out[pos++] = BECH32_CHARSET[checksum[i]];
    out[pos] = '\0';
    return pos;
}

/* ------------------------------------------------------------------ */
/*  Field sqrt: compute sqrt(a) mod p for secp256k1                     */
/*  p ≡ 3 (mod 4), so sqrt(a) = a^{(p+1)/4} mod p                     */
/*  Only used for P2TR/ETH pubkey decompression (non-hot path).        */
/* ------------------------------------------------------------------ */

static int fe_sqrt_var(fe *r, const fe *a) {
    if (fe_is_zero(a)) { fe_set_zero(r); return 1; }

    /* Compute exponent e = (p+1)/4 using square-and-multiply.
     * e = 0x3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFBFFFFF0C
     *
     * For speed, write as sum of powers of 2 and use precomputed
     * squarings.  We build r = a^e using binary method. */
    static const uint8_t e_bytes[32] = {
        0x3F,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,0xFF,
        0xFF,0xFF,0xFF,0xFF,0xBF,0xFF,0xFF,0x0C
    };

    fe base;
    fe_copy(&base, a);
    fe_set_one(r);

    /* Process e from MSB to LSB.
     * e_bytes is big-endian: e_bytes[0] = most significant 8 bits.
     * For bit i (i=255 = MSB), byte = 31 - i/8, bit_within_byte = i % 8. */
    for (int i = 255; i >= 0; i--) {
        fe_sqr(r, r);
        int byte_idx = 31 - (i / 8);
        int bit = (e_bytes[byte_idx] >> (i % 8)) & 1;
        if (bit) {
            fe_mul(r, r, &base);
        }
    }

    /* Verify: r^2 should equal a */
    fe check;
    fe_sqr(&check, r);
    return fe_equal(&check, a) ? 1 : 0;
}

/* Decompress a compressed pubkey (0x02/0x03 + 32-byte x) to affine.
 * Returns 1 on success, 0 on failure (invalid x). */
static int pubkey_decompress(ge_affine *out, const uint8_t pubkey[33]) {
    fe x, y, y2, b;
    fe_from_be_bytes(&x, pubkey + 1);
    fe_copy(&b, &fe_curve_b);

    /* y^2 = x^3 + 7 mod p = x*x*x + b */
    fe_sqr(&y2, &x);
    fe_mul(&y2, &y2, &x);
    fe_add(&y2, &y2, &b);

    if (!fe_sqrt_var(&y, &y2))
        return 0;

    int desired_parity = pubkey[0] & 1;
    int actual_parity = ((uint64_t)y.n[0] & 1);
    if (actual_parity != desired_parity)
        fe_neg(&y, &y);

    fe_copy(&out->x, &x);
    fe_copy(&out->y, &y);
    return 1;
}

/* ------------------------------------------------------------------ */
/*  Tagged hash (BIP-340)                                              */
/*  SHA256(SHA256(tag) || SHA256(tag) || msg)                          */
/* ------------------------------------------------------------------ */

static void tagged_hash(uint8_t out[32], const char *tag, const uint8_t *msg, int msg_len) {
    int tag_len = (int)strlen(tag);
    uint8_t tag_hash[32];
    sha256(tag_hash, (const uint8_t *)tag, tag_len);

    sha256_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, tag_hash, 32);
    sha256_update(&ctx, tag_hash, 32);
    sha256_update(&ctx, msg, msg_len);
    sha256_final(&ctx, out);
}

/* ------------------------------------------------------------------ */
/*  P2TR (Taproot) address — key-path spend only                        */
/*  Q = lift_x_even(P_x) + tagged_hash("TapTweak", x(P)) * G           */
/* ------------------------------------------------------------------ */

void fastk1_pubkey_to_p2tr_address(char *out, const uint8_t pubkey[33], int coin) {
    pubkey_to_address_ex(out, pubkey, ADDR_P2TR, coin);
}

void fastk1_pubkey_to_eth_address(char *out, const uint8_t pubkey[33]) {
    uint8_t ser[64];
    const uint8_t *to_hash;
    int hash_len;

    if (pubkey_is_uncompressed(pubkey)) {
        /* Uncompressed: skip 0x04 prefix, hash the 64-byte x||y */
        to_hash = pubkey + 1;
        hash_len = 64;
    } else {
        /* Compressed: decompress to get full x||y */
        ge_affine P;
        if (!pubkey_decompress(&P, pubkey)) {
            out[0] = '\0';
            return;
        }
        fe_to_be_bytes(ser, &P.x);
        fe_to_be_bytes(ser + 32, &P.y);
        to_hash = ser;
        hash_len = 64;
    }

    uint8_t h[32];
    keccak256(h, to_hash, hash_len);

    out[0] = '0';
    out[1] = 'x';
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 20; i++) {
        out[2 + i * 2]     = hex[(h[12 + i] >> 4) & 0xf];
        out[2 + i * 2 + 1] = hex[h[12 + i] & 0xf];
    }
    out[42] = '\0';
}

/* ------------------------------------------------------------------ */
/*  Batch address generation from private key range                     */
/* ------------------------------------------------------------------ */

typedef struct {
    char *out;
    scalar start;
    int count;
    int addr_type;
    int coin;
    int compressed;
} addr_thread_arg;

/* Reduce scalar modulo N (group order) for tweak which may be >= N.
 * Since hash output can exceed N (unlikely but required for correctness). */
static void scalar_reduce_n(scalar *r) {
    uint64_t prev;
    if (r->n[3] > scalar_n.n[3]) goto sub;
    if (r->n[3] < scalar_n.n[3]) return;
    if (r->n[2] > scalar_n.n[2]) goto sub;
    if (r->n[2] < scalar_n.n[2]) return;
    if (r->n[1] > scalar_n.n[1]) goto sub;
    if (r->n[1] < scalar_n.n[1]) return;
    if (r->n[0] >= scalar_n.n[0]) goto sub;
    return;
sub:
    prev = r->n[0]; r->n[0] -= scalar_n.n[0]; uint64_t borrow = (r->n[0] > prev) ? 1 : 0;
    prev = r->n[1]; r->n[1] -= scalar_n.n[1] + borrow; borrow = (r->n[1] > prev) ? 1 : 0;
    prev = r->n[2]; r->n[2] -= scalar_n.n[2] + borrow; borrow = (r->n[2] > prev) ? 1 : 0;
    prev = r->n[3]; r->n[3] -= scalar_n.n[3] + borrow;
}

/* P2TR per-key: given P (affine), compute Q = P + tagged_hash("TapTweak", x(P)) * G,
 * then bech32m encode the x-only output. */
static void p2tr_address_for_point(char *out, const ge_affine *P, const coin_config *cc) {
    ge_affine Pe = *P;
    if (((uint64_t)Pe.y.n[0] & 1))
        fe_neg(&Pe.y, &Pe.y);

    uint8_t x_bytes[32];
    fe_to_be_bytes(x_bytes, &Pe.x);
    uint8_t tweak_hash[32];
    tagged_hash(tweak_hash, "TapTweak", x_bytes, 32);

    scalar tweak;
    scalar_from_bytes(&tweak, tweak_hash);
    scalar_reduce_n(&tweak);

    ge P_jac, tweak_G, Q_jac;
    ge_affine Q_aff;
    ge_from_affine(&P_jac, &Pe);
    ecmult_gen(&tweak_G, &tweak);
    ge_add(&Q_jac, &P_jac, &tweak_G);
    ge_to_affine(&Q_aff, &Q_jac);

    fe_to_be_bytes(x_bytes, &Q_aff.x);

    uint8_t bits[64];
    int bits_len = bech32_convert_bits(bits, 5, 8, x_bytes, 32);
    uint8_t data[1 + bits_len];
    data[0] = 1; /* witness v1 */
    memcpy(data + 1, bits, bits_len);
    bech32m_encode(out, cc->hrp, data, 1 + bits_len);
}

/* ETH per-key: given P (affine), compute keccak256(x||y) and format as hex */
static void eth_address_for_point(char *out, const ge_affine *P) {
    uint8_t ser[64];
    fe_to_be_bytes(ser, &P->x);
    fe_to_be_bytes(ser + 32, &P->y);

    uint8_t h[32];
    keccak256(h, ser, 64);

    out[0] = '0';
    out[1] = 'x';
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 20; i++) {
        out[2 + i * 2]     = hex[(h[12 + i] >> 4) & 0xf];
        out[2 + i * 2 + 1] = hex[h[12 + i] & 0xf];
    }
    out[42] = '\0';
}

static void *addr_thread_worker(void *arg) {
    addr_thread_arg *a = (addr_thread_arg *)arg;
    int n = a->count;

    if (a->addr_type == ADDR_P2TR || a->addr_type == ADDR_ETH) {
        /* P2TR and ETH need the full (x,y) point.
         * Use walker_walk to get ge points, then process each one. */
        const coin_config *cc = coin_lookup(a->coin);
        ge *points = (ge *)malloc(n * sizeof(ge));
        walker_walk(points, &a->start, n);

        if (a->addr_type == ADDR_P2TR) {
            for (int i = 0; i < n; i++) {
                ge_affine P;
                ge_to_affine(&P, &points[i]);
                p2tr_address_for_point(a->out + i * ADDRESS_MAX_STR_LEN, &P, cc);
            }
        } else {
            for (int i = 0; i < n; i++) {
                ge_affine P;
                ge_to_affine(&P, &points[i]);
                eth_address_for_point(a->out + i * ADDRESS_MAX_STR_LEN, &P);
            }
        }
        free(points);
        return NULL;
    }

    int pk_stride = a->compressed ? 33 : 65;
    uint8_t *pubkeys = (uint8_t *)malloc(n * pk_stride);
    walker_gen_keys_ex(pubkeys, &a->start, n, a->compressed);
    for (int i = 0; i < n; i++)
        pubkey_to_address_ex(a->out + i * ADDRESS_MAX_STR_LEN, pubkeys + i * pk_stride, a->addr_type, a->coin);
    free(pubkeys);
    return NULL;
}

static void generate_addresses_ex(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int coin, int num_threads, int compressed) {
    if (count <= 0) return;

    scalar start;
    scalar_from_bytes(&start, start_32bytes);

    if (num_threads <= 1 || count < 256) {
        addr_thread_arg arg;
        arg.out = out;
        arg.count = count;
        arg.addr_type = addr_type;
        arg.coin = coin;
        arg.compressed = compressed;
        memcpy(&arg.start, &start, sizeof(scalar));
        addr_thread_worker(&arg);
        return;
    }

    int min_per_thread = 256;
    if (count < num_threads * min_per_thread)
        num_threads = count / min_per_thread;
    if (num_threads < 1) num_threads = 1;

    int base = count / num_threads;
    int rem = count % num_threads;

    pthread_t *threads = (pthread_t *)malloc(num_threads * sizeof(pthread_t));
    addr_thread_arg *args = (addr_thread_arg *)malloc(num_threads * sizeof(addr_thread_arg));

    int pos = 0;
    for (int i = 0; i < num_threads; i++) {
        int cnt = base + (i < rem ? 1 : 0);
        args[i].out = out + pos * ADDRESS_MAX_STR_LEN;
        args[i].count = cnt;
        args[i].addr_type = addr_type;
        args[i].coin = coin;
        args[i].compressed = compressed;
        scalar_add_int(&args[i].start, &start, pos);
        pthread_create(&threads[i], NULL, addr_thread_worker, &args[i]);
        pos += cnt;
    }

    for (int i = 0; i < num_threads; i++)
        pthread_join(threads[i], NULL);

    free(threads);
    free(args);
}

void fastk1_generate_addresses(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int num_threads) {
    generate_addresses_ex(out, start_32bytes, count, addr_type, COIN_BTC, num_threads, 1);
}

void fastk1_generate_addresses_for_coin(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int coin, int num_threads) {
    generate_addresses_ex(out, start_32bytes, count, addr_type, coin, num_threads, 1);
}

void fastk1_generate_addresses_ex(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int coin, int num_threads, int compressed) {
    generate_addresses_ex(out, start_32bytes, count, addr_type, coin, num_threads, compressed);
}
