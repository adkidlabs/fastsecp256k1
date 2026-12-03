#include "address.h"
#include "field.h"
#include "scalar.h"
#include "group.h"
#include "ecmult.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int tests = 0, passed = 0;

#define CHECK(cond, msg) do { \
    tests++; \
    if (!(cond)) { printf("FAIL: %s\n", msg); } else { passed++; } \
} while(0)

/* Compressed pubkey for G: 0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798 */
    static const uint8_t G_PUBKEY[33] = {
        0x02,
        0x79,0xBE,0x66,0x7E,0xF9,0xDC,0xBB,0xAC,
        0x55,0xA0,0x62,0x95,0xCE,0x87,0x0B,0x07,
        0x02,0x9B,0xFC,0xDB,0x2D,0xCE,0x28,0xD9,
        0x59,0xF2,0x81,0x5B,0x16,0xF8,0x17,0x98
    };

    static const uint8_t G_PUBKEY_UNCOMP[65] = {
        0x04,
        0x79,0xBE,0x66,0x7E,0xF9,0xDC,0xBB,0xAC,
        0x55,0xA0,0x62,0x95,0xCE,0x87,0x0B,0x07,
        0x02,0x9B,0xFC,0xDB,0x2D,0xCE,0x28,0xD9,
        0x59,0xF2,0x81,0x5B,0x16,0xF8,0x17,0x98,
        0x48,0x3A,0xDA,0x77,0x26,0xA3,0xC4,0x65,
        0x5D,0xA4,0xFB,0xFC,0x0E,0x11,0x08,0xA8,
        0xFD,0x17,0xB4,0x48,0xA6,0x85,0x54,0x19,
        0x9C,0x47,0xD0,0x8F,0xFB,0x10,0xD4,0xB8
    };

/* Known HASH160 of G's compressed pubkey (from bitcoin wiki) */
static const uint8_t G_HASH160[20] = {
    0x75,0x1E,0x76,0xE8,0x19,0x91,0x96,0xD4,0x54,0x94,
    0x1C,0x45,0xD1,0xB3,0xA3,0x23,0xF1,0x43,0x3B,0xD6
};

/* Known HASH160 of G's uncompressed pubkey */
static const uint8_t G_HASH160_UNCOMP[20] = {
    0x91,0xB2,0x4B,0xF9,0xF5,0x28,0x85,0x32,0x96,0x0A,
    0xC6,0x87,0xAB,0xB0,0x35,0x12,0x7B,0x1D,0x28,0xA5
};

int main(void) {
    /* ---- Test 1: fastk1_hash160 of G compressed pubkey ---- */
    {
        uint8_t out[20];
        fastk1_hash160(out, G_PUBKEY, 33);
        CHECK(memcmp(out, G_HASH160, 20) == 0, "hash160 of G matches");
    }

    /* ---- Test 2: P2PKH address of G ---- */
    {
        char addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_address(addr, G_PUBKEY, ADDR_P2PKH);
        CHECK(strncmp(addr, "1", 1) == 0, "P2PKH starts with 1");
        CHECK(strlen(addr) < 36, "P2PKH address length reasonable");
        /* Verify checksum by round-trip: decode and re-encode would be ideal,
         * but at minimum check it's a valid Base58 string */
        // Check that the hash160 in the address corresponds
        // At minimum, check length is plausible and prefix is correct
        CHECK(strlen(addr) >= 25 && strlen(addr) <= 35, "P2PKH length plausible");
    }

    /* ---- Test 3: P2WPKH address of G ---- */
    {
        char addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_address(addr, G_PUBKEY, ADDR_BECH32);
        CHECK(strncmp(addr, "bc1", 3) == 0, "Bech32 starts with bc1");
        CHECK(strlen(addr) >= 40 && strlen(addr) <= 45, "Bech32 length plausible");
    }

    /* ---- Test 4: 2*G yields different address from G ---- */
    {
        /* 2*G pubkey from ecmult_gen(test_k=2) */
        scalar k;
        uint8_t bytes[32] = {0};
        bytes[31] = 2;
        scalar_from_bytes(&k, bytes);
        {
            ge pt;
            ge_affine aff;
            uint8_t pk[33];
            ecmult_gen(&pt, &k);
            ge_to_affine(&aff, &pt);
            ge_serialize_compressed(pk, &aff);

            char addr_g[ADDRESS_MAX_STR_LEN];
            char addr_2g[ADDRESS_MAX_STR_LEN];
            fastk1_pubkey_to_address(addr_g, G_PUBKEY, ADDR_P2PKH);
            fastk1_pubkey_to_address(addr_2g, pk, ADDR_P2PKH);
            CHECK(strcmp(addr_g, addr_2g) != 0, "G and 2G have different P2PKH addresses");
        }
    }

    /* ---- Test 5: Batch addresses match individual (ST) ---- */
    {
        uint8_t start_bytes[32] = {0};
        start_bytes[31] = 1;
        int n = 100;
        char batch_out[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses(batch_out, start_bytes, n, ADDR_P2PKH, 1);

        for (int i = 0; i < n; i++) {
            /* Compute individual address */
            scalar k_i;
            uint8_t k_bytes[32] = {0};
            k_bytes[31] = 1 + i;
            scalar_from_bytes(&k_i, k_bytes);

            ge pt;
            ge_affine aff;
            uint8_t pk[33];
            ecmult_gen(&pt, &k_i);
            ge_to_affine(&aff, &pt);
            ge_serialize_compressed(pk, &aff);

            char single[ADDRESS_MAX_STR_LEN];
            fastk1_pubkey_to_address(single, pk, ADDR_P2PKH);

            char msg[64];
            sprintf(msg, "batch address[%d] matches individual", i);
            CHECK(strcmp(batch_out + i * ADDRESS_MAX_STR_LEN, single) == 0, msg);
        }
    }

    /* ---- Test 6: Batch MT matches batch ST ---- */
    {
        uint8_t start_bytes[32] = {0};
        start_bytes[30] = 0x01;
        start_bytes[31] = 0x23;
        int n = 500;
        char st_out[n * ADDRESS_MAX_STR_LEN];
        char mt_out[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses(st_out, start_bytes, n, ADDR_BECH32, 1);
        fastk1_generate_addresses(mt_out, start_bytes, n, ADDR_BECH32, 4);

        int ok = 1;
        for (int i = 0; i < n; i++)
            if (strcmp(st_out + i * ADDRESS_MAX_STR_LEN, mt_out + i * ADDRESS_MAX_STR_LEN) != 0) {
                ok = 0; break;
            }
        CHECK(ok, "MT batch matches ST batch (Bech32)");
    }

    /* ---- Test 7: Zero count no-op ---- */
    {
        fastk1_generate_addresses(NULL, G_PUBKEY, 0, ADDR_P2PKH, 1);
        CHECK(1, "zero count no-op");
    }

    /* ---- Test 8: P2SH address of G starts with '3' ---- */
    {
        char addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_address(addr, G_PUBKEY, ADDR_P2SH);
        CHECK(strncmp(addr, "3", 1) == 0, "P2SH starts with 3");
        CHECK(strlen(addr) >= 30 && strlen(addr) <= 36, "P2SH length plausible");
    }

    /* ---- Test 9: P2SH address differs from P2PKH for G ---- */
    {
        char p2pkh[ADDRESS_MAX_STR_LEN];
        char p2sh[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_address(p2pkh, G_PUBKEY, ADDR_P2PKH);
        fastk1_pubkey_to_address(p2sh, G_PUBKEY, ADDR_P2SH);
        CHECK(strcmp(p2pkh, p2sh) != 0, "P2SH differs from P2PKH");
    }

    /* ---- Test 10: Coin-specific P2PKH (LTC vs BTC) ---- */
    {
        char btc_addr[ADDRESS_MAX_STR_LEN];
        char ltc_addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_address(btc_addr, G_PUBKEY, ADDR_P2PKH);
        fastk1_pubkey_to_address_for_coin(ltc_addr, G_PUBKEY, ADDR_P2PKH, COIN_LTC);
        CHECK(strcmp(btc_addr, ltc_addr) != 0, "LTC P2PKH differs from BTC");
    }

    /* ---- Test 11: Coin-specific P2SH (LTC vs BTC) ---- */
    {
        char btc_addr[ADDRESS_MAX_STR_LEN];
        char ltc_addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_address(btc_addr, G_PUBKEY, ADDR_P2SH);
        fastk1_pubkey_to_address_for_coin(ltc_addr, G_PUBKEY, ADDR_P2SH, COIN_LTC);
        CHECK(strcmp(btc_addr, ltc_addr) != 0, "LTC P2SH differs from BTC P2SH");
    }

    /* ---- Test 12: Coin-specific Bech32 (LTC vs BTC) ---- */
    {
        char btc_addr[ADDRESS_MAX_STR_LEN];
        char ltc_addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_address(btc_addr, G_PUBKEY, ADDR_BECH32);
        fastk1_pubkey_to_address_for_coin(ltc_addr, G_PUBKEY, ADDR_BECH32, COIN_LTC);
        CHECK(strcmp(btc_addr, ltc_addr) != 0, "LTC Bech32 differs from BTC");
        CHECK(strncmp(ltc_addr, "ltc1", 4) == 0, "LTC Bech32 starts with ltc1");
    }

    /* ---- Test 13: DOGE P2PKH via coin-aware function ---- */
    {
        char addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_address_for_coin(addr, G_PUBKEY, ADDR_P2PKH, COIN_DOGE);
        CHECK(strncmp(addr, "D", 1) == 0 || strncmp(addr, "9", 1) == 0 || strncmp(addr, "A", 1) == 0,
              "DOGE P2PKH plausible prefix (D/9/A)");
    }

    /* ---- Test 14: DASH P2PKH via coin-aware function ---- */
    {
        char addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_address_for_coin(addr, G_PUBKEY, ADDR_P2PKH, COIN_DASH);
        CHECK(strncmp(addr, "X", 1) == 0 || strncmp(addr, "7", 1) == 0,
              "DASH P2PKH starts with X or 7");
    }

    /* ---- Test 15: Batch P2SH ST matches individual ---- */
    {
        uint8_t start_bytes[32] = {0};
        start_bytes[31] = 1;
        int n = 50;
        char batch_out[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses(batch_out, start_bytes, n, ADDR_P2SH, 1);

        for (int i = 0; i < n; i++) {
            scalar k_i;
            uint8_t k_bytes[32] = {0};
            k_bytes[31] = 1 + i;
            scalar_from_bytes(&k_i, k_bytes);

            ge pt;
            ge_affine aff;
            uint8_t pk[33];
            ecmult_gen(&pt, &k_i);
            ge_to_affine(&aff, &pt);
            ge_serialize_compressed(pk, &aff);

            char single[ADDRESS_MAX_STR_LEN];
            fastk1_pubkey_to_address(single, pk, ADDR_P2SH);

            char msg[64];
            sprintf(msg, "batch P2SH address[%d] matches individual", i);
            CHECK(strcmp(batch_out + i * ADDRESS_MAX_STR_LEN, single) == 0, msg);
        }
    }

    /* ---- Test 16: Batch MT (Bech32) matches ST ---- */
    {
        uint8_t start_bytes[32] = {0};
        start_bytes[30] = 0xAB;
        start_bytes[31] = 0xCD;
        int n = 300;
        char st_out[n * ADDRESS_MAX_STR_LEN];
        char mt_out[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses(st_out, start_bytes, n, ADDR_BECH32, 1);
        fastk1_generate_addresses(mt_out, start_bytes, n, ADDR_BECH32, 4);

        int ok = 1;
        for (int i = 0; i < n; i++)
            if (strcmp(st_out + i * ADDRESS_MAX_STR_LEN, mt_out + i * ADDRESS_MAX_STR_LEN) != 0) {
                ok = 0; break;
            }
        CHECK(ok, "MT P2SH batch matches ST");
    }
    /* Retry the above with correct type */
    {
        uint8_t start_bytes[32] = {0};
        start_bytes[30] = 0xAB;
        start_bytes[31] = 0xCD;
        int n = 300;
        char st_out[n * ADDRESS_MAX_STR_LEN];
        char mt_out[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses(st_out, start_bytes, n, ADDR_P2SH, 1);
        fastk1_generate_addresses(mt_out, start_bytes, n, ADDR_P2SH, 4);

        int ok = 1;
        for (int i = 0; i < n; i++)
            if (strcmp(st_out + i * ADDRESS_MAX_STR_LEN, mt_out + i * ADDRESS_MAX_STR_LEN) != 0) {
                ok = 0; break;
            }
        CHECK(ok, "MT P2SH batch matches ST");
    }

    /* ---- Test 17: Coin-aware batch (LTC Bech32) ---- */
    {
        uint8_t start_bytes[32] = {0};
        start_bytes[31] = 10;
        int n = 50;
        char btc_out[n * ADDRESS_MAX_STR_LEN];
        char ltc_out[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses(btc_out, start_bytes, n, ADDR_BECH32, 1);
        fastk1_generate_addresses_for_coin(ltc_out, start_bytes, n, ADDR_BECH32, COIN_LTC, 1);

        /* Every BTC address should differ from LTC address */
        int all_diff = 1;
        for (int i = 0; i < n; i++) {
            if (strcmp(btc_out + i * ADDRESS_MAX_STR_LEN, ltc_out + i * ADDRESS_MAX_STR_LEN) == 0) {
                all_diff = 0; break;
            }
        }
        CHECK(all_diff, "coin-aware batch: LTC differs from BTC");
        CHECK(strncmp(ltc_out, "ltc1", 4) == 0, "coin-aware batch: LTC Bech32 starts with ltc1");
    }

    /* ---- Test 18: Coin-aware generation with all supported coins ---- */
    {
        uint8_t start_bytes[32] = {0};
        start_bytes[31] = 42;
        int n = 5;
        char btc_out[n * ADDRESS_MAX_STR_LEN];
        char ltc_out[n * ADDRESS_MAX_STR_LEN];
        char doge_out[n * ADDRESS_MAX_STR_LEN];
        char dash_out[n * ADDRESS_MAX_STR_LEN];
        char rvn_out[n * ADDRESS_MAX_STR_LEN];

        fastk1_generate_addresses_for_coin(btc_out, start_bytes, n, ADDR_BECH32, COIN_BTC, 1);
        fastk1_generate_addresses_for_coin(ltc_out, start_bytes, n, ADDR_BECH32, COIN_LTC, 1);
        fastk1_generate_addresses_for_coin(doge_out, start_bytes, n, ADDR_BECH32, COIN_DOGE, 1);
        fastk1_generate_addresses_for_coin(dash_out, start_bytes, n, ADDR_BECH32, COIN_DASH, 1);
        fastk1_generate_addresses_for_coin(rvn_out, start_bytes, n, ADDR_BECH32, COIN_RVN, 1);

        /* Check all different HRPs */
        CHECK(strncmp(btc_out, "bc1",  3) == 0, "BTC Bech32 starts with bc1");
        CHECK(strncmp(ltc_out, "ltc1", 4) == 0, "LTC Bech32 starts with ltc1");
        CHECK(strncmp(doge_out, "doge1", 5) == 0, "DOGE Bech32 starts with doge1");
        CHECK(strncmp(dash_out, "dash1", 5) == 0, "DASH Bech32 starts with dash1");
        CHECK(strncmp(rvn_out, "rvn1", 4) == 0, "RVN Bech32 starts with rvn1");

        /* Each coin's address should differ from others */
        int all_diff = 1;
        for (int i = 0; i < n; i++) {
            if (strcmp(btc_out + i * ADDRESS_MAX_STR_LEN, ltc_out + i * ADDRESS_MAX_STR_LEN) == 0) all_diff = 0;
            if (strcmp(btc_out + i * ADDRESS_MAX_STR_LEN, doge_out + i * ADDRESS_MAX_STR_LEN) == 0) all_diff = 0;
            if (strcmp(btc_out + i * ADDRESS_MAX_STR_LEN, rvn_out + i * ADDRESS_MAX_STR_LEN) == 0) all_diff = 0;
        }
        CHECK(all_diff, "all coin Bech32 addresses differ from each other");
    }

    /* ---- Test 19: fastk1_pubkey_to_address_for_coin with unknown coin (defaults to BTC) ---- */
    {
        char default_addr[ADDRESS_MAX_STR_LEN];
        char btc_addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_address_for_coin(default_addr, G_PUBKEY, ADDR_P2PKH, 999);
        fastk1_pubkey_to_address_for_coin(btc_addr, G_PUBKEY, ADDR_P2PKH, COIN_BTC);
        CHECK(strcmp(default_addr, btc_addr) == 0, "unknown coin defaults to BTC");
    }

    /* ---- Test 21: HASH160 of uncompressed G ---- */
    {
        uint8_t out[20];
        fastk1_hash160(out, G_PUBKEY_UNCOMP, 65);
        CHECK(memcmp(out, G_HASH160_UNCOMP, 20) == 0, "hash160 of G uncompressed matches");
    }

    /* ---- Test 22: Uncompressed pubkey auto-detected in pubkey_to_address ---- */
    {
        char comp_addr[ADDRESS_MAX_STR_LEN];
        char uncomp_addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_address(comp_addr, G_PUBKEY, ADDR_P2PKH);
        fastk1_pubkey_to_address(uncomp_addr, G_PUBKEY_UNCOMP, ADDR_P2PKH);
        CHECK(strcmp(comp_addr, uncomp_addr) != 0, "compressed vs uncompressed produce different P2PKH addresses");
        CHECK(strlen(uncomp_addr) >= 30 && strlen(uncomp_addr) <= 36, "uncompressed P2PKH length plausible");
    }

    /* ---- Test 23: Batch uncompressed addresses (ST) ---- */
    {
        uint8_t start_bytes[32] = {0};
        start_bytes[31] = 1;
        int n = 50;
        char batch_out[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses_ex(batch_out, start_bytes, n, ADDR_P2PKH, COIN_BTC, 1, 0);

        for (int i = 0; i < n; i++) {
            scalar k_i;
            uint8_t k_bytes[32] = {0};
            k_bytes[31] = 1 + i;
            scalar_from_bytes(&k_i, k_bytes);

            ge pt;
            ge_affine aff;
            uint8_t pk[65];
            ecmult_gen(&pt, &k_i);
            ge_to_affine(&aff, &pt);
            ge_serialize_uncompressed(pk, &aff);

            char single[ADDRESS_MAX_STR_LEN];
            fastk1_pubkey_to_address(single, pk, ADDR_P2PKH);

            char msg[64];
            sprintf(msg, "batch uncompressed address[%d] matches individual", i);
            CHECK(strcmp(batch_out + i * ADDRESS_MAX_STR_LEN, single) == 0, msg);
        }
    }

    /* ---- Test 24: Batch uncompressed MT matches ST ---- */
    {
        uint8_t start_bytes[32] = {0};
        start_bytes[31] = 50;
        int n = 200;
        char st_out[n * ADDRESS_MAX_STR_LEN];
        char mt_out[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses_ex(st_out, start_bytes, n, ADDR_P2PKH, COIN_BTC, 1, 0);
        fastk1_generate_addresses_ex(mt_out, start_bytes, n, ADDR_P2PKH, COIN_BTC, 4, 0);

        int ok = 1;
        for (int i = 0; i < n; i++)
            if (strcmp(st_out + i * ADDRESS_MAX_STR_LEN, mt_out + i * ADDRESS_MAX_STR_LEN) != 0) {
                ok = 0; break;
            }
        CHECK(ok, "MT uncompressed batch matches ST");
    }

    /* ---- Test 25: Uncompressed Bech32 ---- */
    {
        char comp_addr[ADDRESS_MAX_STR_LEN];
        char uncomp_addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_address(comp_addr, G_PUBKEY, ADDR_BECH32);
        fastk1_pubkey_to_address(uncomp_addr, G_PUBKEY_UNCOMP, ADDR_BECH32);
        CHECK(strcmp(comp_addr, uncomp_addr) != 0, "compressed vs uncompressed Bech32 differ");
    }

    /* ---- Test 26: WIF compressed BTC ---- */
    {
        uint8_t key[32] = {0}; key[31] = 1;
        char wif[74];
        fastk1_private_key_to_wif(wif, key, 1, COIN_BTC);
        CHECK(strlen(wif) == 52, "WIF compressed length 52");
        CHECK(wif[0] == 'K' || wif[0] == 'L', "WIF compressed starts with K/L");
    }

    /* ---- Test 27: WIF uncompressed BTC ---- */
    {
        uint8_t key[32] = {0}; key[31] = 1;
        char wif[74];
        fastk1_private_key_to_wif(wif, key, 0, COIN_BTC);
        CHECK(strlen(wif) == 51, "WIF uncompressed length 51");
        CHECK(wif[0] == '5', "WIF uncompressed starts with 5");
    }

    /* ---- Test 28: WIF compressed LTC ---- */
    {
        uint8_t key[32] = {0}; key[31] = 1;
        char wif[74];
        fastk1_private_key_to_wif(wif, key, 1, COIN_LTC);
        CHECK(wif[0] == 'T', "WIF LTC starts with T");
    }

    /* ---- Test 29: ETH address format ---- */
    {
        char addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_eth_address(addr, G_PUBKEY);
        CHECK(strncmp(addr, "0x", 2) == 0, "ETH starts with 0x");
        CHECK(strlen(addr) == 42, "ETH address length 42");
    }

    /* ---- Test 30: P2TR address format (BTC) ---- */
    {
        char addr[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_p2tr_address(addr, G_PUBKEY, COIN_BTC);
        CHECK(strncmp(addr, "bc1p", 4) == 0, "P2TR starts with bc1p");
        CHECK(strlen(addr) >= 58 && strlen(addr) <= 64, "P2TR length plausible");
    }

    /* ---- Test 31: P2TR different coins ---- */
    {
        char btc[ADDRESS_MAX_STR_LEN], ltc[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_p2tr_address(btc, G_PUBKEY, COIN_BTC);
        fastk1_pubkey_to_p2tr_address(ltc, G_PUBKEY, COIN_LTC);
        CHECK(strcmp(btc, ltc) != 0, "P2TR BTC != LTC");
        CHECK(strncmp(ltc, "ltc1p", 5) == 0, "P2TR LTC starts with ltc1p");
    }

    /* ---- Test 32: ETH different from P2PKH ---- */
    {
        char eth[ADDRESS_MAX_STR_LEN];
        char p2pkh[ADDRESS_MAX_STR_LEN];
        fastk1_pubkey_to_eth_address(eth, G_PUBKEY);
        fastk1_pubkey_to_address(p2pkh, G_PUBKEY, ADDR_P2PKH);
        CHECK(strcmp(eth, p2pkh) != 0, "ETH differs from P2PKH");
    }

    /* ---- Test 33: P2TR batch ST matches individual ---- */
    {
        uint8_t start_bytes[32] = {0}; start_bytes[31] = 1;
        int n = 20;
        char batch[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses_ex(batch, start_bytes, n, ADDR_P2TR, COIN_BTC, 1, 1);
        for (int i = 0; i < n; i++) {
            scalar k;
            uint8_t kbytes[32] = {0}; kbytes[31] = 1 + i;
            scalar_from_bytes(&k, kbytes);
            ge pt; ge_affine aff; uint8_t pk[33];
            ecmult_gen(&pt, &k);
            ge_to_affine(&aff, &pt);
            ge_serialize_compressed(pk, &aff);

            char single[ADDRESS_MAX_STR_LEN];
            fastk1_pubkey_to_p2tr_address(single, pk, COIN_BTC);
            char msg[64];
            sprintf(msg, "P2TR batch[%d] matches individual", i);
            CHECK(strcmp(batch + i * ADDRESS_MAX_STR_LEN, single) == 0, msg);
        }
    }

    /* ---- Test 34: P2TR batch MT matches ST ---- */
    {
        uint8_t start_bytes[32] = {0}; start_bytes[30] = 0x11; start_bytes[31] = 0x22;
        int n = 50;
        char st[n * ADDRESS_MAX_STR_LEN], mt[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses_ex(st, start_bytes, n, ADDR_P2TR, COIN_BTC, 1, 1);
        fastk1_generate_addresses_ex(mt, start_bytes, n, ADDR_P2TR, COIN_BTC, 4, 1);
        int ok = 1;
        for (int i = 0; i < n; i++)
            if (strcmp(st + i * ADDRESS_MAX_STR_LEN, mt + i * ADDRESS_MAX_STR_LEN) != 0) { ok = 0; break; }
        CHECK(ok, "P2TR MT matches ST");
    }

    /* ---- Test 35: ETH batch ST matches individual ---- */
    {
        uint8_t start_bytes[32] = {0}; start_bytes[31] = 1;
        int n = 20;
        char batch[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses_ex(batch, start_bytes, n, ADDR_ETH, COIN_ETH, 1, 1);
        for (int i = 0; i < n; i++) {
            scalar k;
            uint8_t kbytes[32] = {0}; kbytes[31] = 1 + i;
            scalar_from_bytes(&k, kbytes);
            ge pt; ge_affine aff; uint8_t pk[33];
            ecmult_gen(&pt, &k);
            ge_to_affine(&aff, &pt);
            ge_serialize_compressed(pk, &aff);
            char single[ADDRESS_MAX_STR_LEN];
            fastk1_pubkey_to_eth_address(single, pk);
            char msg[64];
            sprintf(msg, "ETH batch[%d] matches individual", i);
            CHECK(strcmp(batch + i * ADDRESS_MAX_STR_LEN, single) == 0, msg);
        }
    }

    /* ---- Test 36: ETH batch MT matches ST ---- */
    {
        uint8_t start_bytes[32] = {0}; start_bytes[30] = 0xAB; start_bytes[31] = 0xCD;
        int n = 50;
        char st[n * ADDRESS_MAX_STR_LEN], mt[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses_ex(st, start_bytes, n, ADDR_ETH, COIN_ETH, 1, 1);
        fastk1_generate_addresses_ex(mt, start_bytes, n, ADDR_ETH, COIN_ETH, 4, 1);
        int ok = 1;
        for (int i = 0; i < n; i++)
            if (strcmp(st + i * ADDRESS_MAX_STR_LEN, mt + i * ADDRESS_MAX_STR_LEN) != 0) { ok = 0; break; }
        CHECK(ok, "ETH MT matches ST");
    }

    /* ---- Test 20: P2SH batch MT 4-thread matches individual ---- */
    {
        uint8_t start_bytes[32] = {0};
        start_bytes[31] = 100;
        int n = 400;
        char mt_out[n * ADDRESS_MAX_STR_LEN];
        fastk1_generate_addresses(mt_out, start_bytes, n, ADDR_P2SH, 4);

        int ok = 1;
        scalar k_cur;
        uint8_t k_bytes[32] = {0};
        k_bytes[31] = 100;
        scalar_from_bytes(&k_cur, k_bytes);
        for (int i = 0; i < n; i++) {
            ge pt;
            ge_affine aff;
            uint8_t pk[33];
            ecmult_gen(&pt, &k_cur);
            ge_to_affine(&aff, &pt);
            ge_serialize_compressed(pk, &aff);

            char single[ADDRESS_MAX_STR_LEN];
            fastk1_pubkey_to_address(single, pk, ADDR_P2SH);

            if (strcmp(mt_out + i * ADDRESS_MAX_STR_LEN, single) != 0) {
                ok = 0; break;
            }
            if (i < n - 1) scalar_add_int(&k_cur, &k_cur, 1);
        }
        CHECK(ok, "P2SH MT batch (4 threads) matches individual");
    }

    /* ---- Test 37: Large batch ST (>CHUNK_SIZE) matches individual ---- */
    {
        uint8_t start_bytes[32] = {0};
        start_bytes[31] = 1;
        int n = 50000;
        char *batch_out = (char *)malloc((size_t)n * ADDRESS_MAX_STR_LEN);
        fastk1_generate_addresses(batch_out, start_bytes, n, ADDR_P2PKH, 1);

        int ok = 1;
        int first_bad = -1;
        scalar k_cur;
        uint8_t k_bytes[32] = {0};
        k_bytes[31] = 1;
        scalar_from_bytes(&k_cur, k_bytes);
        for (int i = 0; i < n; i++) {
            ge pt;
            ge_affine aff;
            uint8_t pk[33];
            ecmult_gen(&pt, &k_cur);
            ge_to_affine(&aff, &pt);
            ge_serialize_compressed(pk, &aff);

            char single[ADDRESS_MAX_STR_LEN];
            fastk1_pubkey_to_address(single, pk, ADDR_P2PKH);

            if (strcmp(batch_out + i * ADDRESS_MAX_STR_LEN, single) != 0) {
                ok = 0;
                first_bad = i;
                break;
            }
            if (i < n - 1) scalar_add_int(&k_cur, &k_cur, 1);
        }
        {
            char msg[64];
            sprintf(msg, "large batch[0..%d] all match individual", n - 1);
            CHECK(ok, msg);
            if (!ok) {
                char detail[64];
                sprintf(detail, "  first mismatch at i=%d", first_bad);
                printf("%s\n", detail);
            }
        }
        free(batch_out);
    }

    /* ---- Test 38: Large batch MT (>CHUNK_SIZE) matches ST ---- */
    {
        uint8_t start_bytes[32] = {0};
        start_bytes[31] = 1;
        int n = 50000;
        char *st_out = (char *)malloc((size_t)n * ADDRESS_MAX_STR_LEN);
        char *mt_out = (char *)malloc((size_t)n * ADDRESS_MAX_STR_LEN);
        fastk1_generate_addresses(st_out, start_bytes, n, ADDR_BECH32, 1);
        fastk1_generate_addresses(mt_out, start_bytes, n, ADDR_BECH32, 4);

        int ok = 1;
        int first_bad = -1;
        for (int i = 0; i < n; i++) {
            if (strcmp(st_out + i * ADDRESS_MAX_STR_LEN, mt_out + i * ADDRESS_MAX_STR_LEN) != 0) {
                ok = 0;
                first_bad = i;
                break;
            }
        }
        {
            char msg[64];
            sprintf(msg, "large batch MT[0..%d] matches ST", n - 1);
            CHECK(ok, msg);
            if (!ok) {
                char detail[64];
                sprintf(detail, "  first mismatch at i=%d", first_bad);
                printf("%s\n", detail);
            }
        }
        free(st_out);
        free(mt_out);
    }

    printf("address: %d/%d passed\n", passed, tests);
    return passed == tests ? 0 : 1;
}
