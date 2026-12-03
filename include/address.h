#ifndef ADDRESS_H
#define ADDRESS_H

#include "fastk1.h"

/* Maximum length of an encoded address string including NUL terminator. */
#define ADDRESS_MAX_STR_LEN 74

/* Compute HASH160 = RIPEMD160(SHA256(data)). len is typically 33 (compressed pubkey).
 * out must hold 20 bytes. */
void fastk1_hash160(uint8_t out[20], const uint8_t *data, int len);

/* Convert a pubkey to an address string (BTC defaults).
 * Auto-detects: pubkey[0]==0x04 → 65-byte uncompressed, else 33-byte compressed.
 * out must be at least ADDRESS_MAX_STR_LEN bytes. */
void fastk1_pubkey_to_address(char *out, const uint8_t pubkey[33], int addr_type);

/* Convert with explicit coin (COIN_BTC, COIN_LTC, etc.)
 * Auto-detects compressed/uncompressed from pubkey[0]. */
void fastk1_pubkey_to_address_for_coin(char *out, const uint8_t pubkey[33], int addr_type, int coin);

/* Batch generate addresses for sequential private keys (BTC defaults, compressed).
 * out must be count * ADDRESS_MAX_STR_LEN bytes.
 * Each address is a NUL-terminated string.
 * num_threads: 0 or 1 for single-threaded. */
void fastk1_generate_addresses(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int num_threads);

/* Batch generate with explicit coin (compressed keys) */
void fastk1_generate_addresses_for_coin(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int coin, int num_threads);

/* Batch generate with explicit coin + compressed flag.
 * compressed: 1 = 33-byte compressed pubkeys, 0 = 65-byte uncompressed. */
void fastk1_generate_addresses_ex(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int coin, int num_threads, int compressed);

/* ---------- WIF private key export ---------- */

/* Export a private key as Wallet Import Format (WIF).
 * out must be at least 52 bytes. compressed: 1 adds 0x01 suffix for compressed keys.
 * coin: COIN_BTC (0x80 prefix), COIN_LTC (0xB0), COIN_DOGE (0x9E), COIN_DASH (0xCC), COIN_RVN (0x80). */
void fastk1_private_key_to_wif(char *out, const uint8_t key_32bytes[32], int compressed, int coin);

/* ---------- Ethereum address ---------- */

/* Convert a compressed or uncompressed pubkey to an Ethereum address (0x-prefixed hex).
 * Auto-detects: pubkey[0]==0x04 → 65-byte uncompressed, else 33-byte compressed.
 * out must be at least 43 bytes (0x + 40 hex chars + NUL). */
void fastk1_pubkey_to_eth_address(char *out, const uint8_t pubkey[33]);

/* ---------- P2TR (Taproot) address ---------- */

/* Convert a compressed pubkey to a P2TR (Taproot) address.
 * Uses key-path-only spend with tagged hash tweak.
 * out must be at least ADDRESS_MAX_STR_LEN bytes.
 * coin: COIN_BTC, COIN_LTC, etc. for Bech32m HRP. */
void fastk1_pubkey_to_p2tr_address(char *out, const uint8_t pubkey[33], int coin);

#endif /* ADDRESS_H */
