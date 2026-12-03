#ifndef BINDINGS_H
#define BINDINGS_H

#include <stdint.h>
#include "fastk1.h"

/* Generate count compressed public keys (33 bytes each) for the sequential
 * private keys starting from start_32bytes (big-endian, 32 bytes).
 * out must have space for count * 33 bytes. */
void fastk1_generate(uint8_t *out, const uint8_t start_32bytes[32], int count);

/* Multi-threaded version. num_threads specifies the number of threads to use.
 * num_threads <= 1 falls back to fastk1_generate. */
void fastk1_generate_mt(uint8_t *out, const uint8_t start_32bytes[32], int count, int num_threads);

/* Extended versions with compressed/uncompressed flag (1 = 33-byte, 0 = 65-byte). */
void fastk1_generate_ex(uint8_t *out, const uint8_t start_32bytes[32], int count, int compressed);
void fastk1_generate_mt_ex(uint8_t *out, const uint8_t start_32bytes[32], int count, int num_threads, int compressed);

/* Generate addresses for sequential private keys.
 * out must be count * 74 bytes. Each address is a NUL-terminated string
 * at out[i * 74]. addr_type: 0=P2PKH, 1=P2SH, 2=BECH32. coin: 0=BTC, 1=LTC,
 * 2=DOGE, 3=DASH, 4=RVN. num_threads <= 1 for single-threaded. */
void fastk1_generate_addresses(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int num_threads);
void fastk1_generate_addresses_for_coin(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int coin, int num_threads);
void fastk1_generate_addresses_ex(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int coin, int num_threads, int compressed);

/* Convert a pubkey to an address string. Auto-detects compressed/uncompressed
 * (0x04 prefix = 65-byte uncompressed, else 33-byte compressed).
 * out must be at least 74 bytes. */
void fastk1_pubkey_to_address(char *out, const uint8_t pubkey[33], int addr_type);
void fastk1_pubkey_to_address_for_coin(char *out, const uint8_t pubkey[33], int addr_type, int coin);

/* Compute HASH160 = RIPEMD160(SHA256(data)). */
void fastk1_hash160(uint8_t out[20], const uint8_t *data, int len);

#endif /* BINDINGS_H */
