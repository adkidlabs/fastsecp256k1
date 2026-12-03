#ifndef FASTK1_H
#define FASTK1_H

#include <stdint.h>
#include <stddef.h>

/* secp256k1 curve constants */
#define SECP256K1_P  "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"
#define SECP256K1_N  "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"
#define SECP256K1_GX "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"
#define SECP256K1_GY "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"

/* Address types matching iceland2k14 */
#define ADDR_P2PKH   0
#define ADDR_P2SH    1
#define ADDR_BECH32  2  /* P2WPKH (native segwit v0) */
#define ADDR_P2TR    3  /* P2TR (taproot, segwit v1) */
#define ADDR_ETH     4  /* Ethereum address (keccak256) */

/* Coin types matching iceland2k14 */
#define COIN_BTC  0
#define COIN_LTC  1
#define COIN_DOGE 2
#define COIN_DASH 3
#define COIN_RVN  4
#define COIN_ETH  5  /* Ethereum (same key curve, different address format) */

/* Compressed/uncompressed pubkey lengths */
#define PUBKEY_COMPRESSED_LEN   33
#define PUBKEY_UNCOMPRESSED_LEN 65
#define HASH160_LEN             20

#endif /* FASTK1_H */
