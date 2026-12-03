#ifndef KECCAK_H
#define KECCAK_H

#include <stdint.h>

/* Compute keccak-256 (Ethereum flavor, 0x01 padding, 32-byte output). */
void keccak256(uint8_t out[32], const uint8_t *data, int len);

#endif
