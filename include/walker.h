#ifndef WALKER_H
#define WALKER_H

#include "scalar.h"
#include "group.h"

/* Walk forward from start*G, generating count sequential points via
 * repeated mixed addition (Jacobian + affine G).
 * points[0..count-1] must be pre-allocated. */
void walker_walk(ge *points, const scalar *start, int count);

/* Generate count compressed public keys (33 bytes each) for the sequential
 * keys: start, start+1, ..., start+count-1.
 * out must have space for count * 33 bytes.
 * Internally processed in chunks to limit memory and stack use. */
void walker_gen_keys(uint8_t *out, const scalar *start, int count);

/* Generate count public keys for sequential keys, with selectable output format.
 * compressed: 1 = 33-byte compressed keys (0x02/0x03), 0 = 65-byte uncompressed (0x04).
 * out must have space for count * (compressed ? 33 : 65) bytes. */
void walker_gen_keys_ex(uint8_t *out, const scalar *start, int count, int compressed);

/* Multi-threaded version. Splits the work across num_threads threads.
 * Each thread independently computes its sub-range.
 * For num_threads <= 1, falls back to walker_gen_keys. */
void walker_gen_keys_mt(uint8_t *out, const scalar *start, int count, int num_threads);

/* Multi-threaded version with output format selection. */
void walker_gen_keys_mt_ex(uint8_t *out, const scalar *start, int count, int num_threads, int compressed);

#endif /* WALKER_H */
