# fastsecp256k1 — Build Progress

## Goal
Open-source C library for secp256k1 on Apple M1 Pro, specialized for sequential key generation. Target: beat iceland2k14's 3.49M keys/s.

## Current Performance
- **Single-core (ST):** ~2.97M keys/s — **near target**
- **Multi-core (MT, 4 threads):** ~10.7M keys/s
- **Address generation (ST):** ~299K addrs/s
- **Library size:** 84KB dylib

## Architecture
- **Language:** C (ARM64 native, Apple clang)
- **Limb layout:** 4×64 little-endian
- **Coordinates:** Jacobian internal, batch affine export
- **Python wrapper:** cffi (ABI mode) for zero-copy buffer passing
- **Threading:** pthreads with independent per-thread chunk computation
- **Addresses supported:** P2PKH (legacy), P2SH-P2WPKH (nested segwit), Bech32 (native segwit)
- **Coins supported:** BTC, LTC, DOGE, DASH, RVN

## Implementation Status

| Phase | Module | Status |
|---|---|---|
| **0** | `field.c`/`field.h` | ✅ All field ops static inline `ALWAYS_INLINE`, 12 tests pass |
| **1** | `group.c`/`group.h` | ✅ Point ops + batch affine + serialization, 15 tests pass |
| **2** | `scalar.c`/`ecmult.c` | ✅ wNAF + precomputed G-table, 43 tests pass |
| **3** | `walker.c`/`walker.h` | ✅ ST + MT (pthreads), 31 tests pass |
| **4** | `bindings.c`/Python | ✅ CFFI exports + `fastk1.generate(start, count, threads=1)` |
| **5** | Parallel scaling | ✅ `walker_gen_keys_mt`, verified 4-thread correctness |
| **6** | Address encoding | ✅ HASH160, Base58, Base58Check, Bech32; **180 tests pass** |
| **7** | P2SH addresses | ✅ Nested segwit (P2SH-P2WPKN) encoding |
| **8** | Multi-coin support | ✅ Per-coin version bytes and Bech32 HRPs for BTC/LTC/DOGE/DASH/RVN |
| **9** | Python address API | ✅ `generate(addr_type=...)` + `generate_addresses(coin=...)` |

## Key Optimizations
1. All field operations `static inline __attribute__((always_inline))` — zero function call overhead
2. `walker_mixed_add_raw` inlined in walker.c — eliminates `ge_mixed_add_raw` call in hot loop
3. `-funroll-loops` compiler flag — inner 4×4 product loops fully unrolled
4. `-flto` link-time optimization
5. CHUNK_SIZE=16384 — fits M1 L2 cache, minimizes batch-inversion calls
6. Infinity-edge-case handling in walker_mixed_add_raw for N*G = O

## Bug Fixes
- **Stack overflow (SIGBUS):** `__builtin_alloca` in `ge_batch_to_affine` (~1.5MB per call × 4 threads) exceeded macOS 8MB per-thread stack. Replaced with `malloc`/`free`.
- **Alloca in `fe_batch_inv`:** Converted `__builtin_alloca` to `malloc`/`free` for consistency.
- **RIPEMD-160:** Custom unrolled compression had **wrong shift values** in right-line rounds 2–5. Replaced with exact **Bosselaers reference implementation**.

## Threading Design
- `walker_gen_keys_mt(out, start, count, num_threads)` — splits range evenly
- Each thread independently runs the ST `walker_gen_keys` on its sub-range
- Output assembled in correct order (contiguous buffers per thread)
- Falls back to ST for small counts (<256 keys per thread)

## Python API
```python
from fastk1 import generate, generate_addresses

# Keys only (backward compatible)
keys = generate(b'\\x01' + b'\\x00' * 31, 5)          # bytearray

# Addresses with type and coin
addrs = generate(b'\\x01' + b'\\x00' * 31, 5,
                 addr_type='p2pkh')                     # list of strings

# Named function
addrs = generate_addresses(b'\\x01' + b'\\x00' * 31, 5,
                           addr_type='bech32',
                           coin='ltc',
                           num_threads=4)
```
