<p align="center">
  <img src="brand/logo-k1-fast-e-ice.svg" width="150" alt="fastk1 logo">
</p>

<h1 align="center">fastk1</h1>

<p align="center">
  <b>Fast secp256k1 sequential key &amp; address generation in portable C — no dependencies</b><br>
  Python bindings included. Built for Apple Silicon, runs everywhere.
</p>

<p align="center">
  <code>pip install fastk1</code>
</p>

<p align="center">
  <a href="https://pypi.org/project/fastk1/"><img src="https://img.shields.io/pypi/v/fastk1" alt="PyPI"></a>
  <a href="https://github.com/adkidlabs/fastsecp256k1/actions/workflows/test.yml"><img src="https://github.com/adkidlabs/fastsecp256k1/actions/workflows/test.yml/badge.svg" alt="tests"></a>
  <a href="https://pypi.org/project/fastk1/"><img src="https://img.shields.io/pypi/pyversions/fastk1" alt="Python"></a>
  <img src="https://img.shields.io/badge/platform-macOS%20arm64%20%7C%20Linux%20x86--64%20%7C%20aarch64-2d333b" alt="platform">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT"></a>
</p>

---

## Why it's fast

Three ideas, each measured — not claimed:

| # | Idea | Measured |
|---|------|:---:|
| 1 | **Sequential walking** — for consecutive keys you never need a scalar multiplication: from `start·G` every next public key is one mixed addition (`P += G`). One full scalar mul per 16384-key chunk. | foundation |
| 2 | **Montgomery batch inversion** — one field inversion per 2048 keys instead of ~255 squarings per key. | **9.6×** |
| 3 | **Fused keygen + hashing** — each worker generates *and* hashes its own sub-range, so SHA-256/RIPEMD-160 never serialize behind key generation. | **3.7×** |

> **~3.0M keys/s single-core · ~10.7M/s on 4 threads** (Apple M1 Pro)

## Quick start

```python
from fastk1 import generate, generate_addresses

# 5 compressed public keys starting from private key 1 (big-endian)
keys = generate(b'\x00' * 31 + b'\x01', 5)                    # bytearray, 5 × 33 bytes

# P2PKH addresses for the same keys
addrs = generate_addresses(b'\x00' * 31 + b'\x01', 5, addr_type='p2pkh')

# Bech32 addresses for Litecoin, 4 threads
addrs = generate_addresses(b'\xaa' * 32, 50000,
                           addr_type='bech32', coin='ltc', num_threads=4)
```

## Benchmarks

Measured on this project's own benchmark binaries (`make bench`) — no cherry-picking:

| Stage | Keys/s |
|---|---:|
| Python, 1 core (pre-C baseline) | 0.10M |
| C walker, single-threaded hashing | 1.57M |
| C walker, fused MT + bloom prefilter | 5.9M |
| Full scanner, C++ (M1 Pro, 8 threads) | 10.4M |
| Full scanner, Metal GPU (16 groups) | **12.2M** |

Reproduce with `make bench`; timings taken on Apple M1 Pro (10 cores), CPython 3.11, default `make` flags.

## Supported address types

| Type | Description | Example prefix |
|------|-------------|----------------|
| P2PKH | Legacy (1xxx) | `1` |
| P2SH | Nested segwit (3xxx) | `3` |
| Bech32 | Native segwit (bc1...) | `bc1` |

---

<details>
<summary><b>Test vectors</b></summary>

- G compressed HASH160: `751e76e8199196d454941c45d1b3a323f1433bd6`
- G P2PKH address: `1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH`
- G Bech32 (P2WPKH) address: `bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5` (canonical BIP-173 vector)
- G P2SH-P2WPKH address: `3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN`

</details>

<details>
<summary><b>Supported coins</b></summary>

| Coin | P2PKH prefix | P2SH prefix | Bech32 HRP |
|------|:---:|:---:|:---:|
| Bitcoin | 0x00 | 0x05 | `bc` |
| Litecoin | 0x30 | 0x32 | `ltc` |
| Dogecoin | 0x1e | 0x16 | `doge` |
| Dash | 0x4c | 0x10 | `dash` |
| Ravencoin | 0x3c | 0x7a | `rvn` |

</details>

<details>
<summary><b>C API</b></summary>

```c
#include "address.h"

uint8_t start[32] = {0};
start[31] = 1;

/* 1000 compressed P2PKH addresses (2 threads) */
char addrs[1000 * ADDRESS_MAX_STR_LEN];
fastk1_generate_addresses(addrs, start, 1000, ADDR_P2PKH, 2);

/* Single pubkey -> address */
char addr[ADDRESS_MAX_STR_LEN];
fastk1_pubkey_to_address(addr, pubkey33, ADDR_BECH32);
```

</details>

<details>
<summary><b>How it works</b></summary>

```
├── include/         # C headers
│   ├── field.h      # Field arithmetic (all inline)
│   ├── group.h      # Point operations
│   ├── scalar.h     # Scalar arithmetic
│   ├── ecmult.h     # wNAF multiplication
│   ├── walker.h     # Sequential key walker
│   ├── address.h    # Address encoding (P2PKH, P2SH, Bech32)
│   └── fastk1.h     # Curve & coin constants
├── src/             # C sources (self-contained: SHA-256, RIPEMD-160, keccak included)
├── python/fastk1/   # cffi bindings (ABI mode, zero-copy buffers)
├── tests/           # 393 C tests + pytest integration tests
└── bench/           # bench_walker, bench_mt, bench_address, bench_scaling
```

The hot loop uses Jacobian coordinates with mixed addition (Jacobian + affine G); pubkey
serialization uses batch Montgomery inversion for affine conversion. Address encoding:
HASH160 (RIPEMD-160 over SHA-256), Base58Check, and BIP-173 Bech32 — all self-contained,
no external dependencies.

</details>

<details>
<summary><b>Building & testing</b></summary>

```sh
make            # library + test binaries
make test       # all C tests
make bench      # benchmarks
python -m pip install .            # builds the C library, then installs
python -m pip install .[test]
pytest tests/ -q                   # Python-level tests
```

Requirements: a C compiler (clang/gcc), make, Python 3.8+, cffi. macOS (arm64 tuned) and
Linux x86_64/aarch64.

</details>

<details>
<summary><b>Responsible use</b></summary>

This is a research and education tool for benchmarking sequential secp256k1 key derivation —
useful for performance work, protocol study, and CTF-style puzzles. It is not a wallet, and it
is not intended for accessing funds or data you do not own. Use responsibly and in accordance
with your local laws.

</details>

---

<p align="center">
  <a href="HISTORY.md">The full optimization log</a> ·
  <a href="https://pypi.org/project/fastk1/">PyPI</a> ·
  <a href="LICENSE">MIT License</a>
</p>
