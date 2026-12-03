"""fastk1 — fast secp256k1 sequential key generation on Apple M1.

Uses cffi (ABI mode) to load libfastk1.dylib and expose
sequential public key and address generation to Python.
"""

import os
import platform
from cffi import FFI

__version__ = "0.3.0"

# Platform-aware library extension
_suffix = '.dylib' if platform.system() == 'Darwin' else '.so'

# Look for libfastk1 alongside __init__.py (pip-installed with package_data),
# then fall back to the project root (editable installs), trying both suffixes.
_init_dir = os.path.dirname(os.path.abspath(__file__))
_lib_path = os.path.join(_init_dir, "libfastk1" + _suffix)
if not os.path.exists(_lib_path):
    _lib_path = os.path.join(os.path.dirname(os.path.dirname(_init_dir)),
                             "libfastk1" + _suffix)
if not os.path.exists(_lib_path):
    _lib_path = os.path.join(_init_dir, "libfastk1.dylib")
if not os.path.exists(_lib_path):
    _lib_path = os.path.join(_init_dir, "libfastk1.so")

_ffi = FFI()
_ffi.cdef("""
    void fastk1_generate(uint8_t *out, const uint8_t start_32bytes[32], int count);
    void fastk1_generate_mt(uint8_t *out, const uint8_t start_32bytes[32], int count, int num_threads);
    void fastk1_generate_ex(uint8_t *out, const uint8_t start_32bytes[32], int count, int compressed);
    void fastk1_generate_mt_ex(uint8_t *out, const uint8_t start_32bytes[32], int count, int num_threads, int compressed);
    void fastk1_generate_addresses(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int num_threads);
    void fastk1_generate_addresses_for_coin(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int coin, int num_threads);
    void fastk1_generate_addresses_ex(char *out, const uint8_t start_32bytes[32], int count, int addr_type, int coin, int num_threads, int compressed);
    void fastk1_pubkey_to_address(char *out, const uint8_t pubkey[33], int addr_type);
    void fastk1_pubkey_to_address_for_coin(char *out, const uint8_t pubkey[33], int addr_type, int coin);
    void fastk1_pubkey_to_p2tr_address(char *out, const uint8_t pubkey[33], int coin);
    void fastk1_pubkey_to_eth_address(char *out, const uint8_t pubkey[33]);
    void fastk1_private_key_to_wif(char *out, const uint8_t key_32bytes[32], int compressed, int coin);
    void fastk1_hash160(uint8_t out[20], const uint8_t *data, int len);
""")
_lib = _ffi.dlopen(_lib_path)

# Address type constants
ADDR_P2PKH = 0
ADDR_P2SH = 1
ADDR_BECH32 = 2

# Coin constants
COIN_BTC = 0
COIN_LTC = 1
COIN_DOGE = 2
COIN_DASH = 3
COIN_RVN = 4

_ADDR_TYPES = {'p2pkh': 0, 'p2sh': 1, 'bech32': 2, 'p2tr': 3, 'eth': 4}
_COINS = {'btc': 0, 'ltc': 1, 'doge': 2, 'dash': 3, 'rvn': 4, 'eth': 5}

_ADDRESS_MAX_STR_LEN = 74


def _resolve_addr_type(addr_type):
    if isinstance(addr_type, str):
        t = _ADDR_TYPES.get(addr_type.lower())
        if t is None:
            raise ValueError(f"unknown addr_type '{addr_type}'; use 'p2pkh', 'p2sh', 'bech32', 'p2tr', or 'eth'")
        return t
    return addr_type


def _resolve_coin(coin):
    if isinstance(coin, str):
        c = _COINS.get(coin.lower())
        if c is None:
            raise ValueError(f"unknown coin '{coin}'; use 'btc', 'ltc', 'doge', 'dash', 'rvn', or 'eth'")
        return c
    return coin


def generate(start_key: bytes, count: int, num_threads: int = 1,
             addr_type=None, coin='btc', compressed=True):
    """Generate keys or addresses for sequential private keys.

    Args:
        start_key: 32-byte big-endian private key to start from.
        count: Number of sequential keys to generate.
        num_threads: Threads for parallel generation (default 1).
        addr_type: None (default) returns raw pubkeys.
                   'p2pkh', 'p2sh', or 'bech32' returns address strings.
        coin: 'btc' (default), 'ltc', 'doge', 'dash', or 'rvn'.
        compressed: True for 33-byte compressed pubkeys (default),
                    False for 65-byte uncompressed.

    Returns:
        bytearray of count * 33 (or 65) pubkeys when addr_type is None,
        or list of count address strings when addr_type is specified.
    """
    if len(start_key) != 32:
        raise ValueError("start_key must be 32 bytes")
    if count < 0:
        raise ValueError("count must be non-negative")
    if count == 0:
        return bytearray() if addr_type is None else []

    if addr_type is not None:
        return generate_addresses(start_key, count, addr_type=addr_type,
                                  coin=coin, num_threads=num_threads,
                                  compressed=compressed)

    pk_stride = 33 if compressed else 65
    start_buf = bytearray(start_key)
    start = _ffi.from_buffer("uint8_t[]", start_buf)
    out = _ffi.new("uint8_t[]", count * pk_stride)
    cflag = 1 if compressed else 0
    if num_threads > 1:
        _lib.fastk1_generate_mt_ex(out, start, count, num_threads, cflag)
    else:
        _lib.fastk1_generate_ex(out, start, count, cflag)
    return bytearray(_ffi.buffer(out, count * pk_stride))


def generate_addresses(start_key: bytes, count: int, *,
                       addr_type='p2pkh', coin='btc', num_threads=1,
                       compressed=True):
    """Generate address strings for sequential private keys.

    Args:
        start_key: 32-byte big-endian private key to start from.
        count: Number of sequential keys to generate.
        addr_type: 'p2pkh' (default), 'p2sh', or 'bech32'.
        coin: 'btc' (default), 'ltc', 'doge', 'dash', or 'rvn'.
        num_threads: Threads for parallel generation (default 1).
        compressed: True for compressed pubkeys (default), False for uncompressed.

    Returns:
        list of count address strings.
    """
    if len(start_key) != 32:
        raise ValueError("start_key must be 32 bytes")
    if count < 0:
        raise ValueError("count must be non-negative")
    if count == 0:
        return []

    at = _resolve_addr_type(addr_type)
    c = _resolve_coin(coin)

    start_buf = bytearray(start_key)
    start = _ffi.from_buffer("uint8_t[]", start_buf)
    out = _ffi.new("char[]", count * _ADDRESS_MAX_STR_LEN)

    _lib.fastk1_generate_addresses_ex(out, start, count, at, c, num_threads,
                                      1 if compressed else 0)

    raw = bytes(_ffi.buffer(out, count * _ADDRESS_MAX_STR_LEN))
    return [raw[i * _ADDRESS_MAX_STR_LEN:(i + 1) * _ADDRESS_MAX_STR_LEN].rstrip(b'\x00').decode('ascii')
            for i in range(count)]

