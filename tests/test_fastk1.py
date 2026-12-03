"""Integration tests for the Python fastk1 bindings (pytest).

Note on byte order: the C library reads the 32-byte start key as BIG-endian,
so private key 1 is b"\\x00"*31 + b"\\x01" (the stale examples in older docs
had this reversed).
"""

import pytest

from fastk1 import generate, generate_addresses

START_ONE = b"\x00" * 31 + b"\x01"  # big-endian private key 1

G_COMPRESSED = bytes.fromhex(
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
)
G2_COMPRESSED = bytes.fromhex(
    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
)
G_P2PKH = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"
G_BECH32 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"   # canonical BIP-173 vector
G_P2SH = "3JvL6Ymt8MVWiCNHC7oWU6nLeHNJKLZGLN"


def test_generate_output_length():
    keys = generate(START_ONE, 5)
    assert len(keys) == 5 * 33


def test_first_pubkeys_match_known_points():
    keys = generate(START_ONE, 2)
    assert bytes(keys[0:33]) == G_COMPRESSED
    assert bytes(keys[33:66]) == G2_COMPRESSED
    assert keys[0] == 0x02  # even-y prefix for G


def test_count_zero():
    assert len(generate(START_ONE, 0)) == 0
    assert generate_addresses(START_ONE, 0) == []


def test_all_prefixes_valid():
    keys = generate(START_ONE, 100)
    assert all(keys[i * 33] in (0x02, 0x03) for i in range(100))


def test_address_vectors_for_g():
    assert generate_addresses(START_ONE, 1, addr_type="p2pkh")[0] == G_P2PKH
    assert generate_addresses(START_ONE, 1, addr_type="bech32")[0] == G_BECH32
    assert generate_addresses(START_ONE, 1, addr_type="p2sh")[0] == G_P2SH


def test_large_batch_matches_single_key_at_boundaries():
    addrs = generate(START_ONE, 50000, addr_type="p2pkh")
    assert len(addrs) == 50000
    for i in [0, 1, 16383, 16384, 16385, 32767, 32768, 49999]:
        ref = generate((1 + i).to_bytes(32, "big"), 1, addr_type="p2pkh")[0]
        assert addrs[i] == ref


def test_multithread_matches_singlethread():
    st = generate(START_ONE, 4096)
    mt = generate(START_ONE, 4096, num_threads=4)
    assert bytes(st) == bytes(mt)


def test_invalid_input_raises():
    with pytest.raises(ValueError):
        generate(b"\x01", 5)  # wrong length
    with pytest.raises(ValueError):
        generate(START_ONE, -1)  # negative count
    with pytest.raises(ValueError):
        generate_addresses(START_ONE, 5, addr_type="nope")
    with pytest.raises(ValueError):
        generate_addresses(START_ONE, 5, coin="nope")
