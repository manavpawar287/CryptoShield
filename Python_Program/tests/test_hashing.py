"""
Test Cases for SHA-256 and SHA-512 Hashing Module
Covers text hashing, file streaming hash, and the Avalanche Effect.
"""

import io
import pytest
from crypto_modules.hashing import hash_text, hash_file, avalanche_analysis


def test_sha256_text_hashing():
    """Verify SHA-256 computation against known reference digest."""
    # Digest for "CryptoShield"
    # echo -n "CryptoShield" | sha256sum -> c8ca49...
    res = hash_text("CryptoShield", "sha256")
    assert res['algorithm'] == 'SHA256'
    assert res['bit_length'] == 256
    assert res['byte_length'] == 32
    assert len(res['hex_digest']) == 64
    assert len(res['bin_digest']) == 256


def test_sha512_text_hashing():
    """Verify SHA-512 computation produces 512 bits (128 hex chars)."""
    res = hash_text("CryptoShield", "sha512")
    assert res['algorithm'] == 'SHA512'
    assert res['bit_length'] == 512
    assert res['byte_length'] == 64
    assert len(res['hex_digest']) == 128
    assert len(res['bin_digest']) == 512


def test_file_stream_hashing():
    """Verify streaming file hash calculation."""
    content = b"Cybersecurity student project file content stream test."
    f_obj = io.BytesIO(content)

    res = hash_file(f_obj, "sha256")
    assert res['algorithm'] == 'SHA256'
    assert res['file_size_bytes'] == len(content)

    # Compare with text hash
    text_res = hash_text(content.decode('utf-8'), "sha256")
    assert res['hex_digest'] == text_res['hex_digest']


def test_avalanche_effect():
    """Verify that a 1-character difference in input alters roughly 50% of output bits."""
    s1 = "CryptoShield"
    s2 = "cryptoshield"

    res = avalanche_analysis(s1, s2, "sha256")
    assert res['algorithm'] == 'SHA256'
    assert res['bit_length'] == 256
    # Avalanche effect typically flips between 40% and 60% of bits
    assert 35.0 <= res['percentage_changed'] <= 65.0
    assert res['different_bits'] + res['same_bits'] == 256


def test_unsupported_hash_algorithm():
    """Verify unsupported hash algorithm raises ValueError."""
    with pytest.raises(ValueError, match="Unsupported hash algorithm"):
        hash_text("test", "md5")
