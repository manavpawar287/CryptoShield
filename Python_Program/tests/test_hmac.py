"""
Test Cases for HMAC-SHA256 Authentication Module
Covers digest calculation, authentic verification, tampered message detection,
and wrong key handling.
"""

import pytest
from crypto_modules.hmac_authentication import (
    generate_hmac_key, compute_hmac, verify_hmac
)


def test_hmac_key_generation():
    """Verify HMAC secret key generation produces 256-bit hexadecimal string."""
    key = generate_hmac_key()
    assert len(key) == 64  # 32 bytes in hex = 64 characters


def test_hmac_computation_and_successful_verification():
    """Verify HMAC computation and constant-time verification."""
    message = "Transaction: Transfer $500 to Account 12345"
    key = generate_hmac_key()

    computed = compute_hmac(message, key, 'sha256')
    assert computed['algorithm'] == 'HMAC-SHA256'
    assert len(computed['hmac_digest']) == 64

    verif = verify_hmac(message, key, computed['hmac_digest'], 'sha256')
    assert verif['is_authentic'] is True
    assert verif['verdict'] == "Authentic"


def test_hmac_tampered_message_detection():
    """Verify modified message is detected and rejected."""
    original_message = "Transfer $100"
    tampered_message = "Transfer $1,000,000"
    key = generate_hmac_key()

    computed = compute_hmac(original_message, key, 'sha256')

    # Verify against altered message
    verif = verify_hmac(tampered_message, key, computed['hmac_digest'], 'sha256')
    assert verif['is_authentic'] is False
    assert verif['verdict'] == "Tampered / Invalid"


def test_hmac_wrong_secret_key():
    """Verify verification fails when wrong secret key is used."""
    message = "Authenticated payload"
    key1 = generate_hmac_key()
    key2 = generate_hmac_key()

    computed = compute_hmac(message, key1, 'sha256')
    verif = verify_hmac(message, key2, computed['hmac_digest'], 'sha256')
    assert verif['is_authentic'] is False


def test_hmac_empty_input_errors():
    """Verify proper errors on empty message or key."""
    with pytest.raises(ValueError, match="Message cannot be empty"):
        compute_hmac("", "mykey")
    with pytest.raises(ValueError, match="Secret key cannot be empty"):
        compute_hmac("msg", "")
