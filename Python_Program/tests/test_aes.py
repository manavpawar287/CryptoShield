"""
Test Cases for AES-256-GCM Symmetric Encryption Module
Covers key generation, valid encryption/decryption, wrong key handling,
tampered ciphertext detection, and nonce uniqueness.
"""

import pytest
from crypto_modules.aes_encryption import (
    generate_aes_key, parse_aes_key, encrypt_aes_gcm, decrypt_aes_gcm
)


def test_aes_key_generation():
    """Verify AES key generation yields 256 bits (32 bytes) in Hex and Base64."""
    key_info = generate_aes_key()
    assert key_info['bits'] == 256
    assert key_info['bytes'] == 32
    assert len(key_info['hex']) == 64
    assert len(key_info['base64']) == 44

    # Verify key can be parsed
    parsed = parse_aes_key(key_info['hex'])
    assert len(parsed) == 32
    parsed_b64 = parse_aes_key(key_info['base64'])
    assert parsed == parsed_b64


def test_aes_encryption_and_decryption_success():
    """Verify full roundtrip AES-256-GCM encryption and decryption."""
    plaintext = "Confidential Cybersecurity Assessment Report 2026"
    key_dict = generate_aes_key()

    result = encrypt_aes_gcm(plaintext, key_dict['hex'])
    assert result['algorithm'] == 'AES-256-GCM'
    assert 'combined_base64' in result
    assert len(result['nonce_hex']) == 24  # 12 bytes = 24 hex chars
    assert len(result['tag_hex']) == 32    # 16 bytes = 32 hex chars

    dec_result = decrypt_aes_gcm(result['combined_base64'], key_dict['hex'])
    assert dec_result['status'] == 'success'
    assert dec_result['plaintext'] == plaintext
    assert dec_result['verified_integrity'] is True


def test_aes_nonce_uniqueness():
    """Verify encrypting identical plaintext twice produces different nonces and ciphertexts."""
    plaintext = "Identical message test"
    key = generate_aes_key()['hex']

    enc1 = encrypt_aes_gcm(plaintext, key)
    enc2 = encrypt_aes_gcm(plaintext, key)

    assert enc1['nonce_hex'] != enc2['nonce_hex'], "Nonce must never be reused!"
    assert enc1['combined_base64'] != enc2['combined_base64']


def test_aes_incorrect_key_rejection():
    """Verify decryption fails when an incorrect key is provided."""
    plaintext = "Secret credentials"
    key1 = generate_aes_key()['hex']
    key2 = generate_aes_key()['hex']

    enc = encrypt_aes_gcm(plaintext, key1)
    with pytest.raises(ValueError, match="Authentication tag verification failed"):
        decrypt_aes_gcm(enc['combined_base64'], key2)


def test_aes_tampered_ciphertext_rejection():
    """Verify that tampering with ciphertext triggers GCM tag authentication failure."""
    import base64
    plaintext = "Financial transfer authorization: $10,000"
    key = generate_aes_key()['hex']
    enc = encrypt_aes_gcm(plaintext, key)

    # Tamper with combined payload bytes
    raw_payload = bytearray(base64.b64decode(enc['combined_base64']))
    raw_payload[-1] ^= 0x01  # Flip 1 bit in ciphertext/tag
    tampered_b64 = base64.b64encode(raw_payload).decode('utf-8')

    with pytest.raises(ValueError, match="Authentication tag verification failed"):
        decrypt_aes_gcm(tampered_b64, key)


def test_aes_associated_data_protection():
    """Verify Associated Authenticated Data (AAD) integrity enforcement."""
    plaintext = "Packet payload"
    key = generate_aes_key()['hex']
    aad = "sender=Alice;receiver=Bob"

    enc = encrypt_aes_gcm(plaintext, key, associated_data=aad)
    
    # Decrypt with matching AAD succeeds
    dec = decrypt_aes_gcm(enc['combined_base64'], key, associated_data=aad)
    assert dec['plaintext'] == plaintext

    # Decrypt with altered AAD fails
    with pytest.raises(ValueError, match="Authentication tag verification failed"):
        decrypt_aes_gcm(enc['combined_base64'], key, associated_data="sender=Eve;receiver=Bob")


def test_aes_invalid_key_format():
    """Verify error on malformed key input."""
    with pytest.raises(ValueError, match="Invalid AES key length"):
        parse_aes_key("tooshort")
