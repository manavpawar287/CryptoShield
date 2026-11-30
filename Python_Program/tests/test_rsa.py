"""
Test Cases for RSA-2048 Asymmetric Cryptography and Hybrid Cryptography
Covers keypair generation, OAEP encryption/decryption, wrong key handling,
message size limits, and hybrid envelope encryption.
"""

import pytest
from crypto_modules.rsa_encryption import (
    generate_rsa_keypair, encrypt_rsa_oaep, decrypt_rsa_oaep,
    hybrid_encrypt, hybrid_decrypt
)


def test_rsa_keypair_generation():
    """Verify RSA-2048 keypair generation and standard PEM headers."""
    keys = generate_rsa_keypair(2048)
    assert keys['key_size_bits'] == 2048
    assert "BEGIN PUBLIC KEY" in keys['public_key_pem']
    assert "BEGIN PRIVATE KEY" in keys['private_key_pem']
    assert keys['max_oaep_bytes'] == 190


def test_rsa_oaep_encryption_and_decryption_success():
    """Verify RSA-2048-OAEP-SHA256 encryption and decryption roundtrip."""
    keys = generate_rsa_keypair(2048)
    message = "Secret session key or password"

    enc = encrypt_rsa_oaep(message, keys['public_key_pem'])
    assert enc['algorithm'] == 'RSA-2048-OAEP-SHA256'
    assert 'ciphertext_base64' in enc

    dec = decrypt_rsa_oaep(enc['ciphertext_base64'], keys['private_key_pem'])
    assert dec['status'] == 'success'
    assert dec['plaintext'] == message


def test_rsa_incorrect_private_key_rejection():
    """Verify decryption fails when ciphertext is decrypted with wrong private key."""
    keys1 = generate_rsa_keypair(2048)
    keys2 = generate_rsa_keypair(2048)
    message = "Top secret"

    enc = encrypt_rsa_oaep(message, keys1['public_key_pem'])

    with pytest.raises(ValueError, match="RSA Decryption failed"):
        decrypt_rsa_oaep(enc['ciphertext_base64'], keys2['private_key_pem'])


def test_rsa_oaep_message_size_limit():
    """Verify that messages exceeding 190 bytes are rejected with educational explanation."""
    keys = generate_rsa_keypair(2048)
    long_message = "A" * 200  # 200 bytes exceeds 190 bytes

    with pytest.raises(ValueError, match="exceeds the RSA-OAEP limit"):
        encrypt_rsa_oaep(long_message, keys['public_key_pem'])


def test_hybrid_cryptography_large_payload():
    """Verify Hybrid Cryptography (AES-GCM + RSA-OAEP) encrypts large arbitrary data."""
    keys = generate_rsa_keypair(2048)
    large_payload = "Cybersecurity Database Dump: " + ("Large Payload Content. " * 50)

    # Hybrid Encrypt
    hybrid_res = hybrid_encrypt(large_payload, keys['public_key_pem'])
    assert 'envelope_b64' in hybrid_res

    # Hybrid Decrypt
    hybrid_dec = hybrid_decrypt(hybrid_res['envelope_b64'], keys['private_key_pem'])
    assert hybrid_dec['status'] == 'success'
    assert hybrid_dec['plaintext'] == large_payload
    assert hybrid_dec['verified_integrity'] is True


def test_hybrid_wrong_private_key():
    """Verify Hybrid Decryption fails when the wrong private key is used."""
    keys1 = generate_rsa_keypair(2048)
    keys2 = generate_rsa_keypair(2048)
    payload = "Confidential data"

    hybrid_res = hybrid_encrypt(payload, keys1['public_key_pem'])

    with pytest.raises(ValueError, match="RSA Decryption failed"):
        hybrid_decrypt(hybrid_res['envelope_b64'], keys2['private_key_pem'])
