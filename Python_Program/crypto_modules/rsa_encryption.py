"""
RSA-2048 Asymmetric Encryption and Hybrid Cryptography Module
Implements RSA-2048 with OAEP (Optimal Asymmetric Encryption Padding) and SHA-256.
Includes Hybrid Encryption (RSA-OAEP + AES-256-GCM) for large payloads.
"""

import os
import json
import base64
import binascii
from typing import Dict, Any, Tuple
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend

from .aes_encryption import encrypt_aes_gcm, decrypt_aes_gcm, generate_aes_key


def generate_rsa_keypair(key_size: int = 2048) -> Dict[str, str]:
    """
    Generate an RSA-2048 key pair.
    Returns both Private and Public keys serialized in standard PEM format.
    """
    if key_size < 2048:
        raise ValueError("Key size must be at least 2048 bits for cryptographic security.")

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('utf-8')

    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')

    return {
        'private_key_pem': private_pem,
        'public_key_pem': public_pem,
        'key_size_bits': key_size,
        'public_exponent': 65537,
        'max_oaep_bytes': (key_size // 8) - 2 * 32 - 2  # 190 bytes for RSA-2048 with SHA-256
    }


def encrypt_rsa_oaep(plaintext: str, public_key_pem: str) -> Dict[str, Any]:
    """
    Encrypt plaintext using RSA-2048 with OAEP padding and SHA-256 hash.
    Enforces maximum message size limit (190 bytes for 2048-bit RSA + SHA-256).
    """
    if not plaintext:
        raise ValueError("Plaintext cannot be empty.")
    if not public_key_pem or not public_key_pem.strip():
        raise ValueError("Public key is required for encryption.")

    try:
        public_key = serialization.load_pem_public_key(
            public_key_pem.strip().encode('utf-8'),
            backend=default_backend()
        )
    except Exception as e:
        raise ValueError(f"Invalid RSA Public Key PEM format: {e}")

    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("The provided key is not an RSA public key.")

    key_size_bytes = public_key.key_size // 8
    # OAEP with SHA-256: max plaintext = k - 2*hLen - 2 = 256 - 64 - 2 = 190 bytes
    max_payload_bytes = key_size_bytes - 2 * 32 - 2
    plaintext_bytes = plaintext.encode('utf-8')

    if len(plaintext_bytes) > max_payload_bytes:
        raise ValueError(
            f"Plaintext size ({len(plaintext_bytes)} bytes) exceeds the RSA-OAEP limit "
            f"for a {public_key.key_size}-bit key (maximum {max_payload_bytes} bytes). "
            f"Asymmetric encryption is designed for small secrets or keys. "
            f"For larger messages or files, please use the Hybrid Encryption tab."
        )

    oaep_padding = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )

    ciphertext_bytes = public_key.encrypt(plaintext_bytes, oaep_padding)
    ciphertext_b64 = base64.b64encode(ciphertext_bytes).decode('utf-8')

    return {
        'algorithm': 'RSA-2048-OAEP-SHA256',
        'ciphertext_base64': ciphertext_b64,
        'ciphertext_hex': ciphertext_bytes.hex(),
        'ciphertext_length_bytes': len(ciphertext_bytes),
        'plaintext_length_bytes': len(plaintext_bytes),
        'key_size_bits': public_key.key_size
    }


def decrypt_rsa_oaep(ciphertext_b64: str, private_key_pem: str) -> Dict[str, Any]:
    """
    Decrypt ciphertext using RSA-2048 private key with OAEP padding and SHA-256 hash.
    Provides clear error messages if wrong key or corrupted ciphertext is used.
    """
    if not ciphertext_b64 or not ciphertext_b64.strip():
        raise ValueError("Ciphertext cannot be empty.")
    if not private_key_pem or not private_key_pem.strip():
        raise ValueError("Private key is required for decryption.")

    try:
        private_key = serialization.load_pem_private_key(
            private_key_pem.strip().encode('utf-8'),
            password=None,
            backend=default_backend()
        )
    except Exception as e:
        raise ValueError(f"Invalid RSA Private Key PEM format: {e}")

    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("The provided key is not an RSA private key.")

    try:
        ciphertext_bytes = base64.b64decode(ciphertext_b64.strip())
    except (binascii.Error, ValueError):
        raise ValueError("Invalid Base64 ciphertext input.")

    oaep_padding = padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )

    try:
        decrypted_bytes = private_key.decrypt(ciphertext_bytes, oaep_padding)
        plaintext = decrypted_bytes.decode('utf-8')
        return {
            'status': 'success',
            'plaintext': plaintext,
            'plaintext_length': len(decrypted_bytes),
            'key_size_bits': private_key.key_size
        }
    except Exception as e:
        raise ValueError(
            "RSA Decryption failed! The ciphertext could not be decrypted. "
            "Possible causes: (1) Incorrect private key (does not match public key), "
            "(2) Modified or corrupted ciphertext, or (3) Incompatible OAEP padding parameter."
        )


def hybrid_encrypt(plaintext: str, public_key_pem: str) -> Dict[str, Any]:
    """
    Perform Hybrid Encryption:
    1. Generate an ephemeral random AES-256 key.
    2. Encrypt the plaintext using AES-256-GCM.
    3. Encrypt the ephemeral AES key using RSA-2048-OAEP.
    4. Package the encrypted key, nonce, tag, and ciphertext.
    
    Allows arbitrary sized payloads while leveraging asymmetric public-key cryptography.
    """
    if not plaintext:
        raise ValueError("Plaintext cannot be empty.")

    # 1. Generate ephemeral AES-256 key
    aes_key_dict = generate_aes_key()
    ephemeral_aes_key_hex = aes_key_dict['hex']

    # 2. Encrypt payload with AES-256-GCM
    aes_result = encrypt_aes_gcm(plaintext, ephemeral_aes_key_hex)

    # 3. Encrypt ephemeral AES key with RSA-OAEP
    rsa_result = encrypt_rsa_oaep(ephemeral_aes_key_hex, public_key_pem)

    envelope = {
        'type': 'CryptoShield-Hybrid-v1',
        'rsa_encrypted_aes_key': rsa_result['ciphertext_base64'],
        'nonce_hex': aes_result['nonce_hex'],
        'tag_hex': aes_result['tag_hex'],
        'aes_ciphertext_hex': aes_result['ciphertext_hex'],
        'combined_payload_b64': aes_result['combined_base64']
    }

    envelope_json = json.dumps(envelope)
    envelope_b64 = base64.b64encode(envelope_json.encode('utf-8')).decode('utf-8')

    return {
        'envelope_b64': envelope_b64,
        'envelope': envelope,
        'ephemeral_aes_key_hex': ephemeral_aes_key_hex,
        'rsa_encrypted_key_b64': rsa_result['ciphertext_base64'],
        'aes_combined_b64': aes_result['combined_base64'],
        'plaintext_bytes': len(plaintext.encode('utf-8'))
    }


def hybrid_decrypt(envelope_b64: str, private_key_pem: str) -> Dict[str, Any]:
    """
    Decrypt Hybrid Encryption envelope:
    1. Unpack envelope JSON.
    2. Decrypt ephemeral AES key using RSA-OAEP private key.
    3. Decrypt ciphertext payload using AES-256-GCM with recovered key.
    """
    try:
        raw_json = base64.b64decode(envelope_b64.strip()).decode('utf-8')
        envelope = json.loads(raw_json)
    except Exception as e:
        raise ValueError(f"Invalid Hybrid Envelope format: {e}")

    if envelope.get('type') != 'CryptoShield-Hybrid-v1':
        raise ValueError("Unrecognized envelope format or version.")

    # Step 1: Decrypt AES key with RSA private key
    rsa_encrypted_key = envelope['rsa_encrypted_aes_key']
    key_decryption_result = decrypt_rsa_oaep(rsa_encrypted_key, private_key_pem)
    recovered_aes_key_hex = key_decryption_result['plaintext']

    # Step 2: Decrypt payload with AES-GCM
    aes_combined_b64 = envelope.get('combined_payload_b64')
    if aes_combined_b64:
        aes_result = decrypt_aes_gcm(aes_combined_b64, recovered_aes_key_hex)
    else:
        aes_result = decrypt_aes_gcm(
            envelope['aes_ciphertext_hex'],
            recovered_aes_key_hex,
            nonce_hex=envelope['nonce_hex'],
            tag_hex=envelope['tag_hex']
        )

    return {
        'status': 'success',
        'plaintext': aes_result['plaintext'],
        'recovered_aes_key_hex': recovered_aes_key_hex,
        'verified_integrity': True
    }
