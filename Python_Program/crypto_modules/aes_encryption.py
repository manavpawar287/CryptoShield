"""
AES-256-GCM Symmetric Encryption Module
Implements NIST SP 800-38D compliant AES-256-GCM Authenticated Encryption with Associated Data (AEAD).
Guarantees both confidentiality and integrity with a 256-bit key and 96-bit unique nonce.
"""

import os
import base64
import binascii
from typing import Dict, Any, Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def generate_aes_key() -> Dict[str, str]:
    """
    Generate a cryptographically secure 256-bit (32-byte) AES key.
    Returns both Hexadecimal (64 chars) and Base64 (44 chars) representations.
    """
    raw_key = os.urandom(32)
    return {
        'hex': raw_key.hex(),
        'base64': base64.b64encode(raw_key).decode('utf-8'),
        'bits': 256,
        'bytes': 32
    }


def parse_aes_key(key_input: str) -> bytes:
    """
    Parse and validate a 256-bit AES key supplied as Hex or Base64 string.
    Raises ValueError if key length is invalid.
    """
    key_str = key_input.strip()
    
    # Check if hex format (64 hex characters = 32 bytes)
    if len(key_str) == 64:
        try:
            key_bytes = bytes.fromhex(key_str)
            if len(key_bytes) == 32:
                return key_bytes
        except ValueError:
            pass

    # Check if base64 format (typically 44 characters for 32 bytes)
    try:
        key_bytes = base64.b64decode(key_str)
        if len(key_bytes) == 32:
            return key_bytes
    except (binascii.Error, ValueError):
        pass

    # Check if raw UTF-8 string is exactly 32 bytes
    utf8_bytes = key_str.encode('utf-8')
    if len(utf8_bytes) == 32:
        return utf8_bytes

    raise ValueError(
        f"Invalid AES key length ({len(key_str)} chars). "
        "A 256-bit AES key must be exactly 64 hexadecimal characters, "
        "a 44-character Base64 string, or 32 raw bytes."
    )


def encrypt_aes_gcm(plaintext: str, key_input: str, associated_data: Optional[str] = None) -> Dict[str, Any]:
    """
    Encrypt plaintext using AES-256 in Galois/Counter Mode (GCM).
    Generates a unique 96-bit (12-byte) random nonce per operation.
    Never reuses a nonce with the same key.
    
    Returns structured results including combined Base64, individual components (Hex),
    and authentication tag.
    """
    if not plaintext:
        raise ValueError("Plaintext cannot be empty.")

    key_bytes = parse_aes_key(key_input)
    # NIST recommended 96-bit nonce for AES-GCM
    nonce = os.urandom(12)
    
    ad_bytes = associated_data.encode('utf-8') if associated_data else None
    plaintext_bytes = plaintext.encode('utf-8')

    aesgcm = AESGCM(key_bytes)
    # AESGCM.encrypt returns ciphertext + 16-byte authentication tag
    encrypted_data = aesgcm.encrypt(nonce, plaintext_bytes, ad_bytes)

    ciphertext_bytes = encrypted_data[:-16]
    tag_bytes = encrypted_data[-16:]

    # Combined payload standard: nonce (12 bytes) + tag (16 bytes) + ciphertext
    combined_payload = nonce + tag_bytes + ciphertext_bytes
    combined_b64 = base64.b64encode(combined_payload).decode('utf-8')

    return {
        'algorithm': 'AES-256-GCM',
        'key_hex': key_bytes.hex(),
        'key_base64': base64.b64encode(key_bytes).decode('utf-8'),
        'nonce_hex': nonce.hex(),
        'tag_hex': tag_bytes.hex(),
        'ciphertext_hex': ciphertext_bytes.hex(),
        'combined_base64': combined_b64,
        'associated_data': associated_data or '',
        'plaintext_length': len(plaintext_bytes),
        'ciphertext_length': len(ciphertext_bytes),
        'nonce_length_bits': 96,
        'tag_length_bits': 128
    }


def decrypt_aes_gcm(
    ciphertext_input: str,
    key_input: str,
    nonce_hex: Optional[str] = None,
    tag_hex: Optional[str] = None,
    associated_data: Optional[str] = None
) -> Dict[str, Any]:
    """
    Decrypt AES-256-GCM ciphertext and verify the authentication tag.
    Accepts either combined Base64 payload or separate hex components.
    
    Guarantees detection of altered ciphertext, corrupted tags, or wrong keys.
    """
    if not ciphertext_input:
        raise ValueError("Ciphertext cannot be empty.")

    key_bytes = parse_aes_key(key_input)
    ad_bytes = associated_data.encode('utf-8') if associated_data else None
    
    # Scenario A: Separate components provided
    if nonce_hex and tag_hex:
        try:
            nonce = bytes.fromhex(nonce_hex.strip())
            tag = bytes.fromhex(tag_hex.strip())
            ciphertext = bytes.fromhex(ciphertext_input.strip())
        except ValueError as e:
            raise ValueError(f"Invalid hexadecimal encoding in components: {e}")
        
        if len(nonce) != 12:
            raise ValueError("AES-GCM nonce must be exactly 12 bytes (24 hex characters).")
        if len(tag) != 16:
            raise ValueError("AES-GCM authentication tag must be exactly 16 bytes (32 hex characters).")
            
        data_to_decrypt = ciphertext + tag
    else:
        # Scenario B: Combined Base64 payload
        try:
            combined_payload = base64.b64decode(ciphertext_input.strip())
        except (binascii.Error, ValueError):
            raise ValueError("Invalid Base64 ciphertext input.")

        # Minimum length: 12 bytes nonce + 16 bytes tag = 28 bytes
        if len(combined_payload) < 28:
            raise ValueError("Payload too short. Must contain at least a 12-byte nonce and 16-byte tag.")

        nonce = combined_payload[:12]
        tag = combined_payload[12:28]
        ciphertext = combined_payload[28:]
        data_to_decrypt = ciphertext + tag

    aesgcm = AESGCM(key_bytes)

    try:
        decrypted_bytes = aesgcm.decrypt(nonce, data_to_decrypt, ad_bytes)
        plaintext = decrypted_bytes.decode('utf-8')
        return {
            'status': 'success',
            'plaintext': plaintext,
            'nonce_hex': nonce.hex(),
            'tag_hex': tag.hex(),
            'ciphertext_length': len(ciphertext),
            'verified_integrity': True
        }
    except InvalidTag:
        raise ValueError(
            "Decryption failed: Authentication tag verification failed! "
            "Possible causes: (1) Incorrect AES key, (2) Modified ciphertext, "
            "(3) Altered nonce, or (4) Mismatched associated data."
        )
    except UnicodeDecodeError:
        # Binary plaintext that is not valid UTF-8
        return {
            'status': 'success',
            'plaintext': decrypted_bytes.hex(),
            'is_hex_dump': True,
            'nonce_hex': nonce.hex(),
            'tag_hex': tag.hex(),
            'verified_integrity': True
        }
