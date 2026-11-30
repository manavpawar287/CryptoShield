"""
Key Management and Cryptographic Key Inspection Module
Generates, inspects, and validates AES-256 and RSA-2048 keys.
Provides security advisories regarding key confidentiality and storage.
"""

import base64
import binascii
from typing import Dict, Any
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

from .aes_encryption import generate_aes_key, parse_aes_key
from .rsa_encryption import generate_rsa_keypair


def inspect_key(key_text: str) -> Dict[str, Any]:
    """
    Inspect an uploaded or pasted key to identify its type, bit length,
    encoding format, and security parameters.
    """
    cleaned = key_text.strip()
    if not cleaned:
        return {'valid': False, 'error': 'Key input is empty.'}

    # Test 1: RSA Private Key (PEM)
    if "BEGIN RSA PRIVATE KEY" in cleaned or "BEGIN PRIVATE KEY" in cleaned:
        try:
            priv_key = serialization.load_pem_private_key(
                cleaned.encode('utf-8'),
                password=None,
                backend=default_backend()
            )
            if isinstance(priv_key, rsa.RSAPrivateKey):
                return {
                    'valid': True,
                    'type': 'RSA Private Key',
                    'key_size_bits': priv_key.key_size,
                    'public_exponent': priv_key.public_key().public_numbers().e,
                    'format': 'PKCS#8 / PKCS#1 PEM',
                    'security_status': 'Secure (Keep strictly confidential)' if priv_key.key_size >= 2048 else 'Weak (< 2048 bits)',
                    'is_private': True
                }
        except Exception as e:
            return {'valid': False, 'error': f'Corrupted RSA Private Key PEM: {e}'}

    # Test 2: RSA Public Key (PEM)
    if "BEGIN PUBLIC KEY" in cleaned or "BEGIN RSA PUBLIC KEY" in cleaned:
        try:
            pub_key = serialization.load_pem_public_key(
                cleaned.encode('utf-8'),
                backend=default_backend()
            )
            if isinstance(pub_key, rsa.RSAPublicKey):
                return {
                    'valid': True,
                    'type': 'RSA Public Key',
                    'key_size_bits': pub_key.key_size,
                    'public_exponent': pub_key.public_numbers().e,
                    'format': 'SubjectPublicKeyInfo PEM',
                    'security_status': 'Safe for public distribution',
                    'is_private': False
                }
        except Exception as e:
            return {'valid': False, 'error': f'Corrupted RSA Public Key PEM: {e}'}

    # Test 3: AES Key (Hexadecimal or Base64)
    # Check Hex (64 hex chars = 32 bytes = 256 bits)
    if len(cleaned) == 64:
        try:
            raw = bytes.fromhex(cleaned)
            return {
                'valid': True,
                'type': 'AES Symmetric Key',
                'format': 'Hexadecimal (64 chars)',
                'key_size_bits': 256,
                'security_status': 'Strong (AES-256 Secret Key)',
                'is_private': True
            }
        except ValueError:
            pass

    # Check 128-bit hex (32 hex chars) or 192-bit hex (48 chars)
    if len(cleaned) in (32, 48):
        try:
            raw = bytes.fromhex(cleaned)
            return {
                'valid': True,
                'type': 'AES Symmetric Key',
                'format': 'Hexadecimal',
                'key_size_bits': len(raw) * 8,
                'security_status': 'Standard AES Key',
                'is_private': True
            }
        except ValueError:
            pass

    # Check Base64 (44 chars = 32 bytes = 256 bits)
    try:
        raw_b64 = base64.b64decode(cleaned)
        if len(raw_b64) in (16, 24, 32):
            return {
                'valid': True,
                'type': 'AES Symmetric Key',
                'format': 'Base64',
                'key_size_bits': len(raw_b64) * 8,
                'security_status': 'Strong (AES Secret Key)',
                'is_private': True
            }
    except (binascii.Error, ValueError):
        pass

    return {
        'valid': False,
        'error': 'Unrecognized key format. Please provide a valid AES-256 key (Hex/Base64) or RSA PEM key.'
    }


def generate_key_bundle() -> Dict[str, Any]:
    """
    Generate a full cryptographic starter bundle:
    - 256-bit AES key (Hex & Base64)
    - 2048-bit RSA Keypair (PEM)
    - 256-bit HMAC Secret Key (Hex)
    """
    aes_info = generate_aes_key()
    rsa_info = generate_rsa_keypair(2048)
    hmac_key = generate_aes_key()['hex']

    return {
        'aes_key_hex': aes_info['hex'],
        'aes_key_base64': aes_info['base64'],
        'rsa_public_pem': rsa_info['public_key_pem'],
        'rsa_private_pem': rsa_info['private_key_pem'],
        'hmac_secret_hex': hmac_key,
        'advisories': [
            "Never commit private keys or secret keys to source code repositories.",
            "Use environment variables or hardware security modules (HSM) in production.",
            "Never transmit symmetric secret keys or RSA private keys over unencrypted channels.",
            "AES-GCM keys must never reuse the same nonce with the same key."
        ]
    }
