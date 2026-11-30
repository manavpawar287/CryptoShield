"""
HMAC Authentication Module
Implements HMAC-SHA256 (Hash-based Message Authentication Code).
Provides message integrity, authenticity, and constant-time verification.
"""

import os
import hmac
import hashlib
from typing import Dict, Any


def generate_hmac_key() -> str:
    """
    Generate a cryptographically secure 256-bit (32-byte) secret key for HMAC.
    Returns 64-character hexadecimal string.
    """
    return os.urandom(32).hex()


def compute_hmac(message: str, secret_key: str, algorithm: str = 'sha256') -> Dict[str, Any]:
    """
    Compute HMAC for a message using the given secret key.
    """
    if not message:
        raise ValueError("Message cannot be empty.")
    if not secret_key:
        raise ValueError("Secret key cannot be empty.")

    key_bytes = secret_key.strip().encode('utf-8')
    message_bytes = message.encode('utf-8')

    alg = algorithm.lower().strip()
    if alg == 'sha256':
        digestmod = hashlib.sha256
    elif alg == 'sha512':
        digestmod = hashlib.sha512
    else:
        raise ValueError(f"Unsupported algorithm '{algorithm}'. Choose 'sha256' or 'sha512'.")

    mac = hmac.new(key_bytes, message_bytes, digestmod=digestmod)
    hex_digest = mac.hexdigest()

    return {
        'algorithm': f'HMAC-{alg.upper()}',
        'hmac_digest': hex_digest,
        'message_length': len(message_bytes),
        'key_length_bytes': len(key_bytes)
    }


def verify_hmac(
    message: str,
    secret_key: str,
    provided_digest: str,
    algorithm: str = 'sha256'
) -> Dict[str, Any]:
    """
    Verify message authenticity and integrity using HMAC.
    Uses hmac.compare_digest for constant-time comparison to prevent side-channel timing attacks.
    """
    if not message:
        raise ValueError("Message cannot be empty.")
    if not secret_key:
        raise ValueError("Secret key cannot be empty.")
    if not provided_digest:
        raise ValueError("HMAC digest to verify is required.")

    expected_result = compute_hmac(message, secret_key, algorithm)
    expected_digest = expected_result['hmac_digest']
    cleaned_provided = provided_digest.strip().lower()

    # Constant-time comparison protects against timing attacks
    is_authentic = hmac.compare_digest(expected_digest, cleaned_provided)

    if is_authentic:
        verdict = "Authentic"
        detail = "Integrity verified! The message has NOT been modified and originates from a holder of the secret key."
    else:
        verdict = "Tampered / Invalid"
        detail = "Authentication failed! The message has been altered, or the secret key is incorrect."

    return {
        'is_authentic': is_authentic,
        'verdict': verdict,
        'detail': detail,
        'expected_digest': expected_digest,
        'provided_digest': cleaned_provided,
        'algorithm': f'HMAC-{algorithm.upper()}'
    }
