"""
Cryptographic Hashing Module
Implements SHA-256 and SHA-512 cryptographic hash functions for text and files.
Includes Avalanche Effect demonstration and bit-level variance analysis.
"""

import os
import hashlib
from typing import Dict, Any, BinaryIO, Union
from cryptography.hazmat.primitives import hashes


def hash_text(text: str, algorithm: str = 'sha256') -> Dict[str, Any]:
    """
    Compute cryptographic hash (SHA-256 or SHA-512) for a given text input.
    Returns digest in Hexadecimal, Base64, and binary representation.
    """
    alg = algorithm.lower().strip()
    text_bytes = text.encode('utf-8')

    if alg == 'sha256':
        digest_bytes = hashlib.sha256(text_bytes).digest()
        bit_length = 256
    elif alg == 'sha512':
        digest_bytes = hashlib.sha512(text_bytes).digest()
        bit_length = 512
    else:
        raise ValueError(f"Unsupported hash algorithm '{algorithm}'. Choose 'sha256' or 'sha512'.")

    hex_digest = digest_bytes.hex()
    bin_digest = bin(int(hex_digest, 16))[2:].zfill(bit_length)

    return {
        'algorithm': alg.upper(),
        'hex_digest': hex_digest,
        'bin_digest': bin_digest,
        'bit_length': bit_length,
        'byte_length': len(digest_bytes),
        'input_length': len(text_bytes)
    }


def hash_file(file_obj_or_path: Union[str, BinaryIO], algorithm: str = 'sha256') -> Dict[str, Any]:
    """
    Calculate the hash of a file using streaming chunked reads (64 KB).
    Safe for large files without loading entire file into memory.
    """
    alg = algorithm.lower().strip()
    if alg == 'sha256':
        hasher = hashlib.sha256()
        bit_length = 256
    elif alg == 'sha512':
        hasher = hashlib.sha512()
        bit_length = 512
    else:
        raise ValueError(f"Unsupported hash algorithm '{algorithm}'. Choose 'sha256' or 'sha512'.")

    total_bytes = 0
    chunk_size = 65536  # 64 KB chunks

    if isinstance(file_obj_or_path, str):
        if not os.path.exists(file_obj_or_path):
            raise FileNotFoundError(f"File not found: {file_obj_or_path}")
        with open(file_obj_or_path, 'rb') as f:
            while chunk := f.read(chunk_size):
                hasher.update(chunk)
                total_bytes += len(chunk)
    else:
        # File-like object (e.g. from Flask request.files)
        file_obj_or_path.seek(0)
        while chunk := file_obj_or_path.read(chunk_size):
            hasher.update(chunk)
            total_bytes += len(chunk)
        file_obj_or_path.seek(0)

    hex_digest = hasher.hexdigest()

    return {
        'algorithm': alg.upper(),
        'hex_digest': hex_digest,
        'bit_length': bit_length,
        'file_size_bytes': total_bytes
    }


def avalanche_analysis(text1: str, text2: str, algorithm: str = 'sha256') -> Dict[str, Any]:
    """
    Demonstrate the Avalanche Effect:
    A small change in input (e.g. 1 single character or bit) results in ~50%
    of the output hash bits changing unpredictably.
    """
    h1 = hash_text(text1, algorithm)
    h2 = hash_text(text2, algorithm)

    bin1 = h1['bin_digest']
    bin2 = h2['bin_digest']
    bit_length = h1['bit_length']

    # Calculate Hamming distance (number of bit differences)
    diff_bits = 0
    diff_map = []  # '1' if different, '0' if same
    for b1, b2 in zip(bin1, bin2):
        if b1 != b2:
            diff_bits += 1
            diff_map.append(1)
        else:
            diff_map.append(0)

    percentage_changed = (diff_bits / bit_length) * 100.0

    return {
        'algorithm': algorithm.upper(),
        'text1': text1,
        'text2': text2,
        'hash1_hex': h1['hex_digest'],
        'hash2_hex': h2['hex_digest'],
        'bin1': bin1,
        'bin2': bin2,
        'bit_length': bit_length,
        'different_bits': diff_bits,
        'same_bits': bit_length - diff_bits,
        'percentage_changed': round(percentage_changed, 2),
        'diff_map': diff_map
    }
