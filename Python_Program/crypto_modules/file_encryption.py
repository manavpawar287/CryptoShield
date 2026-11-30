"""
File Security Module: AES-256-GCM File Encryption & Decryption
Securely encrypts and decrypts files of arbitrary types (PDF, images, text, documents)
with tamper-proof metadata preservation and authenticated associated data (AAD).
"""

import os
import json
import base64
import struct
import shutil
from typing import Dict, Any, BinaryIO, Union
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from werkzeug.utils import secure_filename

from .aes_encryption import parse_aes_key

# CryptoShield File Container Signature: 4 bytes
MAGIC_HEADER = b"CSH1"


def encrypt_file(
    input_file_path_or_stream: Union[str, BinaryIO],
    output_encrypted_path: str,
    key_input: str,
    original_filename: str
) -> Dict[str, Any]:
    """
    Encrypt a file using AES-256-GCM.
    
    File Structure:
    [MAGIC: 4 bytes]
    [HEADER_LEN: 4 bytes uint32 big-endian]
    [HEADER_JSON: UTF-8 encoded metadata including original filename and size]
    [NONCE: 12 bytes]
    [CIPHERTEXT + TAG: remaining bytes, where last 16 bytes is the GCM tag]
    
    The metadata JSON is passed as Associated Data (AAD) into AES-GCM.
    This guarantees that neither the file content nor the original filename
    can be modified without detection.
    """
    key_bytes = parse_aes_key(key_input)
    clean_filename = secure_filename(original_filename) or "encrypted_file.bin"
    
    # Read plaintext file bytes
    if isinstance(input_file_path_or_stream, str):
        with open(input_file_path_or_stream, 'rb') as f:
            file_data = f.read()
    else:
        input_file_path_or_stream.seek(0)
        file_data = input_file_path_or_stream.read()

    original_size = len(file_data)
    
    # 96-bit random nonce for AES-GCM
    nonce = os.urandom(12)

    # Metadata header
    header_dict = {
        'format': 'CryptoShield-AEAD-File-v1',
        'original_filename': clean_filename,
        'original_size': original_size,
        'cipher': 'AES-256-GCM'
    }
    header_bytes = json.dumps(header_dict).encode('utf-8')
    header_length = len(header_bytes)

    # Associated authenticated data includes magic and header
    aad = MAGIC_HEADER + header_bytes

    # Encrypt data
    aesgcm = AESGCM(key_bytes)
    encrypted_payload = aesgcm.encrypt(nonce, file_data, aad)

    # Write output container file
    os.makedirs(os.path.dirname(os.path.abspath(output_encrypted_path)), exist_ok=True)
    with open(output_encrypted_path, 'wb') as out_f:
        out_f.write(MAGIC_HEADER)
        out_f.write(struct.pack('>I', header_length))
        out_f.write(header_bytes)
        out_f.write(nonce)
        out_f.write(encrypted_payload)

    encrypted_size = os.path.getsize(output_encrypted_path)

    return {
        'status': 'success',
        'original_filename': clean_filename,
        'original_size_bytes': original_size,
        'encrypted_size_bytes': encrypted_size,
        'output_path': output_encrypted_path,
        'nonce_hex': nonce.hex(),
        'key_hex': key_bytes.hex()
    }


def decrypt_file(
    encrypted_file_path_or_stream: Union[str, BinaryIO],
    output_dir: str,
    key_input: str
) -> Dict[str, Any]:
    """
    Decrypt an AES-256-GCM encrypted container file and restore the original file.
    Validates the magic signature, metadata, and GCM authentication tag.
    """
    key_bytes = parse_aes_key(key_input)
    
    if isinstance(encrypted_file_path_or_stream, str):
        with open(encrypted_file_path_or_stream, 'rb') as f:
            data = f.read()
    else:
        encrypted_file_path_or_stream.seek(0)
        data = encrypted_file_path_or_stream.read()

    if len(data) < 4 + 4 + 12 + 16:
        raise ValueError("The provided file is too small to be a valid CryptoShield encrypted file.")

    # 1. Validate magic header
    magic = data[:4]
    if magic != MAGIC_HEADER:
        raise ValueError("Invalid file format. This file was not encrypted by CryptoShield or is corrupted.")

    # 2. Parse metadata header
    header_len = struct.unpack('>I', data[4:8])[0]
    header_end = 8 + header_len
    if len(data) < header_end + 12 + 16:
        raise ValueError("Corrupted file header in encrypted container.")

    header_bytes = data[8:header_end]
    try:
        header_dict = json.loads(header_bytes.decode('utf-8'))
        original_filename = secure_filename(header_dict.get('original_filename', 'decrypted_file.bin'))
    except Exception as e:
        raise ValueError(f"Malformed container metadata header: {e}")

    # 3. Read Nonce and Ciphertext
    nonce = data[header_end:header_end + 12]
    ciphertext_and_tag = data[header_end + 12:]

    # Reconstruct Associated Authenticated Data (AAD)
    aad = MAGIC_HEADER + header_bytes

    # 4. Decrypt and Authenticate
    aesgcm = AESGCM(key_bytes)
    try:
        decrypted_bytes = aesgcm.decrypt(nonce, ciphertext_and_tag, aad)
    except InvalidTag:
        raise ValueError(
            "File decryption failed! Authentication tag verification failed. "
            "The key is incorrect or the encrypted file has been tampered with."
        )

    # 5. Save decrypted original file
    os.makedirs(output_dir, exist_ok=True)
    out_file_path = os.path.join(output_dir, original_filename)
    
    # Avoid overwriting directly if name collision
    base, ext = os.path.splitext(original_filename)
    counter = 1
    while os.path.exists(out_file_path):
        out_file_path = os.path.join(output_dir, f"{base}_{counter}{ext}")
        counter += 1

    with open(out_file_path, 'wb') as out_f:
        out_f.write(decrypted_bytes)

    return {
        'status': 'success',
        'original_filename': os.path.basename(out_file_path),
        'decrypted_path': out_file_path,
        'decrypted_size_bytes': len(decrypted_bytes),
        'verified_integrity': True
    }
