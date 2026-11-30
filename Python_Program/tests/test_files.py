"""
Test Cases for File Security Module
Covers file encryption, decryption, container integrity, format restoration,
and wrong key handling.
"""

import os
import tempfile
import pytest
from crypto_modules.aes_encryption import generate_aes_key
from crypto_modules.file_encryption import encrypt_file, decrypt_file, MAGIC_HEADER


def test_file_encryption_and_decryption_roundtrip():
    """Verify file encryption and decryption preserves filename and exact content."""
    original_content = b"Confidential Research Paper: Cryptographic Protocols in Post-Quantum Era\x00\xFF\xAA\x55"
    key = generate_aes_key()['hex']

    with tempfile.TemporaryDirectory() as tmp_dir:
        # Create dummy original file
        orig_file_path = os.path.join(tmp_dir, "research_paper.pdf")
        with open(orig_file_path, 'wb') as f:
            f.write(original_content)

        # Encrypt file
        enc_file_path = os.path.join(tmp_dir, "research_paper.pdf.csh.enc")
        enc_res = encrypt_file(orig_file_path, enc_file_path, key, "research_paper.pdf")
        assert enc_res['status'] == 'success'
        assert os.path.exists(enc_file_path)

        # Verify magic header
        with open(enc_file_path, 'rb') as f:
            assert f.read(4) == MAGIC_HEADER

        # Decrypt file into a separate output directory
        out_dir = os.path.join(tmp_dir, "decrypted_output")
        dec_res = decrypt_file(enc_file_path, out_dir, key)

        assert dec_res['status'] == 'success'
        assert dec_res['original_filename'] == "research_paper.pdf"
        assert dec_res['verified_integrity'] is True

        # Verify content matches byte-for-byte
        with open(dec_res['decrypted_path'], 'rb') as f:
            recovered_bytes = f.read()

        assert recovered_bytes == original_content


def test_file_decryption_with_wrong_key():
    """Verify file decryption with wrong key raises authentication tag failure."""
    content = b"Top secret classified blueprint."
    key1 = generate_aes_key()['hex']
    key2 = generate_aes_key()['hex']

    with tempfile.TemporaryDirectory() as tmp_dir:
        orig_path = os.path.join(tmp_dir, "blueprint.png")
        with open(orig_path, 'wb') as f:
            f.write(content)

        enc_path = os.path.join(tmp_dir, "blueprint.png.csh.enc")
        encrypt_file(orig_path, enc_path, key1, "blueprint.png")

        out_dir = os.path.join(tmp_dir, "out")
        with pytest.raises(ValueError, match="Authentication tag verification failed"):
            decrypt_file(enc_path, out_dir, key2)


def test_corrupted_file_container_rejection():
    """Verify corrupted file container is rejected."""
    key = generate_aes_key()['hex']
    with tempfile.TemporaryDirectory() as tmp_dir:
        # Test 1: File too small
        small_path = os.path.join(tmp_dir, "small.csh.enc")
        with open(small_path, 'wb') as f:
            f.write(b"SHORT")
        out_dir = os.path.join(tmp_dir, "out")
        with pytest.raises(ValueError, match="too small"):
            decrypt_file(small_path, out_dir, key)

        # Test 2: Invalid magic bytes (with >= 36 bytes)
        corrupted_path = os.path.join(tmp_dir, "corrupt.csh.enc")
        with open(corrupted_path, 'wb') as f:
            f.write(b"NOT_A_VALID_MAGIC_HEADER_DATA_1234567890_EXTENDED_BYTES")

        with pytest.raises(ValueError, match="Invalid file format"):
            decrypt_file(corrupted_path, out_dir, key)
