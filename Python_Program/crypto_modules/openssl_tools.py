"""
OpenSSL Educational Integration Module
Provides documented OpenSSL command-line equivalents for comparing Python cryptography
with standard industry OpenSSL operations.
Safe design: Never executes arbitrary user input.
"""

import shutil
import subprocess
from typing import Dict, Any, List


def check_openssl_installed() -> Dict[str, Any]:
    """
    Check if OpenSSL is installed on the local host and return its version.
    """
    openssl_path = shutil.which("openssl")
    if not openssl_path:
        return {
            'installed': False,
            'version': None,
            'path': None,
            'message': 'OpenSSL CLI is not found on system PATH. Predefined command templates remain fully accessible.'
        }

    try:
        res = subprocess.run(
            [openssl_path, "version"],
            capture_output=True,
            text=True,
            timeout=5
        )
        return {
            'installed': True,
            'version': res.stdout.strip(),
            'path': openssl_path,
            'message': 'OpenSSL CLI is installed and available.'
        }
    except Exception as e:
        return {
            'installed': False,
            'version': None,
            'path': openssl_path,
            'message': f'OpenSSL check failed: {e}'
        }


def get_openssl_commands() -> List[Dict[str, str]]:
    """
    Return curated, documented OpenSSL command examples paired with their
    Python cryptography equivalents.
    """
    return [
        {
            'category': 'RSA Asymmetric Key Generation',
            'title': 'Generate 2048-bit RSA Private Key',
            'command': 'openssl genpkey -algorithm RSA -out private_key.pem -pkeyopt rsa_keygen_bits:2048',
            'explanation': 'Generates an RSA private key with 2048 bits in modern PKCS#8 PEM format.',
            'python_equivalent': 'rsa.generate_private_key(public_exponent=65537, key_size=2048)'
        },
        {
            'category': 'RSA Asymmetric Key Generation',
            'title': 'Extract Public Key from Private Key',
            'command': 'openssl rsa -pubout -in private_key.pem -out public_key.pem',
            'explanation': 'Extracts the public key in SubjectPublicKeyInfo PEM format for distribution.',
            'python_equivalent': 'private_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)'
        },
        {
            'category': 'RSA Encryption & Decryption',
            'title': 'Encrypt Data with RSA-OAEP and SHA-256',
            'command': 'openssl pkeyutl -encrypt -in plaintext.txt -out cipher.bin -pubin -inkey public_key.pem -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256',
            'explanation': 'Encrypts data using RSA public key with OAEP padding and SHA-256 hash.',
            'python_equivalent': 'public_key.encrypt(data, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))'
        },
        {
            'category': 'RSA Encryption & Decryption',
            'title': 'Decrypt Data with RSA Private Key',
            'command': 'openssl pkeyutl -decrypt -in cipher.bin -out decrypted.txt -inkey private_key.pem -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256',
            'explanation': 'Decrypts ciphertext using the private key matching the public key used for encryption.',
            'python_equivalent': 'private_key.decrypt(cipher, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))'
        },
        {
            'category': 'AES Symmetric Cryptography',
            'title': 'Generate Cryptographically Secure Random 256-bit Key',
            'command': 'openssl rand -hex 32',
            'explanation': 'Generates 32 random bytes (256 bits) displayed as a 64-character hexadecimal string.',
            'python_equivalent': 'os.urandom(32).hex()'
        },
        {
            'category': 'Cryptographic Hashing',
            'title': 'Calculate SHA-256 Digest of a File',
            'command': 'openssl dgst -sha256 document.pdf',
            'explanation': 'Computes the 256-bit secure cryptographic hash value of document.pdf in hexadecimal.',
            'python_equivalent': 'hashlib.sha256(open("document.pdf", "rb").read()).hexdigest()'
        },
        {
            'category': 'Cryptographic Hashing',
            'title': 'Calculate SHA-512 Digest of a File',
            'command': 'openssl dgst -sha512 document.pdf',
            'explanation': 'Computes the 512-bit secure cryptographic hash value with higher collision resistance.',
            'python_equivalent': 'hashlib.sha512(open("document.pdf", "rb").read()).hexdigest()'
        },
        {
            'category': 'HMAC Authentication',
            'title': 'Generate HMAC-SHA256 Message Digest',
            'command': 'openssl dgst -sha256 -hmac "my_secret_key" message.txt',
            'explanation': 'Generates a keyed hash message authentication code to prove authenticity and integrity.',
            'python_equivalent': 'hmac.new(key, msg, hashlib.sha256).hexdigest()'
        }
    ]
