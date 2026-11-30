"""
CryptoShield - Cryptographic Backend Modules
Includes AES-256-GCM, RSA-2048-OAEP, SHA-256/512 Hashing, HMAC, File Security, and Key Management.
"""

from .aes_encryption import (
    generate_aes_key,
    parse_aes_key,
    encrypt_aes_gcm,
    decrypt_aes_gcm
)

from .rsa_encryption import (
    generate_rsa_keypair,
    encrypt_rsa_oaep,
    decrypt_rsa_oaep,
    hybrid_encrypt,
    hybrid_decrypt
)

from .hashing import (
    hash_text,
    hash_file,
    avalanche_analysis
)

from .hmac_authentication import (
    generate_hmac_key,
    compute_hmac,
    verify_hmac
)

from .file_encryption import (
    encrypt_file,
    decrypt_file
)

from .key_management import (
    inspect_key,
    generate_key_bundle
)

from .openssl_tools import (
    get_openssl_commands,
    check_openssl_installed
)
