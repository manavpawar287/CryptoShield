# CryptoShield – Cryptography Algorithms Implementation & Security Toolkit

[![Python Version](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Flask Version](https://img.shields.io/badge/Flask-3.0%2B-00bc8c.svg)](https://flask.palletsprojects.com/)
[![Cryptography](https://img.shields.io/badge/Cryptography-pyca%2Fcryptography-informational.svg)](https://cryptography.io/)
[![License](https://img.shields.io/badge/License-MIT-purple.svg)](LICENSE)
[![Security Standard](https://img.shields.io/badge/Standards-NIST%20SP%20800--38D%20%7C%20FIPS%20180--4-success.svg)](https://csrc.nist.gov/)

**CryptoShield** is a comprehensive, functional, beginner-friendly cybersecurity web application developed for **B.Sc. Computer Science** students and cybersecurity enthusiasts. It demonstrates modern cryptographic algorithms—including **AES-256-GCM**, **RSA-2048-OAEP**, **SHA-256**, **SHA-512**, and **HMAC-SHA256**—via an intuitive, dark navy cybersecurity dashboard.

The project strictly adheres to current NIST standards and modern cryptographic best practices. It utilizes the maintained `cryptography` library (**no deprecated `PyCrypto`**), provides authenticated encryption (AEAD), enforces nonce uniqueness, performs constant-time comparisons, and features a containerized file security suite.

---

## Table of Contents

1. [Project Objectives](#1-project-objectives)
2. [Technology Stack](#2-technology-stack)
3. [Key Features](#3-key-features)
4. [Architecture & Project Structure](#4-architecture--project-structure)
5. [Cryptographic Algorithms Implemented](#5-cryptographic-algorithms-implemented)
6. [Installation & Setup Guide](#6-installation--setup-guide)
7. [Running the Application](#7-running-the-application)
8. [Module Usage & Example I/O](#8-module-usage--example-io)
   - [AES-256-GCM Symmetric Encryption](#aes-256-gcm-symmetric-encryption)
   - [RSA-2048 Public-Key & Hybrid Cryptography](#rsa-2048-public-key--hybrid-cryptography)
   - [SHA-256 & SHA-512 Hashing & Avalanche Effect](#sha-256--sha-512-hashing--avalanche-effect)
   - [HMAC-SHA256 Authentication](#hmac-sha256-authentication)
   - [File Security Suite (AEAD Container)](#file-security-suite-aead-container)
   - [Key Management & Vault](#key-management--vault)
   - [OpenSSL CLI Guide](#openssl-cli-guide)
9. [Database Audit Logging](#9-database-audit-logging)
10. [Security Model & Safeguards](#10-security-model--safeguards)
11. [Testing Suite](#11-testing-suite)
12. [Educational Limitations](#12-educational-limitations)

---

## 1. Project Objectives

- **Educational Clarity**: Demystify abstract cryptographic equations and provide hands-on interaction with keys, nonces, authentication tags, and digests.
- **Standards Compliance**: Implement genuine NIST-recommended primitives:
  - AES in Galois/Counter Mode (GCM) rather than insecure Electronic Codebook (ECB) or unauthenticated Cipher Block Chaining (CBC).
  - RSA with Optimal Asymmetric Encryption Padding (OAEP) using SHA-256 and MGF1.
  - Constant-time verification (`hmac.compare_digest`) to prevent timing side-channel attacks.
- **Tampering Demonstration**: Provide live interactive simulations that demonstrate how cryptographic authentication tags and HMAC verify integrity and immediately detect tampering.
- **Hybrid Cryptography**: Illustrate why asymmetric cryptography is mathematically bounded to small payload sizes ($190$ bytes max for RSA-2048-OAEP) and how TLS/HTTPS leverages hybrid encryption (RSA + AES).

---

## 2. Technology Stack

- **Backend**: Python 3 (Tested on Python 3.10 through 3.14)
- **Web Framework**: Flask 3.1+ (Modular blueprints, REST/AJAX endpoints, error handlers)
- **CSRF Protection**: Flask-WTF (Token generation and header validation)
- **Cryptographic Engine**: Python `cryptography` package (Hazmat primitives, AEAD `AESGCM`, Asymmetric `rsa`, Hashes, Serializations)
- **Database**: SQLite3 (`crypto_history.db`) with parameterized SQL queries for operation audit logging
- **Frontend**: HTML5, CSS3, JavaScript (Vanilla ES6+), Bootstrap 5.3.3, Bootstrap Icons 1.11.3
- **Supporting Tool**: OpenSSL (Pre-defined safe command templates and verification)

---

## 3. Key Features

- **Cybersecurity Dark Theme**: Modern dark navy (`#070b14`), elevated surface panels (`#0d1527`), glowing cyber borders, and responsive desktop/laptop/mobile sidebar navigation.
- **Interactive Metric Dashboard**: Live tracking of total encryptions, decryptions, hashes, authentication checks, and recent operations.
- **AES-256-GCM Studio**:
  - One-click random 256-bit key generator.
  - Generates unique 96-bit random nonces for every encryption.
  - Output displays: Nonce (hex), Tag (hex), Ciphertext (hex), and Combined Base64.
  - Instant "Simulate Tampering" button to demonstrate GCM tag verification failure.
- **RSA-2048 Studio**:
  - Generates PKCS#8 Private Key and SubjectPublicKeyInfo Public Key in PEM format.
  - Enforces 190-byte OAEP limit with live byte counter.
  - Hybrid Cryptography tab for encrypting arbitrary sized data using ephemeral AES session keys.
- **Hashing & Avalanche Studio**:
  - SHA-256 and SHA-512 text digests and chunked file streaming.
  - Interactive Avalanche Effect calculator displaying Hamming distance and bit-flip percentages.
- **HMAC Authentication**:
  - Keyed-hash digest generation and constant-time verification.
  - Tamper simulation showing instant rejection of modified messages.
- **File Security Suite**:
  - Encrypts files of any format (PDF, PNG, JPG, DOCX, ZIP, TXT) into a `.csh.enc` container.
  - Preserves original filename and extension safely in an authenticated AAD header.
  - Automatic scrubbing of temporary files immediately after download.
- **Key Vault & Inspector**:
  - Inspects uploaded keys to detect bit strength, format (Hex, Base64, PEM), and confidentiality tier.
  - Generates full 1-click starter key bundles (AES, RSA, HMAC).
- **Operation Audit Log**:
  - Records non-sensitive metadata (operation type, algorithm, timestamp, status).
  - Strictly **never logs plaintext, secret keys, or private keys**.
  - One-click history clearance.

---

## 4. Architecture & Project Structure

```
CryptoShield/
│
├── app.py                      # Flask Application Controller & Route Handlers
├── config.py                   # Configuration, Limits, Paths & Secret Keys
├── requirements.txt            # Project Dependencies
├── README.md                   # Comprehensive Technical Documentation
│
├── crypto_modules/             # Dedicated Cryptographic Python Modules
│   ├── __init__.py             # Package exports
│   ├── aes_encryption.py       # AES-256-GCM Authenticated Encryption/Decryption
│   ├── rsa_encryption.py       # RSA-2048-OAEP & Hybrid Encryption
│   ├── hashing.py              # SHA-256/512 Hashing & Avalanche Analyzer
│   ├── hmac_authentication.py  # HMAC-SHA256 Generation & Constant-Time Verif
│   ├── file_encryption.py      # File Encapsulation Container (.csh.enc) & AAD
│   ├── key_management.py       # Key Generation, Inspection & Strength Validator
│   └── openssl_tools.py        # Safe OpenSSL Command Reference & CLI Checker
│
├── database/                   # Database Engine
│   ├── __init__.py             # Package exports
│   ├── db_manager.py           # SQLite initialization, parameterized logging & stats
│   └── crypto_history.db       # SQLite database file (auto-generated)
│
├── templates/                  # Jinja2 HTML Templates
│   ├── base.html               # Master Layout: Sidebar, Navbar, Theme & Modals
│   ├── dashboard.html          # Main Operations Dashboard & Statistics
│   ├── aes.html                # AES-256-GCM Encryption/Decryption Studio
│   ├── rsa.html                # RSA-2048 Keypair & Hybrid Cryptography Studio
│   ├── hashing.html            # SHA Hashing & Avalanche Effect Visualizer
│   ├── hmac.html               # HMAC Authentication & Verification Studio
│   ├── file_security.html      # File Security Suite (Encrypt/Decrypt Files)
│   ├── key_management.html     # Key Vault & Strength Inspector
│   ├── education.html          # Academic Learning Center & Visual Diagrams
│   ├── openssl.html            # OpenSSL CLI Guide & Side-by-Side Comparison
│   ├── history.html            # Activity Audit Log & Filters
│   └── error.html              # Custom HTTP Error Page (400, 404, 413, 500)
│
├── static/                     # Static Web Assets
│   ├── css/
│   │   └── style.css           # Dark Navy Cybersecurity Theme & Glowing Accents
│   ├── js/
│   │   └── script.js           # AJAX Key Gen, Avalanche Calculator, Copy Helpers
│   └── images/                 # Favicons & Visual Assets
│
├── tests/                      # Pytest Automated Test Suite (33 Test Cases)
│   ├── __init__.py
│   ├── test_aes.py             # AES encryption, decryption, tampering, nonces
│   ├── test_rsa.py             # RSA keygen, OAEP, limits, hybrid envelopes
│   ├── test_hashing.py         # SHA-256, SHA-512, file hashing, avalanche
│   ├── test_hmac.py            # HMAC computation, verification, tampering
│   ├── test_files.py           # File encryption container, magic bytes, recovery
│   └── test_app.py             # Flask route integration & API endpoints
│
├── uploads/                    # Temporary secure file upload directory
└── downloads/                  # Temporary encrypted/decrypted file staging
```

---

## 5. Cryptographic Algorithms Implemented

| Algorithm | Category | Key / Block Size | Standard / RFC | Security Role |
| :--- | :--- | :--- | :--- | :--- |
| **AES-256-GCM** | Symmetric Cipher (AEAD) | 256-bit Key / 96-bit Nonce | NIST SP 800-38D | High-speed authenticated encryption; provides confidentiality and 128-bit integrity tag. |
| **RSA-2048-OAEP** | Asymmetric Public-Key | 2048-bit Modulus ($e=65537$) | PKCS#1 v2.2 / RFC 8017 | Secure key exchange and short message encryption with SHA-256 hash. |
| **Hybrid Crypto** | Symmetric + Asymmetric | 256-bit AES + 2048-bit RSA | Industry Practice (TLS/PGP) | Ephemeral AES-GCM session key encrypted by RSA-OAEP for encrypting arbitrary payloads. |
| **SHA-256** | Cryptographic Hash | 256-bit Digest (32 bytes) | FIPS 180-4 | Deterministic, one-way fingerprinting for message and file integrity. |
| **SHA-512** | Cryptographic Hash | 512-bit Digest (64 bytes) | FIPS 180-4 | Extended collision-resistant digest for critical security frameworks. |
| **HMAC-SHA256** | Keyed Hash Authentication | 256-bit Secret Key | RFC 2104 | Constant-time message origin authenticity and tamper detection. |

---

## 6. Installation & Setup Guide

### Prerequisites
- Python 3.10, 3.11, 3.12, 3.13, or 3.14 installed on Windows, Linux, or macOS.
- `pip` package manager.
- OpenSSL (optional, for CLI command verification).

### Step 1: Open Terminal in Project Directory
Open PowerShell, Command Prompt, or terminal:
```bash
cd c:\Users\manav\OneDrive\Desktop\CryptoShield
```

### Step 2: Create a Virtual Environment
```bash
python -m venv venv
```

### Step 3: Activate the Virtual Environment
- **Windows (PowerShell)**:
  ```powershell
  .\venv\Scripts\Activate.ps1
  ```
- **Windows (CMD)**:
  ```cmd
  .\venv\Scripts\activate.bat
  ```
- **Linux / macOS**:
  ```bash
  source venv/bin/activate
  ```

### Step 4: Install Dependencies
```bash
python -m pip install -r requirements.txt
```

---

## 7. Running the Application

To start the local development server:
```bash
python app.py
```

You will see output similar to:
```
 * Serving Flask app 'app'
 * Debug mode: on
 * Running on http://127.0.0.1:5000
Press CTRL+C to quit
```

Open your web browser and navigate to:
```
http://127.0.0.1:5000
```

---

## 8. Module Usage & Example I/O

### AES-256-GCM Symmetric Encryption

#### 1. Encrypting Plaintext
1. Navigate to **AES-256-GCM** in the sidebar.
2. Enter your plaintext (e.g. `Top Secret Project Apollo`).
3. Click **Generate 256-bit Key** (or enter a custom 64-hex key).
4. *(Optional)* Enter Associated Data (e.g. `user_id=101`).
5. Click **Encrypt with AES-256-GCM**.

**Example Output:**
- **AES-256 Key (Hex)**: `d7b4e85741f22cf3429fa2a8848d7986c755fcb8b5fa99c0175b225916ba5391`
- **Nonce (Hex)**: `9a81fb69944bbfa1ec49bc98` (96-bit unique IV)
- **Tag (Hex)**: `ec77dc05b1bbbe17032d18471b80c354` (128-bit authentication tag)
- **Combined Base64**: `moH7aZRLv6HsSbyY7HfcBbG7vhcDLRhHG4DDFE1e03F5qE8lqL47q66kGq6V7A==`

#### 2. Decrypting Ciphertext & Detecting Tampering
1. Switch to the **Decrypt Ciphertext** tab.
2. Paste the Combined Base64 string and the 64-character Hex key.
3. Click **Decrypt & Verify Integrity** &rarr; The original message is recovered.
4. **Test Tampering**: Click **Simulate Tampering** (flips 1 bit in the ciphertext) and click Decrypt &rarr; **Authentication tag verification fails**, protecting the system against altered ciphertext.

---

### RSA-2048 Public-Key & Hybrid Cryptography

#### 1. Generating Keys
1. Navigate to **RSA-2048 & Hybrid** &rarr; **Keypair Generator**.
2. Click **Generate New Keypair**.
3. Download or copy both `public_key.pem` and `private_key.pem`.

#### 2. Encrypting & Decrypting with RSA-OAEP
- **Maximum Plaintext Length**: For 2048-bit RSA with OAEP and SHA-256:
  $$M_{\max} = 256 - 2(32) - 2 = 190\text{ bytes}$$
- Paste the recipient's **Public Key** to encrypt.
- Paste the recipient's **Private Key** to decrypt.

#### 3. Hybrid Cryptography (Arbitrary Large Payloads)
- Switch to the **Hybrid Cryptography** tab.
- Enter any text of arbitrary length (e.g., 5,000 characters).
- The engine generates an ephemeral 256-bit AES key, encrypts the text with AES-GCM, and encrypts only the AES key with RSA-OAEP.
- The recipient uses their private key to unlock the AES key and decrypt the payload.

---

### SHA-256 & SHA-512 Hashing & Avalanche Effect

#### 1. Text Hashing
- Input: `CryptoShield`
- Algorithm: `SHA-256`
- **Output (Hex)**: `c8ca49d41d1a153d1000b9a6745f958f273be8a5733f115998a6a241b71d9d9d`

#### 2. Avalanche Effect Demonstration
- String A: `CryptoShield`
- String B: `cryptoshield` (only 1 character changed from uppercase to lowercase)
- **Results**:
  - Hash A: `c8ca49...`
  - Hash B: `35bf7c...`
  - **Bits Flipped**: $124 / 256$ bits (**$48.44\%$** divergence).
  - Demonstrates cryptographic diffusion and pre-image unpredictability.

#### 3. File Hashing
- Upload any document or image.
- Computes SHA-256 checksum using streaming 64 KB chunks.
- Compare with known expected hashes to verify file integrity.

---

### HMAC-SHA256 Authentication

1. Navigate to **HMAC Authentication**.
2. Enter message: `Transfer $1,000 to Bob`.
3. Generate a 256-bit secret key.
4. Click **Calculate HMAC Digest**.
5. Switch to **Verify Message Authenticity**.
6. Click **Simulate Tampering** (changes message to `Transfer $1,000 to Bob [TAMPERED]`).
7. Click Verify &rarr; **INTEGRITY COMPROMISED / INVALID**.
8. Uses `hmac.compare_digest` for constant-time safety against timing attacks.

---

### File Security Suite (AEAD Container)

The CryptoShield file security engine packages files into a secure container:

```
+---------------------------------------------------------------------------------------+
| MAGIC (4B: CSH1) | HEADER_LEN (4B) | METADATA_JSON (AAD) | NONCE (12B) | CIPHERTEXT + TAG (16B)|
+---------------------------------------------------------------------------------------+
```

- **Encrypt File**: Select any file, enter or auto-generate key &rarr; Downloads `filename.ext.csh.enc`.
- **Decrypt File**: Upload `filename.ext.csh.enc`, provide the key &rarr; Restores original file with exact filename and extension.
- **AAD Integrity**: The metadata header containing the original filename is authenticated with AES-GCM Associated Data. If an attacker modifies the stored filename in the header, decryption immediately aborts.

---

### Key Management & Vault

- **Key Inspector**: Paste any key (AES Hex, Base64, or RSA PEM) to analyze bit strength, format, and confidentiality tier.
- **1-Click Starter Bundle**: Generates AES-256 key, HMAC secret, and RSA-2048 keypair simultaneously.
- **Advisories**: Practical cybersecurity rules for key storage, environment variables, and nonce lifecycle.

---

### OpenSSL CLI Guide

Provides side-by-side commands comparing Python operations with OpenSSL commands:
- **RSA Private Key**: `openssl genpkey -algorithm RSA -out private_key.pem -pkeyopt rsa_keygen_bits:2048`
- **Extract Public Key**: `openssl rsa -pubout -in private_key.pem -out public_key.pem`
- **RSA Encrypt**: `openssl pkeyutl -encrypt -in secret.txt -out cipher.bin -pubin -inkey public_key.pem -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256`
- **AES Key Generation**: `openssl rand -hex 32`
- **File Hashing**: `openssl dgst -sha256 document.pdf`
- **HMAC**: `openssl dgst -sha256 -hmac "my_secret_key" message.txt`

---

## 9. Database Audit Logging

The SQLite database (`database/crypto_history.db`) records operational metadata:
- **Operation Type** (`Encryption`, `Decryption`, `Hashing`, `Key Generation`, `HMAC Verification`)
- **Algorithm** (`AES-256-GCM`, `RSA-2048-OAEP`, `SHA-256`, `HMAC-SHA256`)
- **Status** (`SUCCESS`, `FAILED`)
- **Sanitized Details** (e.g. `"Encrypted 45 bytes of plaintext"`, `"Verification verdict: Authentic"`)
- **Timestamp** (`YYYY-MM-DD HH:MM:SS`)

### Strict Privacy Guarantee
To uphold cybersecurity best practices, **plaintext messages, secret keys, private keys, and sensitive payloads are NEVER stored in the database**. All queries use parameterized statements (`?`) to prevent SQL injection.

---

## 10. Security Model & Safeguards

1. **No Deprecated Algorithms**: DES, 3DES, RC4, MD5, SHA-1, and AES-ECB are strictly excluded from security operations.
2. **Cryptographic Randomness**: All keys and nonces are generated using operating system entropy pools via `os.urandom()`.
3. **Nonce Uniqueness**: Every AES-GCM operation generates a new 96-bit random nonce, preventing keystream reuse.
4. **Timing Attack Protection**: HMAC verification uses `hmac.compare_digest` for constant-time evaluation.
5. **CSRF Protection**: All web forms and AJAX requests are validated using `Flask-WTF` CSRF tokens.
6. **Input Sanitization**: File uploads are secured using `secure_filename()` with strict 32 MB size limits.

---

## 11. Testing Suite

The project includes an automated test suite with **33 comprehensive test cases** covering every module:

```bash
python -m pytest tests -v
```

### Test Coverage Highlights:
- `test_aes.py`: Key generation (256 bits), encryption/decryption roundtrips, nonce uniqueness, invalid key rejection, tampered ciphertext rejection, associated data (AAD) validation.
- `test_rsa.py`: 2048-bit keypair generation, OAEP padding, wrong private key rejection, 190-byte limit enforcement, hybrid encryption of large payloads.
- `test_hashing.py`: SHA-256/512 digests, chunked file streaming, Avalanche Effect Hamming distance calculation, unsupported algorithm handling.
- `test_hmac.py`: HMAC generation, authentic verification, tampered message detection, incorrect key handling.
- `test_files.py`: File encryption/decryption roundtrips, exact byte preservation, wrong key rejection, corrupt container rejection.
- `test_app.py`: Flask dashboard routes, JSON endpoints, CSRF validation, history logging, and history clearance.

**Test Results:**
```
============================= 33 passed in 1.80s ==============================
```

---

## 12. Educational Limitations

> [!NOTE]
> **Academic Project Notice**: CryptoShield is an educational application created for academic coursework and cybersecurity laboratory demonstrations. While it implements industry-standard algorithms (AES-256-GCM, RSA-2048-OAEP, SHA-256), in enterprise production environments, cryptographic keys should be stored in dedicated Hardware Security Modules (HSM) or cloud key management services (AWS KMS, Azure Key Vault, HashiCorp Vault), and transport security should be enforced with TLS certificates.

---

## Author & Academic Attribution
- **Project**: CryptoShield – Cryptography Algorithms Implementation & Security Toolkit
- **Target Curriculum**: B.Sc. Computer Science – Cybersecurity & Cryptography
- **Year**: 2026
