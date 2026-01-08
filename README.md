# Cryptographic File Vault

**A secure, production-ready desktop application for encrypting sensitive files using authenticated encryption.**

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Status](https://img.shields.io/badge/status-stable-green)

---

## 📌 Project Overview

**CryptoVault** is a Python-based desktop tool designed to demonstrate **applied cryptography** best practices. It allows users to encrypt arbitrary files using **AES-256-GCM** (Galois/Counter Mode), protecting both confidentiality and integrity. Keys are securely derived from user passwords using **PBKDF2-HMAC-SHA256**.

The application is built with a modular architecture, separating the cryptographic core from the UI, ensuring auditability and ease of testing.

---

## ⭐ Resume Bullet Points

*   **Designed and implemented a secure file encryption tool** using **AES-256-GCM** for authenticated encryption, ensuring data integrity and confidentiality.
*   **Engineered robust key derivation logic** using **PBKDF2-HMAC-SHA256** with 600,000 iterations and random salts to mitigate rainbow table and brute-force attacks.
*   **Developed a modular Python desktop application** (Tkinter) with strict architectural separation between the UI and cryptographic business logic.

---

## 🔐 Cryptography & Security Design

This project adheres to **Stanford Crypto** principles (authenticated encryption, random nonces, and secure key derivation).

| Component | Choice | Reason |
| :--- | :--- | :--- |
| **Cipher** | **AES-256-GCM** | Provides **Authenticated Encryption (AEAD)**. Prevents ciphertext tampering (unlike CBC without MAC) and protects against padding oracle attacks. |
| **Key Derivation** | **PBKDF2-HMAC-SHA256** | Converts low-entropy passwords into 256-bit strong keys. Configuration: **600,000 iterations**, **16-byte random salt**. |
| **Randomness** | `os.urandom` | Uses the OS CSPRNG for generating salts and nonces. |
| **Failure Mode** | **Fail-Closed** | The system does not differentiate between "wrong password" and "corrupted file" (generic error) to prevent side-channel leaks. |

### File Format Specification
The encrypted `.vault` file structure is designed for versioning and integrity:

```text
[Magic: 4 bytes]    (b'VLT1')
[Version: 1 byte]   (0x01)
[Salt: 16 bytes]    (KDF Salt)
[Nonce: 12 bytes]   (AES-GCM Nonce)
[Ciphertext + Tag]  (Encrypted Payload + 16-byte Auth Tag)
```

---

## 🛡️ Threat Model

The application protects against specific threats while acknowledging limitations.

### Protections
*   **Casual Attackers / Disk Theft**: Encrypted files cannot be read without the Master Key.
*   **Tampering**: Modification of the encrypted file (even 1 bit) is detected by the GCM Authentication Tag, causing decryption to fail.
*   **Rainbow Table Attacks**: Mitigated by unique per-file 16-byte salts.

### Limitations (Out of Scope)
*   **Malware / Keyloggers**: If the host machine is compromised, the keystrokes (Master Key) can be stolen.
*   **RAM Analysis**: While the Python process is running, the key resides in memory. Python's managed memory model means we cannot guarantee immediate zeroization of memory.
*   **Weak Passwords**: The security ultimately depends on the strength of the user's Master Key.

---

## 🚀 Usage

### Prerequisites
*   Python 3.10+
*   `pip install -r requirements.txt`

### Running the App
```bash
python main.py
```

### Flow
1.  **Encrypt**: Select a file, enter a strong password, and click "Encrypt". A `.vault` file is created.
2.  **Decrypt**: Select a `.vault` file, enter the password. The original file is restored.

---

## 📂 Project Structure

```text
crypto_vault/
├── crypto/                 # Core Cryptographic Logic
│   ├── aes_cipher.py       # AES-GCM Encrypt/Decrypt
│   ├── key_derivation.py   # PBKDF2 Implementation
│   └── file_format.py      # Binary header parsing
├── ui/                     # User Interface
│   └── app.py              # Tkinter GUI Class
├── tests/                  # Unit Verification
│   └── test_crypto.py      # Crypto Unit Tests
├── main.py                 # Application Entry Point
└── requirements.txt        # Dependencies
```

---

## 📜 License
MIT License.
