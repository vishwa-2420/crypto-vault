import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# AES-GCM standard nonce size is 12 bytes
NONCE_SIZE = 12

def encrypt_data(data: bytes, key: bytes) -> tuple[bytes, bytes]:
    """
    Encrypts data using AES-256-GCM.
    
    Args:
        data: The plaintext bytes.
        key: The 32-byte AES key.
        
    Returns:
        tuple[bytes, bytes]: (nonce, ciphertext_with_tag).
                             nonce is 12 bytes.
                             ciphertext_with_tag includes the auth tag appended.
                             
    Raises:
        ValueError: If key is not 32 bytes (256 bits).
    """
    if len(key) != 32:
        raise ValueError("Key must be 32 bytes for AES-256.")

    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_SIZE)
    
    # encrypt key, nonce, data, associated_data
    # We don't use associated_data (AAD) for this file format as the header is static/verified implicitly by the format parser,
    # but one could bind the header here. For simplicity in V1 file format, we skip AAD or just use empty bytes.
    ciphertext_with_tag = aesgcm.encrypt(nonce, data, None)
    
    return nonce, ciphertext_with_tag

def decrypt_data(ciphertext_with_tag: bytes, key: bytes, nonce: bytes) -> bytes:
    """
    Decrypts data using AES-256-GCM.
    
    Args:
        ciphertext_with_tag: The encrypted bytes (containing the appended auth tag).
        key: The 32-byte AES key.
        nonce: The 12-byte nonce used for encryption.
        
    Returns:
        bytes: The decrypted plaintext.
        
    Raises:
        ValueError: If key size is wrong.
        cryptography.exceptions.InvalidTag: If decryption fails (tampering or wrong key).
    """
    if len(key) != 32:
        raise ValueError("Key must be 32 bytes for AES-256.")
    
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"Nonce must be {NONCE_SIZE} bytes.")

    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext_with_tag, None)
