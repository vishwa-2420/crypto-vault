import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Constants based on modern best practices (2025+)
# OWASP recommends 600,000 iterations for PBKDF2-HMAC-SHA256
ITERATIONS = 600_000
SALT_SIZE = 16  # 128 bits
KEY_LENGTH = 32  # 256 bits for AES-256

def derive_key(password: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    """
    Derives a 256-bit key from a password using PBKDF2-HMAC-SHA256.
    
    Args:
        password: The user-supplied master key.
        salt: Optional salt. If None, a new random 16-byte salt is generated.
        
    Returns:
        tuple[bytes, bytes]: (derived_key, salt).
                             derived_key is 32 bytes.
                             salt is 16 bytes.
    """
    if salt is None:
        salt = os.urandom(SALT_SIZE)
    
    if len(salt) != SALT_SIZE:
        raise ValueError(f"Salt must be exactly {SALT_SIZE} bytes.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=ITERATIONS,
    )
    
    key = kdf.derive(password.encode('utf-8'))
    return key, salt
