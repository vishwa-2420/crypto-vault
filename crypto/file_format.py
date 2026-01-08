import struct

# File Format Definitions
MAGIC_BYTES = b'VLT1'
VERSION = 0x01

# Magic (4) + Version (1) + Salt (16) + Nonce (12) = 33 bytes
HEADER_FORMAT = '>4sB16s12s'
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)

class FileFormatError(Exception):
    """Raised when file format is invalid."""
    pass

def create_packet(salt: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """
    Creates a full binary packet for the .vault file.
    
    Format: [Magic 4b][Version 1b][Salt 16b][Nonce 12b][Ciphertext....]
    """
    header = struct.pack(HEADER_FORMAT, MAGIC_BYTES, VERSION, salt, nonce)
    return header + ciphertext

def parse_packet(data: bytes) -> tuple[bytes, bytes, bytes]:
    """
    Parses a .vault file binary blob.
    
    Args:
        data: The full file content (or at least the first chunks).
        
    Returns:
        tuple[bytes, bytes, bytes]: (salt, nonce, ciphertext_with_tag)
        
    Raises:
        FileFormatError: If magic bytes or version are incorrect.
    """
    if len(data) < HEADER_SIZE:
        raise FileFormatError("File is too short to be a valid CryptoVault file.")
    
    header_bytes = data[:HEADER_SIZE]
    ciphertext = data[HEADER_SIZE:]
    
    magic, ver, salt, nonce = struct.unpack(HEADER_FORMAT, header_bytes)
    
    if magic != MAGIC_BYTES:
        raise FileFormatError("Invalid file magic. Not a CryptoVault file.")
    
    if ver != VERSION:
        raise FileFormatError(f"Unsupported file version: {ver}. Expected {VERSION}.")
        
    return salt, nonce, ciphertext
