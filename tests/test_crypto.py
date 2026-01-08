import unittest
import os
from cryptography.exceptions import InvalidTag
from crypto import key_derivation, aes_cipher, file_format

class TestCrypto(unittest.TestCase):
    def test_key_derivation_structure(self):
        password = "secure_password"
        key, salt = key_derivation.derive_key(password)
        self.assertEqual(len(key), 32)
        self.assertEqual(len(salt), 16)
        
    def test_key_derivation_deterministic(self):
        password = "secure_password"
        salt = os.urandom(16)
        key1, _ = key_derivation.derive_key(password, salt)
        key2, _ = key_derivation.derive_key(password, salt)
        self.assertEqual(key1, key2)
        
    def test_key_derivation_uniqueness(self):
        password = "secure_password"
        key1, salt1 = key_derivation.derive_key(password)
        key2, salt2 = key_derivation.derive_key(password)
        self.assertNotEqual(salt1, salt2)
        self.assertNotEqual(key1, key2)

    def test_encryption_round_trip(self):
        key = os.urandom(32)
        plaintext = b"Secret Message"
        nonce, ciphertext = aes_cipher.encrypt_data(plaintext, key)
        
        decrypted = aes_cipher.decrypt_data(ciphertext, key, nonce)
        self.assertEqual(plaintext, decrypted)

    def test_decrypt_wrong_key(self):
        key1 = os.urandom(32)
        key2 = os.urandom(32)
        plaintext = b"Secret Message"
        nonce, ciphertext = aes_cipher.encrypt_data(plaintext, key1)
        
        with self.assertRaises(InvalidTag):
            aes_cipher.decrypt_data(ciphertext, key2, nonce)

    def test_tamper_detection(self):
        key = os.urandom(32)
        plaintext = b"Secret Message"
        nonce, ciphertext = aes_cipher.encrypt_data(plaintext, key)
        
        # Tamper with the last byte (auth tag)
        mutable_cipher = bytearray(ciphertext)
        mutable_cipher[-1] ^= 0xFF
        tampered_cipher = bytes(mutable_cipher)
        
        with self.assertRaises(InvalidTag):
            aes_cipher.decrypt_data(tampered_cipher, key, nonce)

    def test_file_format_packing(self):
        salt = os.urandom(16)
        nonce = os.urandom(12)
        ciphertext = b"encrypted_stuff"
        
        packet = file_format.create_packet(salt, nonce, ciphertext)
        parsed_salt, parsed_nonce, parsed_cipher = file_format.parse_packet(packet)
        
        self.assertEqual(salt, parsed_salt)
        self.assertEqual(nonce, parsed_nonce)
        self.assertEqual(ciphertext, parsed_cipher)

    def test_file_format_invalid_magic(self):
        bad_packet = b'BAD1' + b'\x00'*29
        with self.assertRaises(file_format.FileFormatError):
            file_format.parse_packet(bad_packet)

if __name__ == '__main__':
    unittest.main()
