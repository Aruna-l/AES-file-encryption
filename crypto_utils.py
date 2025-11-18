import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding as sym_padding

# Constants
SALT_SIZE = 16  # 128 bits
IV_SIZE = 16    # 128 bits
KEY_SIZE = 32   # 256 bits
ITERATIONS = 100000

def derive_key(password: str, salt: bytes) -> bytes:
    """Derive a secure encryption key from a password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=ITERATIONS,
        backend=default_backend()
    )
    return kdf.derive(password.encode('utf-8'))

def encrypt_file(input_file: str, password: str) -> str:
    """
    Encrypt a file using AES-256-CBC.
    
    Args:
        input_file: Path to the file to encrypt
        password: Password for encryption
        
    Returns:
        str: Path to the encrypted file
    """
    # Generate random salt and IV
    salt = os.urandom(SALT_SIZE)
    iv = os.urandom(IV_SIZE)
    
    # Derive the encryption key
    key = derive_key(password, salt)
    
    # Create cipher object
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    
    # Create output file path
    output_file = f"{input_file}.aes"
    
    # Create a padder for PKCS7 padding
    padder = sym_padding.PKCS7(128).padder()
    
    with open(input_file, 'rb') as f_in, open(output_file, 'wb') as f_out:
        # Write salt and IV to the output file
        f_out.write(salt)
        f_out.write(iv)
        
        # Process file in chunks
        while True:
            chunk = f_in.read(65536)  # 64KB chunks
            if not chunk:
                break

            padded_chunk = padder.update(chunk)
            if padded_chunk:
                encrypted_chunk = encryptor.update(padded_chunk)
                f_out.write(encrypted_chunk)

        # Finalize padding/cipher and write remaining bytes
        padded_chunk = padder.finalize()
        encrypted_chunk = encryptor.update(padded_chunk) + encryptor.finalize()
        f_out.write(encrypted_chunk)
    
    return output_file

def decrypt_file(input_file: str, password: str) -> str:
    """
    Decrypt a file encrypted with encrypt_file.
    
    Args:
        input_file: Path to the encrypted file
        password: Password used for encryption
        
    Returns:
        str: Path to the decrypted file
    """
    with open(input_file, 'rb') as f_in:
        # Read salt and IV from the input file
        salt = f_in.read(SALT_SIZE)
        if len(salt) != SALT_SIZE:
            raise ValueError("Invalid encrypted file format")
            
        iv = f_in.read(IV_SIZE)
        if len(iv) != IV_SIZE:
            raise ValueError("Invalid encrypted file format")
        
        # Derive the decryption key
        key = derive_key(password, salt)
        
        # Create cipher object
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        
        # Always save decrypted file as decrypted.txt in the same directory as input file
        output_file = os.path.join(os.path.dirname(input_file), 'decrypted.txt')
        
        # Create an unpadder for PKCS7 padding
        unpadder = sym_padding.PKCS7(128).unpadder()
        
        with open(output_file, 'wb') as f_out:
            # Process file in chunks
            while True:
                chunk = f_in.read(65536)  # 64KB chunks
                if not chunk:
                    break

                decrypted_chunk = decryptor.update(chunk)
                if decrypted_chunk:
                    unpadded = unpadder.update(decrypted_chunk)
                    if unpadded:
                        f_out.write(unpadded)

            try:
                decrypted_chunk = decryptor.finalize()
                if decrypted_chunk:
                    f_out.write(unpadder.update(decrypted_chunk))
                f_out.write(unpadder.finalize())
            except ValueError as e:
                raise ValueError("Incorrect password or corrupted file") from e
    
    return output_file

def is_encrypted_file(file_path: str) -> bool:
    """Check if a file is encrypted by this application."""
    try:
        if not file_path.lower().endswith('.aes'):
            return False

        file_size = os.path.getsize(file_path)
        if file_size <= (SALT_SIZE + IV_SIZE):
            return False

        with open(file_path, 'rb') as f:
            salt = f.read(SALT_SIZE)
            iv = f.read(IV_SIZE)
            return len(salt) == SALT_SIZE and len(iv) == IV_SIZE
    except (IOError, OSError):
        return False
