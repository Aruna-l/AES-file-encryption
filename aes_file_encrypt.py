import os
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes

def generate_key(password: str, salt: bytes = None) -> tuple[bytes, bytes]:
    """
    Generate a key from a password using PBKDF2
    """
    if salt is None:
        salt = get_random_bytes(16)  # 16-byte salt
    
    # Use PBKDF2 to derive a key from the password
    key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt,
        100000,  # Number of iterations
        dklen=32  # Length of the derived key (32 bytes = 256 bits)
    )
    return key, salt

def encrypt_file(input_file: str, output_file: str, password: str) -> None:
    """
    Encrypt a file using AES-256 in CBC mode
    """
    # Generate a random initialization vector (IV)
    iv = get_random_bytes(16)
    
    # Generate key from password
    key, salt = generate_key(password)
    
    # Create AES cipher object
    cipher = AES.new(key, AES.MODE_CBC, iv)
    
    # Get file size
    file_size = os.path.getsize(input_file)
    
    # Write salt, IV and original file size to output file
    with open(input_file, 'rb') as f_in, open(output_file, 'wb') as f_out:
        f_out.write(salt)
        f_out.write(iv)
        
        # Read and encrypt the file in chunks
        while True:
            chunk = f_in.read(64 * 1024)  # 64KB chunks
            if len(chunk) == 0:
                break
            elif len(chunk) % 16 != 0:
                chunk = pad(chunk, 16)
            f_out.write(cipher.encrypt(chunk))

def decrypt_file(input_file: str, output_file: str, password: str) -> bool:
    """
    Decrypt a file encrypted with encrypt_file()
    """
    try:
        with open(input_file, 'rb') as f_in:
            # Read salt and IV from the beginning of the file
            salt = f_in.read(16)
            iv = f_in.read(16)
            
            # Generate key from password and salt
            key, _ = generate_key(password, salt)
            
            # Create AES cipher object
            cipher = AES.new(key, AES.MODE_CBC, iv)
            
            # Read and decrypt the file in chunks
            with open(output_file, 'wb') as f_out:
                while True:
                    chunk = f_in.read(64 * 1024)  # 64KB chunks
                    if len(chunk) == 0:
                        break
                    decrypted_chunk = cipher.decrypt(chunk)
                    f_out.write(decrypted_chunk)
                
                # Remove padding from the last chunk
                with open(output_file, 'rb+') as f:
                    data = f.read()
                    try:
                        unpadded_data = unpad(data, 16)
                        f.seek(0)
                        f.write(unpadded_data)
                        f.truncate()
                    except ValueError:
                        # If unpadding fails, the password might be wrong
                        pass
        return True
    except Exception as e:
        print(f"Error during decryption: {str(e)}")
        return False

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='Encrypt or decrypt files using AES-256')
    parser.add_argument('mode', choices=['encrypt', 'decrypt'], help='Mode: encrypt or decrypt')
    parser.add_argument('input_file', help='Input file path')
    parser.add_argument('output_file', help='Output file path')
    
    args = parser.parse_args()
    
    # Get password securely
    import getpass
    password = getpass.getpass('Enter password: ')
    
    if args.mode == 'encrypt':
        encrypt_file(args.input_file, args.output_file, password)
        print(f"File encrypted successfully to {args.output_file}")
    else:  # decrypt
        if decrypt_file(args.input_file, args.output_file, password):
            print(f"File decrypted successfully to {args.output_file}")
        else:
            print("Decryption failed. Incorrect password or corrupted file.")

if __name__ == '__main__':
    main()
