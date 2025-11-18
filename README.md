# AES File Protector

A secure file encryption/decryption tool with a user-friendly GUI, implementing AES-256 encryption in CBC mode with PBKDF2 key derivation.

## Features

- 🔒 Secure AES-256-CBC encryption
- 🔑 Password-based key derivation using PBKDF2-HMAC-SHA256
- 🛡️ Secure random salt and IV generation
- 📁 File drag & drop support
- 🎨 Modern, user-friendly interface
- ⚡ Fast encryption/decryption with progress indication

## Requirements

- Python 3.7+
- Windows, macOS, or Linux

## Installation

1. Clone this repository or download the source code
2. Install the required dependencies:

```bash
pip install -r requirements.txt
```

## Usage

1. Run the application:

```bash
python main.py
```

2. In the application:
   - Click "Browse..." or drag & drop a file to select it
   - Enter a strong password
   - Click "Encrypt File" or "Decrypt File" as needed
   - The processed file will be saved in the same directory as the original

## Security Notes

- Always use a strong, unique password for encryption
- The encrypted file contains the salt and IV needed for decryption
- The password is never stored or transmitted
- The original file is not deleted after encryption (you should manually delete it if needed)

## File Format

Encrypted files have the following structure:
```
[16 bytes salt][16 bytes IV][encrypted data...]
```

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
