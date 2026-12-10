"""
Client-side cryptography module.
All encryption and decryption happens here — the server never sees plaintext.

Scheme:
  - Each file is encrypted with a random AES-256-GCM key (the "file key")
  - The file key is encrypted with each authorized user's RSA-OAEP public key
  - Only users with their RSA private key can decrypt the file key, and thus the file
"""
import os
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.asymmetric.padding import OAEP, MGF1
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ── RSA Key Management ──────────────────────────────────────────────────────

def generate_rsa_keypair():
    """Generate a 2048-bit RSA key pair."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    return private_key, private_key.public_key()


def serialize_public_key(public_key) -> str:
    """Serialize RSA public key to PEM string for sending to server."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def load_public_key_from_pem(pem: str):
    """Load an RSA public key from PEM string."""
    return serialization.load_pem_public_key(pem.encode())


def save_private_key(private_key, path: str, password: bytes = None):
    """Save an encrypted RSA private key without replacing an existing file."""
    if not password:
        raise ValueError("A nonempty private-key passphrase is required")
    encryption = serialization.BestAvailableEncryption(password)
    with open(path, "xb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption
        ))


def load_private_key(path: str, password: bytes = None):
    """Load RSA private key from file."""
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=password)


# ── File Key Operations ──────────────────────────────────────────────────────

def generate_file_key() -> bytes:
    """Generate a random 256-bit AES file key."""
    return os.urandom(32)


def encrypt_file_key(file_key: bytes, public_key) -> str:
    """Encrypt AES file key with RSA-OAEP. Returns base64 string."""
    ciphertext = public_key.encrypt(
        file_key,
        OAEP(mgf=MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    return base64.b64encode(ciphertext).decode()


def decrypt_file_key(encrypted_file_key: str, private_key) -> bytes:
    """Decrypt AES file key with RSA private key."""
    ciphertext = base64.b64decode(encrypted_file_key)
    return private_key.decrypt(
        ciphertext,
        OAEP(mgf=MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )


# ── File Encryption / Decryption ─────────────────────────────────────────────

def encrypt_file(plaintext: bytes, file_key: bytes) -> bytes:
    """
    Encrypt file content using AES-256-GCM.
    Returns: nonce (12 bytes) + ciphertext+tag
    """
    nonce = os.urandom(12)
    aesgcm = AESGCM(file_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    return nonce + ciphertext


def decrypt_file(encrypted_data: bytes, file_key: bytes) -> bytes:
    """
    Decrypt file content using AES-256-GCM.
    Expects: nonce (12 bytes) + ciphertext+tag
    """
    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]
    aesgcm = AESGCM(file_key)
    return aesgcm.decrypt(nonce, ciphertext, None)


def sign_bytes(private_key, data: bytes) -> str:
    """Sign arbitrary bytes using RSA-PSS + SHA-256. Returns base64 signature."""
    signature = private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return base64.b64encode(signature).decode()


def verify_signature(public_key, data: bytes, signature_b64: str) -> bool:
    """Verify RSA-PSS + SHA-256 signature."""
    try:
        signature = base64.b64decode(signature_b64)
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False
