# Secure File Share — ICT2213 Applied Cryptography

A platform for secure, encrypted file sharing with encryption-based access control.

## Cryptographic Design

- **AES-256-GCM** — Encrypts file content. A unique random key is generated per file.
- **RSA-2048 (OAEP)** — Each user has an RSA key pair. The file's AES key is encrypted with each authorized user's public key.
- **RSA-PSS (SHA-256)** — Files are signed on upload and every update, covering a hash of the ciphertext and a timestamp. The server verifies signatures before storing.
- **Argon2id** — Password hashing.
- **JWT** — Session authentication between client and server.

The server **never** sees plaintext file content or plaintext file keys. Even with full database access, an attacker only obtains ciphertext.

## Project Structure

```
secure-fileshare/
├── docker-compose.yml        # Spins up server + postgres
├── docker/
│   └── Dockerfile.server
├── server/                   # Flask backend
│   ├── app.py
│   ├── models.py             # DB schema
│   ├── routes.py             # API endpoints
│   ├── auth.py               # Password hashing (Argon2id)
│   └── crypto.py             # Signature verification (server never decrypts)
├── client/                   # Python CLI client
│   ├── client.py             # CLI commands
│   └── crypto.py             # All encryption/decryption lives here
├── demo/
│   └── verify_encryption.py  # Inspect raw DB contents to confirm encryption
├── .env                      # Environment credentials (never committed)
└── .gitignore
```

## Quick Start

### 1. Prerequisites
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows/Mac) or Docker Engine (Linux)
- Python 3.12+ (for the client)

### 2. Clone and configure
```bash
git clone <your-repo-url>
cd secure-fileshare
cp .env.example .env   # fill in DB_USER, DB_PASSWORD, DB_NAME, SECRET_KEY
```

### 3. Start the server
```bash
docker compose up --build
```
Server runs at `https://localhost:5443` (TLS — place your certs in `certs/`)

### 4. Install client dependencies
```bash
cd client
pip install -r requirements.txt
```

### 5. Use the client

```bash
# Register (generates RSA key pair locally, prompts for a passphrase)
python -m client.client register alice mypassword

# Login
python -m client.client login alice mypassword

# Show current logged-in user
python -m client.client current

# Upload a file (encrypts locally before sending)
python -m client.client upload myfile.txt

# List accessible files
python -m client.client list

# Download and decrypt a file (file_id from list)
python -m client.client download 1 output.txt

# Update file content (re-encrypts with existing key, creates new version)
python -m client.client update 1 updated_file.txt

# Grant another user access (re-wraps the AES key for their public key)
python -m client.client grant 1 bob

# Revoke access with key rotation (re-encrypts file under a fresh AES key)
python -m client.client revoke 1 bob

# View who has access to a file (owner only)
python -m client.client access 1

# Delete a file (owner only)
python -m client.client delete 1
```

## Key Management

Private keys are stored in `~/.secure_fileshare/<username>_private.pem`, encrypted with your passphrase. They are **never** sent to the server or committed to the repository.

## Verifying Encryption

Run the demo script to inspect raw database contents and confirm that all stored values are ciphertext:

```bash
cd demo
python verify_encryption.py
```

## Team Collaboration

Each team member clones the repo and runs `docker compose up` to get a local server. The `.env` file and all `*.pem` / `*.key` / `*.p12` files are excluded from version control via `.gitignore`.