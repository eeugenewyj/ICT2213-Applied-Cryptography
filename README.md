# Secure File Share — ICT2213 Applied Cryptography

A platform for secure, encrypted file sharing with encryption-based access control.

## Cryptographic Design

- **AES-256-GCM** — Encrypts file content. A unique random key is generated per file.
- **RSA-2048 (OAEP)** — Each user has an RSA key pair. The file's AES key is encrypted with each authorized user's public key.
- **RSA-PSS (SHA-256)** — Files are signed on upload and every update, covering a hash of the ciphertext and a timestamp. The server verifies signatures before storing.
- **Argon2id** — Password hashing.
- **JWT** — Session authentication between client and server.
- **TLS (HTTPS)** — All client-server communication is encrypted in transit.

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
├── certs/                    # TLS certificates (not committed)
├── .env                      # Environment credentials (not committed)
└── .gitignore
```

## Quick Start

### 1. Prerequisites
- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (Windows/Mac) or Docker Engine (Linux)
- Python 3.12+ (for the client)
- OpenSSL (for generating TLS certificates)

### 2. Clone and configure

```bash
git clone <your-repo-url>
cd secure-fileshare
```

Create a `.env` file in the project root with the following variables:

```
DB_USER=your_db_user
DB_PASSWORD=your_db_password
DB_NAME=your_db_name
SECRET_KEY=your_secret_key
FLASK_ENV=development

Required credentials to put in test.env have been submitted alongside project files
```

### 3. Generate TLS certificates

The server runs over HTTPS using self-signed certificates. Generate them before starting:

```bash
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -keyout certs/key.pem -out certs/cert.pem -days 365 -nodes -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost"
```

### 4. Start the server

```bash
docker compose up --build
```

The server will be available at `https://localhost:5443`. The PostgreSQL database is exposed on host port `5433`.

### 5. Install client dependencies

From the project root:

```bash
pip install -r client/requirements.txt
```

### 6. Use the client

The client verifies the server certificate by default. For the self-signed localhost certificate generated above, set `VERIFY_SSL` to its path before running client commands:

```bash
export VERIFY_SSL=certs/cert.pem
```

In PowerShell, use `$env:VERIFY_SSL = "certs/cert.pem"` instead. Keep certificate verification enabled when using another server; set `VERIFY_SSL` to a trusted CA bundle if needed.

All client commands are run from the **project root** using `python -m client.client`:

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

If a file changes while an update, grant, or revoke is being prepared, the server returns `409`; fetch the current file and retry the command.

Files uploaded before signed version records were added cannot be verified by the current client. Recover them from a trusted copy and re-upload them with the current client.

## Key Management

Private keys are stored in `~/.secure_fileshare/<username>_private.pem`, encrypted with your passphrase. They are **never** sent to the server or committed to the repository.

## Verifying Encryption

Install `server/requirements.txt` on the host, then run the demo script to inspect raw database contents and confirm that all stored values are ciphertext:

```bash
python demo/verify_encryption.py
```

The demo script connects to host port `5433` by default. Set `DB_PORT` if you changed the Docker mapping, and keep your `.env` file present for the database credentials.

## Tests

After installing the server and client dependencies, run the security regression tests from the project root:

```bash
python -m unittest discover -s tests
```
