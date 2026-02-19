# Secure File Share — ICT2213 Applied Cryptography

A platform for secure, encrypted file sharing with encryption-based access control.

## Cryptographic Design

- **AES-256-GCM** — Encrypts file content. A unique random key is generated per file.
- **RSA-2048 (OAEP)** — Each user has an RSA key pair. The file's AES key is encrypted with each authorized user's public key.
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
│   ├── auth.py               # Password hashing
│   └── crypto.py             # (intentionally minimal — server does no crypto)
├── client/                   # Python CLI client
│   ├── client.py             # CLI commands
│   └── crypto.py             # All encryption/decryption lives here
├── .env                      # Enviroment Credentials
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
# Edit .env credientials
```

### 3. Start the server
```bash
docker compose up --build
```
Server runs at `http://localhost:5000`

### 4. Install client dependencies
```bash
cd client
pip install -r requirements.txt
```

### 5. Use the client
```bash
# Register (generates RSA key pair locally)
python -m client.client register alice mypassword

# Login
python -m client.client login alice mypassword

# Upload a file
python -m client.client upload myfile.txt

# List accessible files
python -m client.client list

# Download a file (file_id from list)
python -m client.client download 1 output.txt

# Grant another user access
python -m client.client grant 1 bob

# Revoke access
python -m client.client revoke 1 bob
```

## Team Collaboration

- Each team member clones the repo and runs `docker compose up` to get a local server.
- The `.env` file is **never committed** (it's in `.gitignore`).
- Private keys are stored in `~/.secure_fileshare/` on each client machine — never committed.

## Deployment to Azure (for demo)

1. SSH into your Azure VM
2. Install Docker
3. Clone the repo and set up `.env`
4. Run `docker compose up -d`
5. Open port 5000 in Azure Network Security Group
