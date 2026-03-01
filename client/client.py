"""
Secure File Share - CLI Client
Usage: python client.py <command> [args]

Commands:
  register <username> <password>
  login <username> <password>
  upload <filepath>
  download <file_id> <output_path>
  list
  grant <file_id> <username>
  revoke <file_id> <username>
  delete <file_id>
  current
  access <file_id>
"""
import sys
import os
import json
import requests
from pathlib import Path
from .crypto import (
    generate_rsa_keypair, serialize_public_key,
    load_private_key, save_private_key,
    generate_file_key, encrypt_file_key, decrypt_file_key,
    encrypt_file, decrypt_file
)

SERVER_URL = os.environ.get("SERVER_URL", "https://localhost:5443/api")
VERIFY_SSL = os.environ.get("VERIFY_SSL", "false").lower() != "false"

KEYS_DIR = Path.home() / ".secure_fileshare"
SESSION_FILE = KEYS_DIR / "session.json"


def _save_session(token: str, username: str):
    KEYS_DIR.mkdir(exist_ok=True)
    with open(SESSION_FILE, "w") as f:
        json.dump({"token": token, "username": username}, f)


def _load_session() -> dict:
    if not SESSION_FILE.exists():
        print("Not logged in. Run: python client.py login <username> <password>")
        sys.exit(1)
    with open(SESSION_FILE) as f:
        return json.load(f)


def _headers() -> dict:
    session = _load_session()
    return {"Authorization": f"Bearer {session['token']}"}


def _private_key_path(username: str) -> Path:
    return KEYS_DIR / f"{username}_private.pem"


# ── Commands ──────────────────────────────────────────────────────────────────

def cmd_register(username: str, password: str):
    # Generate RSA key pair for this user
    private_key, public_key = generate_rsa_keypair()

    # Save private key locally (never sent to server)
    KEYS_DIR.mkdir(exist_ok=True)
    save_private_key(private_key, _private_key_path(username))
    print(f"[+] RSA key pair generated. Private key saved to {_private_key_path(username)}")

    # Register with server, sending only public key
    resp = requests.post(f"{SERVER_URL}/register", json={
        "username": username,
        "password": password,
        "public_key": serialize_public_key(public_key)
    }, verify=VERIFY_SSL)
    print(f"[{'OK' if resp.ok else 'ERR'}] {resp.json().get('message') or resp.json().get('error')}")


def cmd_login(username: str, password: str):
    resp = requests.post(f"{SERVER_URL}/login", json={
        "username": username,
        "password": password
    }, verify=VERIFY_SSL)
    if resp.ok:
        token = resp.json()["access_token"]
        _save_session(token, username)
        print(f"[OK] Logged in as {username}")
    else:
        print(f"[ERR] {resp.json().get('error')}")


def cmd_upload(filepath: str):
    session = _load_session()
    private_key = load_private_key(_private_key_path(session["username"]))
    public_key = private_key.public_key()

    # Read and encrypt the file
    plaintext = Path(filepath).read_bytes()
    file_key = generate_file_key()
    encrypted_data = encrypt_file(plaintext, file_key)
    encrypted_file_key = encrypt_file_key(file_key, public_key)

    resp = requests.post(f"{SERVER_URL}/files", headers=_headers(), json={
        "filename": Path(filepath).name,
        "encrypted_data": encrypted_data.hex(),
        "encrypted_file_key": encrypted_file_key
    }, verify=VERIFY_SSL)
    print(f"[{'OK' if resp.ok else 'ERR'}] {resp.json()}")


def cmd_download(file_id: int, output_path: str):
    session = _load_session()
    private_key = load_private_key(_private_key_path(session["username"]))

    resp = requests.get(f"{SERVER_URL}/files/{file_id}", headers=_headers(), verify=VERIFY_SSL)
    if not resp.ok:
        print(f"[ERR] {resp.json().get('error')}")
        return

    data = resp.json()
    encrypted_data = bytes.fromhex(data["encrypted_data"])
    file_key = decrypt_file_key(data["encrypted_file_key"], private_key)
    plaintext = decrypt_file(encrypted_data, file_key)

    Path(output_path).write_bytes(plaintext)
    print(f"[OK] File saved to {output_path}")


def cmd_list():
    resp = requests.get(f"{SERVER_URL}/files", headers=_headers(),verify=VERIFY_SSL)
    files = resp.json()
    if not files:
        print("No files accessible.")
        return
    for f in files:
        owner_tag = " [owner]" if f["is_owner"] else ""
        print(f"  [{f['file_id']}] {f['filename']} — owned by {f['owner']}{owner_tag}")


def cmd_grant(file_id: int, target_username: str):
    session = _load_session()
    private_key = load_private_key(_private_key_path(session["username"]))

    # Download the file to get its encrypted key
    resp = requests.get(f"{SERVER_URL}/files/{file_id}", headers=_headers(), verify=VERIFY_SSL)
    if not resp.ok:
        print(f"[ERR] {resp.json().get('error')}")
        return

    data = resp.json()
    file_key = decrypt_file_key(data["encrypted_file_key"], private_key)

    # Fetch target user's public key from server
    resp = requests.get(f"{SERVER_URL}/users/{target_username}/public_key", headers=_headers(), verify=VERIFY_SSL)
    if not resp.ok:
        print(f"[ERR] User not found")
        return

    from .crypto import load_public_key_from_pem
    target_public_key = load_public_key_from_pem(resp.json()["public_key"])

    # Re-encrypt file key with target's public key
    encrypted_file_key_for_target = encrypt_file_key(file_key, target_public_key)

    resp = requests.post(f"{SERVER_URL}/files/{file_id}/access", headers=_headers(), json={
        "username": target_username,
        "encrypted_file_key": encrypted_file_key_for_target
    }, verify=VERIFY_SSL)
    print(f"[{'OK' if resp.ok else 'ERR'}] {resp.json()}")


def cmd_revoke(file_id: int, target_username: str):
    resp = requests.delete(f"{SERVER_URL}/files/{file_id}/access/{target_username}", headers=_headers(), verify=VERIFY_SSL)
    print(f"[{'OK' if resp.ok else 'ERR'}] {resp.json()}")
    
def cmd_delete(file_id: int):
    resp = requests.delete(f"{SERVER_URL}/files/{file_id}", headers=_headers(), verify=VERIFY_SSL)
    print(f"[{'OK' if resp.ok else 'ERR'}] {resp.json()}")
    
def cmd_current():
    session = _load_session()
    print(f"Logged in as: {session['username']}")

def cmd_access_list(file_id: int):
    resp = requests.get(f"{SERVER_URL}/files/{file_id}/access", headers=_headers(), verify=VERIFY_SSL)
    if not resp.ok:
        print(f"[ERR] {resp.json().get('error')}")
        return
    data = resp.json()
    print(f"Access list for file [{file_id}] '{data['filename']}':")
    for user in data["users"]:
        owner_tag = " [owner]" if user["is_owner"] else ""
        print(f"  - {user['username']}{owner_tag}")

# ── Entry Point ───────────────────────────────────────────────────────────────

COMMANDS = {
    "register": (cmd_register, ["username", "password"]),
    "login":    (cmd_login,    ["username", "password"]),
    "upload":   (cmd_upload,   ["filepath"]),
    "download": (cmd_download, ["file_id", "output_path"]),
    "list":     (cmd_list,     []),
    "grant":    (cmd_grant,    ["file_id", "username"]),
    "revoke":   (cmd_revoke,   ["file_id", "username"]),
    "delete":   (cmd_delete,   ["file_id"]),
    "current":   (cmd_current,   []),
    "access":   (cmd_access_list, ["file_id"]),
}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        print(__doc__)
        sys.exit(1)

    cmd_name = sys.argv[1]
    fn, arg_names = COMMANDS[cmd_name]
    args = sys.argv[2:]

    if len(args) != len(arg_names):
        print(f"Usage: python client.py {cmd_name} {' '.join(f'<{a}>' for a in arg_names)}")
        sys.exit(1)

    fn(*args)
