"""
Secure File Share - CLI Client
Usage: python client.py <command> [args]

Commands:
  register <username> <password>
  login <username> <password>
  upload <filepath>
  download <file_id> <output_path>
  update <file_id> <filepath>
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
import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import Path

import getpass
import requests

from .crypto import (
    generate_rsa_keypair,
    serialize_public_key,
    load_private_key,
    save_private_key,
    generate_file_key,
    encrypt_file_key,
    decrypt_file_key,
    encrypt_file,
    decrypt_file,
    load_public_key_from_pem,
    sign_bytes,
    verify_signature,
)

SERVER_URL = os.environ.get("SERVER_URL", "https://localhost:5443/api")
_ssl_setting = os.environ.get("VERIFY_SSL", "true")
VERIFY_SSL = _ssl_setting.lower() == "true" if _ssl_setting.lower() in ("true", "false") else _ssl_setting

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

def _load_private_key_interactive(username: str):
    passphrase = getpass.getpass("Enter your private key passphrase: ").encode()
    try:
        return load_private_key(_private_key_path(username), password=passphrase)
    except Exception:
        print("[ERR] Wrong passphrase or corrupted key.")
        sys.exit(1)


def _cipher_hash(encrypted_data: bytes) -> str:
    return hashlib.sha256(encrypted_data).hexdigest()


def _signed_at() -> str:
    return datetime.now(timezone.utc).isoformat()


def _signature_payload(cipher_hash: str, signed_at: str) -> bytes:
    return f"{cipher_hash}|{signed_at}".encode()


def _verified_file_response(data: dict):
    required = ("encrypted_data", "encrypted_file_key", "cipher_hash", "signed_at", "signature", "signer_username")
    if any(not data.get(field) for field in required) or type(data.get("version_no")) is not int or data["version_no"] < 1:
        print("[ERR] File response is missing required signature metadata.")
        return None

    try:
        encrypted_data = bytes.fromhex(data["encrypted_data"])
    except (TypeError, ValueError):
        print("[ERR] Invalid ciphertext in file response.")
        return None

    cipher_hash = _cipher_hash(encrypted_data)
    if cipher_hash != data["cipher_hash"]:
        print("[ERR] Ciphertext hash mismatch from server metadata.")
        return None

    signer_resp = requests.get(
        f"{SERVER_URL}/users/{data['signer_username']}/public_key",
        headers=_headers(),
        verify=VERIFY_SSL,
    )
    if not signer_resp.ok:
        print("[ERR] Could not fetch signer public key.")
        return None

    try:
        signer_pk = load_public_key_from_pem(signer_resp.json()["public_key"])
    except (KeyError, TypeError, ValueError):
        print("[ERR] Invalid signer public key.")
        return None
    payload = _signature_payload(cipher_hash, data["signed_at"])
    if not verify_signature(signer_pk, payload, data["signature"]):
        print("[ERR] Signature verification failed. File may be tampered.")
        return None

    print(f"[OK] Signature verified for version {data['version_no']} by {data['signer_username']}.")
    return encrypted_data


# Commands

def cmd_register(username: str, password: str):
    KEYS_DIR.mkdir(exist_ok=True)
    key_path = _private_key_path(username)
    if key_path.exists():
        print(f"[ERR] Private key already exists at {key_path}; registration stopped.")
        return

    passphrase = getpass.getpass("Set a passphrase to protect your private key: ").encode()
    if not passphrase:
        print("[ERR] Private key passphrase cannot be empty.")
        return

    private_key, public_key = generate_rsa_keypair()
    pending_path = KEYS_DIR / f".{username}.{uuid.uuid4().hex}.pending"
    save_private_key(private_key, pending_path, password=passphrase)

    try:
        resp = requests.post(
            f"{SERVER_URL}/register",
            json={
                "username": username,
                "password": password,
                "public_key": serialize_public_key(public_key),
            },
            verify=VERIFY_SSL,
        )
    except requests.RequestException:
        print(f"[ERR] Registration outcome unknown. Private key retained at {pending_path}.")
        return

    if resp.ok:
        try:
            os.link(pending_path, key_path)
        except OSError as exc:
            print(f"[ERR] Account registered, but private key could not be placed at {key_path}: {exc}")
            print(f"[ERR] Recover the encrypted private key from {pending_path}.")
            return
        pending_path.unlink()
        print(f"[+] RSA key pair generated. Private key saved to {key_path}")
    else:
        pending_path.unlink()
    print(f"[{'OK' if resp.ok else 'ERR'}] {resp.json().get('message') or resp.json().get('error')}")


def cmd_login(username: str, password: str):
    resp = requests.post(
        f"{SERVER_URL}/login",
        json={"username": username, "password": password},
        verify=VERIFY_SSL,
    )
    if resp.ok:
        token = resp.json()["access_token"]
        _save_session(token, username)
        print(f"[OK] Logged in as {username}")
    else:
        print(f"[ERR] {resp.json().get('error')}")


def cmd_upload(filepath: str):
    session = _load_session()
    private_key = _load_private_key_interactive(session["username"])
    public_key = private_key.public_key()

    plaintext = Path(filepath).read_bytes()
    file_key = generate_file_key()
    encrypted_data = encrypt_file(plaintext, file_key)
    encrypted_file_key = encrypt_file_key(file_key, public_key)

    signed_at = _signed_at()
    signature = sign_bytes(private_key, _signature_payload(_cipher_hash(encrypted_data), signed_at))

    resp = requests.post(
        f"{SERVER_URL}/files",
        headers=_headers(),
        json={
            "filename": Path(filepath).name,
            "encrypted_data": encrypted_data.hex(),
            "encrypted_file_key": encrypted_file_key,
            "signed_at": signed_at,
            "signature": signature,
        },
        verify=VERIFY_SSL,
    )
    print(f"[{'OK' if resp.ok else 'ERR'}] {resp.json()}")


def cmd_download(file_id: int, output_path: str):
    session = _load_session()
    private_key = _load_private_key_interactive(session["username"])

    resp = requests.get(f"{SERVER_URL}/files/{file_id}", headers=_headers(), verify=VERIFY_SSL)
    if not resp.ok:
        print(f"[ERR] {resp.json().get('error')}")
        return

    data = resp.json()
    encrypted_data = _verified_file_response(data)
    if encrypted_data is None:
        return

    file_key = decrypt_file_key(data["encrypted_file_key"], private_key)
    plaintext = decrypt_file(encrypted_data, file_key)

    Path(output_path).write_bytes(plaintext)
    print(f"[OK] File saved to {output_path}")


def cmd_update(file_id: int, filepath: str):
    session = _load_session()
    private_key = _load_private_key_interactive(session["username"])
    

    download_resp = requests.get(f"{SERVER_URL}/files/{file_id}", headers=_headers(), verify=VERIFY_SSL)
    if not download_resp.ok:
        print(f"[ERR] {download_resp.json().get('error')}")
        return

    current = download_resp.json()
    if _verified_file_response(current) is None:
        return
    file_key = decrypt_file_key(current["encrypted_file_key"], private_key)

    plaintext = Path(filepath).read_bytes()
    encrypted_data = encrypt_file(plaintext, file_key)
    signed_at = _signed_at()
    signature = sign_bytes(private_key, _signature_payload(_cipher_hash(encrypted_data), signed_at))

    resp = requests.put(
        f"{SERVER_URL}/files/{file_id}",
        headers=_headers(),
        json={
            "encrypted_data": encrypted_data.hex(),
            "expected_version_no": current["version_no"],
            "signed_at": signed_at,
            "signature": signature,
        },
        verify=VERIFY_SSL,
    )
    print(f"[{'OK' if resp.ok else 'ERR'}] {resp.json()}")


def cmd_list():
    resp = requests.get(f"{SERVER_URL}/files", headers=_headers(), verify=VERIFY_SSL)
    files = resp.json()
    if not files:
        print("No files accessible.")
        return
    for f in files:
        owner_tag = " [owner]" if f["is_owner"] else ""
        version = f.get("latest_version", 0)
        print(f"  [{f['file_id']}] {f['filename']} (v{version}) - owned by {f['owner']}{owner_tag}")


def cmd_grant(file_id: int, target_username: str):
    session = _load_session()
    private_key = _load_private_key_interactive(session["username"])

    resp = requests.get(f"{SERVER_URL}/files/{file_id}", headers=_headers(), verify=VERIFY_SSL)
    if not resp.ok:
        print(f"[ERR] {resp.json().get('error')}")
        return

    data = resp.json()
    if _verified_file_response(data) is None:
        return
    file_key = decrypt_file_key(data["encrypted_file_key"], private_key)

    resp = requests.get(
        f"{SERVER_URL}/users/{target_username}/public_key",
        headers=_headers(),
        verify=VERIFY_SSL,
    )
    if not resp.ok:
        print("[ERR] User not found")
        return

    target_public_key = load_public_key_from_pem(resp.json()["public_key"])
    encrypted_file_key_for_target = encrypt_file_key(file_key, target_public_key)

    resp = requests.post(
        f"{SERVER_URL}/files/{file_id}/access",
        headers=_headers(),
        json={
            "username": target_username,
            "encrypted_file_key": encrypted_file_key_for_target,
            "expected_version_no": data["version_no"],
        },
        verify=VERIFY_SSL,
    )
    print(f"[{'OK' if resp.ok else 'ERR'}] {resp.json()}")


def cmd_revoke(file_id: int, target_username: str):
    """
    Revoke access with key rotation:
      1) Decrypt current file
      2) Re-encrypt file with a fresh AES key
      3) Re-wrap the new AES key for each remaining authorized user
      4) Submit atomic revoke+rotate request
    """
    session = _load_session()
    owner_username = session["username"]
    private_key = _load_private_key_interactive(owner_username)

    resp = requests.get(f"{SERVER_URL}/files/{file_id}", headers=_headers(), verify=VERIFY_SSL)
    if not resp.ok:
        print(f"[ERR] {resp.json().get('error')}")
        return
    current_file = resp.json()
    encrypted_data = _verified_file_response(current_file)
    if encrypted_data is None:
        return

    try:
        current_file_key = decrypt_file_key(current_file["encrypted_file_key"], private_key)
        plaintext = decrypt_file(encrypted_data, current_file_key)
    except Exception as e:
        print(f"[ERR] Failed to decrypt current file state: {e}")
        return

    resp = requests.get(f"{SERVER_URL}/files/{file_id}/access", headers=_headers(), verify=VERIFY_SSL)
    if not resp.ok:
        print(f"[ERR] {resp.json().get('error')}")
        return
    access_data = resp.json()
    current_usernames = [u["username"] for u in access_data.get("users", [])]

    if target_username not in current_usernames:
        print(f"[ERR] User '{target_username}' does not have access.")
        return

    if target_username == owner_username:
        print("[ERR] Owner access cannot be revoked.")
        return

    remaining_usernames = [u for u in current_usernames if u != target_username]

    new_file_key = generate_file_key()
    new_encrypted_data_bytes = encrypt_file(plaintext, new_file_key)

    encrypted_keys = {}
    for username in remaining_usernames:
        pk_resp = requests.get(
            f"{SERVER_URL}/users/{username}/public_key",
            headers=_headers(),
            verify=VERIFY_SSL,
        )
        if not pk_resp.ok:
            print(f"[ERR] Failed to fetch public key for '{username}'")
            return

        public_key = load_public_key_from_pem(pk_resp.json()["public_key"])
        encrypted_keys[username] = encrypt_file_key(new_file_key, public_key)

    signed_at = _signed_at()
    signature = sign_bytes(private_key, _signature_payload(_cipher_hash(new_encrypted_data_bytes), signed_at))

    resp = requests.post(
        f"{SERVER_URL}/files/{file_id}/revoke_rotate",
        headers=_headers(),
        json={
            "username": target_username,
            "encrypted_data": new_encrypted_data_bytes.hex(),
            "expected_version_no": current_file["version_no"],
            "encrypted_keys": encrypted_keys,
            "signed_at": signed_at,
            "signature": signature,
        },
        verify=VERIFY_SSL,
    )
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


COMMANDS = {
    "register": (cmd_register, ["username", "password"]),
    "login": (cmd_login, ["username", "password"]),
    "upload": (cmd_upload, ["filepath"]),
    "download": (cmd_download, ["file_id", "output_path"]),
    "update": (cmd_update, ["file_id", "filepath"]),
    "list": (cmd_list, []),
    "grant": (cmd_grant, ["file_id", "username"]),
    "revoke": (cmd_revoke, ["file_id", "username"]),
    "delete": (cmd_delete, ["file_id"]),
    "current": (cmd_current, []),
    "access": (cmd_access_list, ["file_id"]),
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
