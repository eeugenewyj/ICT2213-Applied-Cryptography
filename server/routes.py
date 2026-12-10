import hashlib
from flask import Blueprint, request, jsonify
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from .models import db, User, File, FileAccess, FileVersion
from .auth import hash_password, verify_password
from .crypto import load_public_key_from_pem, verify_signature

api = Blueprint("api", __name__)


def _cipher_hash(encrypted_data: bytes) -> str:
    return hashlib.sha256(encrypted_data).hexdigest()


def _signature_payload(cipher_hash: str, signed_at: str) -> bytes:
    return f"{cipher_hash}|{signed_at}".encode()


def _latest_version(file_id: int):
    return FileVersion.query.filter_by(file_id=file_id).order_by(FileVersion.version_no.desc()).first()


def _checked_version(file_id: int, data: dict):
    expected = data.get("expected_version_no")
    if type(expected) is not int or expected < 1:
        return None, (jsonify({"error": "A valid expected_version_no is required"}), 400)
    latest = _latest_version(file_id)
    if not latest or latest.version_no != expected:
        return None, (jsonify({"error": "File changed; fetch the latest version and retry"}), 409)
    return latest, None


def register_routes(app):
    jwt = JWTManager(app)
    app.register_blueprint(api, url_prefix="/api")


@api.route("/register", methods=["POST"])
def register():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")
    public_key = data.get("public_key")  # Client sends RSA public key on registration

    if not all([username, password, public_key]):
        return jsonify({"error": "Missing fields"}), 400

    if User.query.filter_by(username=username).first():
        return jsonify({"error": "Username already exists"}), 409

    user = User(
        username=username,
        password_hash=hash_password(password),
        public_key=public_key
    )
    db.session.add(user)
    db.session.commit()

    return jsonify({"message": "Registered successfully"}), 201


@api.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data.get("username")
    password = data.get("password")

    user = User.query.filter_by(username=username).first()
    if not user or not verify_password(user.password_hash, password):
        return jsonify({"error": "Invalid credentials"}), 401

    token = create_access_token(identity=str(user.id))
    return jsonify({"access_token": token}), 200


@api.route("/users/<username>/public_key", methods=["GET"])
@jwt_required()
def get_public_key(username):
    """Allows clients to fetch another user's public key to grant them file access."""
    user = User.query.filter_by(username=username).first()
    if not user:
        return jsonify({"error": "User not found"}), 404
    return jsonify({"public_key": user.public_key}), 200


@api.route("/files", methods=["POST"])
@jwt_required()
def upload_file():
    """Upload encrypted file with version-1 signature metadata."""
    user_id = int(get_jwt_identity())
    data = request.get_json() or {}

    filename = data.get("filename")
    encrypted_data_hex = data.get("encrypted_data")
    encrypted_file_key = data.get("encrypted_file_key")
    signature = data.get("signature")
    signed_at = data.get("signed_at")

    if not all([filename, encrypted_data_hex, encrypted_file_key, signature, signed_at]):
        return jsonify({"error": "Missing fields"}), 400

    try:
        encrypted_data = bytes.fromhex(encrypted_data_hex)
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid encrypted_data format"}), 400

    user = User.query.get(user_id)
    payload = _signature_payload(_cipher_hash(encrypted_data), signed_at)
    if not verify_signature(load_public_key_from_pem(user.public_key), payload, signature):
        return jsonify({"error": "Invalid signature"}), 400

    file = File(filename=filename, encrypted_data=encrypted_data, owner_id=user_id)
    db.session.add(file)
    db.session.flush()

    # Give the owner access to their own file
    access = FileAccess(file_id=file.id, user_id=user_id, encrypted_file_key=encrypted_file_key)
    db.session.add(access)

    version = FileVersion(
        file_id=file.id,
        version_no=1,
        encrypted_data=encrypted_data,
        cipher_hash=_cipher_hash(encrypted_data),
        signer_user_id=user_id,
        signed_at=signed_at,
        signature=signature
    )
    db.session.add(version)
    db.session.commit()

    return jsonify({"file_id": file.id, "version_no": 1, "message": "File uploaded"}), 201


@api.route("/files", methods=["GET"])
@jwt_required()
def list_files():
    """List all files the current user has access to."""
    user_id = int(get_jwt_identity())
    accessible = FileAccess.query.filter_by(user_id=user_id).all()
    result = []
    for a in accessible:
        f = a.file
        latest = _latest_version(f.id)
        result.append({
            "file_id": f.id,
            "filename": f.filename,
            "owner": f.owner.username,
            "is_owner": f.owner_id == user_id,
            "latest_version": latest.version_no if latest else 0
        })
    return jsonify(result), 200


@api.route("/files/<int:file_id>", methods=["GET"])
@jwt_required()
def download_file(file_id):
    """Download encrypted file + key + latest version signature metadata."""
    user_id = int(get_jwt_identity())
    access = FileAccess.query.filter_by(file_id=file_id, user_id=user_id).first()

    if not access:
        return jsonify({"error": "Access denied"}), 403

    f = access.file
    latest = _latest_version(file_id)
    signer_username = latest.signer.username if latest else None
    return jsonify({
        "filename": f.filename,
        "encrypted_data": f.encrypted_data.hex(),
        "encrypted_file_key": access.encrypted_file_key,
        "version_no": latest.version_no if latest else 0,
        "cipher_hash": latest.cipher_hash if latest else None,
        "signed_at": latest.signed_at if latest else None,
        "signature": latest.signature if latest else None,
        "signer_username": signer_username
    }), 200


@api.route("/files/<int:file_id>", methods=["PUT"])
@jwt_required()
def update_file(file_id):
    """Update file content with per-version signature verification."""
    user_id = int(get_jwt_identity())
    f = File.query.filter_by(id=file_id).with_for_update().first()
    access = FileAccess.query.filter_by(file_id=file_id, user_id=user_id).first()

    if not f or not access:
        return jsonify({"error": "Access denied"}), 403

    data = request.get_json() or {}
    encrypted_data_hex = data.get("encrypted_data")
    signature = data.get("signature")
    signed_at = data.get("signed_at")

    if not all([encrypted_data_hex, signature, signed_at]):
        return jsonify({"error": "Missing fields"}), 400

    latest, error = _checked_version(file_id, data)
    if error:
        return error

    try:
        encrypted_data = bytes.fromhex(encrypted_data_hex)
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid encrypted_data format"}), 400

    signer = User.query.get(user_id)
    payload = _signature_payload(_cipher_hash(encrypted_data), signed_at)
    if not verify_signature(load_public_key_from_pem(signer.public_key), payload, signature):
        return jsonify({"error": "Invalid signature"}), 400

    next_version_no = latest.version_no + 1
    f.encrypted_data = encrypted_data

    version = FileVersion(
        file_id=file_id,
        version_no=next_version_no,
        encrypted_data=encrypted_data,
        cipher_hash=_cipher_hash(encrypted_data),
        signer_user_id=user_id,
        signed_at=signed_at,
        signature=signature
    )
    db.session.add(version)
    db.session.commit()

    return jsonify({"message": "File updated", "version_no": next_version_no}), 200


@api.route("/files/<int:file_id>/access", methods=["POST"])
@jwt_required()
def grant_access(file_id):
    """Owner grants another user access by providing the AES key encrypted with their public key."""
    user_id = int(get_jwt_identity())
    f = File.query.filter_by(id=file_id).with_for_update().first()

    if not f or f.owner_id != user_id:
        return jsonify({"error": "Only the owner can grant access"}), 403

    data = request.get_json() or {}
    target_username = data.get("username")
    encrypted_file_key = data.get("encrypted_file_key")  # AES key encrypted with target's public key

    if not target_username or not encrypted_file_key:
        return jsonify({"error": "Missing fields"}), 400

    _, error = _checked_version(file_id, data)
    if error:
        return error

    target = User.query.filter_by(username=target_username).first()
    if not target:
        return jsonify({"error": "User not found"}), 404

    existing = FileAccess.query.filter_by(file_id=file_id, user_id=target.id).first()
    if existing:
        return jsonify({"error": "User already has access"}), 409

    access = FileAccess(file_id=file_id, user_id=target.id, encrypted_file_key=encrypted_file_key)
    db.session.add(access)
    db.session.commit()

    return jsonify({"message": f"Access granted to {target_username}"}), 200


@api.route("/files/<int:file_id>/revoke_rotate", methods=["POST"])
@jwt_required()
def revoke_access_with_rotation(file_id):
    """
    Owner revokes a user's access and atomically rotates file encryption material.
    Client provides:
      - new encrypted file data (hex)
      - new per-user encrypted file keys for all remaining authorized users
      - signature metadata for this new version
    """
    user_id = int(get_jwt_identity())
    f = File.query.filter_by(id=file_id).with_for_update().first()

    if not f or f.owner_id != user_id:
        return jsonify({"error": "Only the owner can revoke access"}), 403

    data = request.get_json() or {}
    target_username = data.get("username")
    encrypted_data_hex = data.get("encrypted_data")
    encrypted_keys = data.get("encrypted_keys")
    signature = data.get("signature")
    signed_at = data.get("signed_at")

    if not target_username or not encrypted_data_hex or not isinstance(encrypted_keys, dict) or not signature or not signed_at:
        return jsonify({"error": "Missing fields"}), 400

    latest, error = _checked_version(file_id, data)
    if error:
        return error

    target = User.query.filter_by(username=target_username).first()
    if not target:
        return jsonify({"error": "User not found"}), 404

    if target.id == f.owner_id:
        return jsonify({"error": "Owner access cannot be revoked"}), 400

    target_access = FileAccess.query.filter_by(file_id=file_id, user_id=target.id).first()
    if not target_access:
        return jsonify({"error": "User does not have access"}), 404

    remaining_access = FileAccess.query.filter(
        FileAccess.file_id == file_id,
        FileAccess.user_id != target.id
    ).all()

    required_usernames = {entry.user.username for entry in remaining_access}
    provided_usernames = set(encrypted_keys.keys())

    missing = sorted(required_usernames - provided_usernames)
    unexpected = sorted(provided_usernames - required_usernames)
    if missing or unexpected:
        return jsonify({
            "error": "Encrypted keys must match remaining authorized users",
            "missing_usernames": missing,
            "unexpected_usernames": unexpected
        }), 400

    try:
        new_encrypted_data = bytes.fromhex(encrypted_data_hex)
    except (TypeError, ValueError):
        return jsonify({"error": "Invalid encrypted_data format"}), 400

    owner = User.query.get(user_id)
    payload = _signature_payload(_cipher_hash(new_encrypted_data), signed_at)
    if not verify_signature(load_public_key_from_pem(owner.public_key), payload, signature):
        return jsonify({"error": "Invalid signature"}), 400

    next_version_no = latest.version_no + 1

    f.encrypted_data = new_encrypted_data
    db.session.delete(target_access)
    for entry in remaining_access:
        entry.encrypted_file_key = encrypted_keys[entry.user.username]

    version = FileVersion(
        file_id=file_id,
        version_no=next_version_no,
        encrypted_data=new_encrypted_data,
        cipher_hash=_cipher_hash(new_encrypted_data),
        signer_user_id=user_id,
        signed_at=signed_at,
        signature=signature
    )
    db.session.add(version)
    db.session.commit()
    return jsonify({
        "message": f"Access revoked for {target_username} with key rotation",
        "version_no": next_version_no
    }), 200

## Delete function 
@api.route("/files/<int:file_id>", methods=["DELETE"])
@jwt_required()
def delete_file(file_id):
    """Owner deletes a file and all associated access entries."""
    user_id = int(get_jwt_identity())
    f = File.query.get(file_id)

    if not f or f.owner_id != user_id:
        return jsonify({"error": "Only the owner can delete a file"}), 403

    db.session.delete(f)
    db.session.commit()

    return jsonify({"message": "File deleted"}), 200

## List who has access 
@api.route("/files/<int:file_id>/access", methods=["GET"])
@jwt_required()
def list_access(file_id):
    """Owner can view which users have access to a file."""
    user_id = int(get_jwt_identity())
    f = File.query.get(file_id)

    if not f or f.owner_id != user_id:
        return jsonify({"error": "Only the owner can view the access list"}), 403

    access_entries = FileAccess.query.filter_by(file_id=file_id).all()
    users = []
    for a in access_entries:
        users.append({
            "username": a.user.username,
            "is_owner": a.user_id == f.owner_id
        })

    return jsonify({"filename": f.filename, "users": users}), 200
