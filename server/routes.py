from flask import Blueprint, request, jsonify
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from .models import db, User, File, FileAccess
from .auth import hash_password, verify_password

api = Blueprint("api", __name__)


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
    """Upload an encrypted file. Client sends ciphertext + encrypted AES key."""
    user_id = int(get_jwt_identity())
    data = request.get_json()

    filename = data.get("filename")
    encrypted_data = bytes.fromhex(data.get("encrypted_data"))  # AES-GCM ciphertext
    encrypted_file_key = data.get("encrypted_file_key")         # AES key encrypted with uploader's RSA public key

    if not all([filename, encrypted_data, encrypted_file_key]):
        return jsonify({"error": "Missing fields"}), 400

    file = File(filename=filename, encrypted_data=encrypted_data, owner_id=user_id)
    db.session.add(file)
    db.session.flush()

    # Give the owner access to their own file
    access = FileAccess(file_id=file.id, user_id=user_id, encrypted_file_key=encrypted_file_key)
    db.session.add(access)
    db.session.commit()

    return jsonify({"file_id": file.id, "message": "File uploaded"}), 201


@api.route("/files", methods=["GET"])
@jwt_required()
def list_files():
    """List all files the current user has access to."""
    user_id = int(get_jwt_identity())
    accessible = FileAccess.query.filter_by(user_id=user_id).all()
    result = []
    for a in accessible:
        f = a.file
        result.append({
            "file_id": f.id,
            "filename": f.filename,
            "owner": f.owner.username,
            "is_owner": f.owner_id == user_id
        })
    return jsonify(result), 200


@api.route("/files/<int:file_id>", methods=["GET"])
@jwt_required()
def download_file(file_id):
    """Download encrypted file + the encrypted AES key for the requesting user."""
    user_id = int(get_jwt_identity())
    access = FileAccess.query.filter_by(file_id=file_id, user_id=user_id).first()

    if not access:
        return jsonify({"error": "Access denied"}), 403

    f = access.file
    return jsonify({
        "filename": f.filename,
        "encrypted_data": f.encrypted_data.hex(),
        "encrypted_file_key": access.encrypted_file_key
    }), 200


@api.route("/files/<int:file_id>", methods=["PUT"])
@jwt_required()
def update_file(file_id):
    """Update file content. User must have access."""
    user_id = int(get_jwt_identity())
    access = FileAccess.query.filter_by(file_id=file_id, user_id=user_id).first()

    if not access:
        return jsonify({"error": "Access denied"}), 403

    data = request.get_json()
    f = access.file
    f.encrypted_data = bytes.fromhex(data.get("encrypted_data"))
    db.session.commit()

    return jsonify({"message": "File updated"}), 200


@api.route("/files/<int:file_id>/access", methods=["POST"])
@jwt_required()
def grant_access(file_id):
    """Owner grants another user access by providing the AES key encrypted with their public key."""
    user_id = int(get_jwt_identity())
    f = File.query.get(file_id)

    if not f or f.owner_id != user_id:
        return jsonify({"error": "Only the owner can grant access"}), 403

    data = request.get_json()
    target_username = data.get("username")
    encrypted_file_key = data.get("encrypted_file_key")  # AES key encrypted with target's public key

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


@api.route("/files/<int:file_id>/access/<username>", methods=["DELETE"])
@jwt_required()
def revoke_access(file_id, username):
    """Owner revokes a user's access."""
    user_id = int(get_jwt_identity())
    f = File.query.get(file_id)

    if not f or f.owner_id != user_id:
        return jsonify({"error": "Only the owner can revoke access"}), 403

    target = User.query.filter_by(username=username).first()
    if not target:
        return jsonify({"error": "User not found"}), 404

    access = FileAccess.query.filter_by(file_id=file_id, user_id=target.id).first()
    if not access:
        return jsonify({"error": "User does not have access"}), 404

    db.session.delete(access)
    db.session.commit()

    return jsonify({"message": f"Access revoked for {username}"}), 200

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
