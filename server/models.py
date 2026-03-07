from flask_sqlalchemy import SQLAlchemy
from datetime import datetime

db = SQLAlchemy()


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.Text, nullable=False)        # Argon2 hash
    public_key = db.Column(db.Text, nullable=False)           # RSA public key (PEM)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    files_owned = db.relationship("File", backref="owner", lazy=True)
    file_access = db.relationship("FileAccess", backref="user", lazy=True)
    signed_versions = db.relationship("FileVersion", backref="signer", lazy=True)


class File(db.Model):
    __tablename__ = "files"

    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(255), nullable=False)
    encrypted_data = db.Column(db.LargeBinary, nullable=False)  # AES-GCM ciphertext
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    access_list = db.relationship("FileAccess", backref="file", lazy=True,
                                  cascade="all, delete-orphan")
    versions = db.relationship("FileVersion", backref="file", lazy=True,
                               cascade="all, delete-orphan")


class FileAccess(db.Model):
    """
    Stores the file's AES key, encrypted with each authorized user's RSA public key.
    This is the core of encryption-based access control.
    The server never sees the plaintext AES key.
    """
    __tablename__ = "file_access"

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("files.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    encrypted_file_key = db.Column(db.Text, nullable=False)   # AES key encrypted with user's RSA public key

    __table_args__ = (db.UniqueConstraint("file_id", "user_id"),)


class FileVersion(db.Model):
    """
    Per-version authenticity record for encrypted file snapshots.
    Signature covers: "{cipher_hash}|{signed_at}".
    """
    __tablename__ = "file_versions"

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("files.id"), nullable=False)
    version_no = db.Column(db.Integer, nullable=False)
    encrypted_data = db.Column(db.LargeBinary, nullable=False)
    cipher_hash = db.Column(db.String(64), nullable=False)  # SHA-256 hex
    signer_user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    signed_at = db.Column(db.String(64), nullable=False)    # ISO-8601 UTC string
    signature = db.Column(db.Text, nullable=False)          # base64 RSA-PSS signature
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    __table_args__ = (db.UniqueConstraint("file_id", "version_no"),)
