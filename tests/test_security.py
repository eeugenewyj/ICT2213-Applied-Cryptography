import contextlib
import hashlib
import io
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from flask import Flask

from client import client as cli
from client import crypto
from server.models import db
from server.routes import register_routes


class SecurityRegressionTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask(__name__)
        self.app.config.update(
            TESTING=True,
            SQLALCHEMY_DATABASE_URI="sqlite:///:memory:",
            JWT_SECRET_KEY="isolated-test-secret-at-least-32-bytes",
        )
        db.init_app(self.app)
        register_routes(self.app)
        self.context = self.app.app_context()
        self.context.push()
        db.create_all()
        self.http = self.app.test_client()
        self.users = {}

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.context.pop()

    def request(self, method, path, username=None, body=None):
        headers = {}
        if username:
            headers["Authorization"] = "Bearer " + self.users[username][1]
        return self.http.open("/api" + path, method=method, json=body, headers=headers)

    def create_user(self, username):
        private_key, public_key = crypto.generate_rsa_keypair()
        response = self.request("POST", "/register", body={
            "username": username,
            "password": "test-password",
            "public_key": crypto.serialize_public_key(public_key),
        })
        self.assertEqual(response.status_code, 201)
        response = self.request("POST", "/login", body={
            "username": username, "password": "test-password",
        })
        self.users[username] = private_key, response.json["access_token"]

    def signed(self, ciphertext, username):
        signed_at = datetime.now(timezone.utc).isoformat()
        digest = hashlib.sha256(ciphertext).hexdigest()
        return {
            "encrypted_data": ciphertext.hex(),
            "signed_at": signed_at,
            "signature": crypto.sign_bytes(
                self.users[username][0], f"{digest}|{signed_at}".encode()
            ),
        }

    def upload(self):
        file_key = crypto.generate_file_key()
        body = self.signed(crypto.encrypt_file(b"original", file_key), "alice")
        body.update(
            filename="test.txt",
            encrypted_file_key=crypto.encrypt_file_key(
                file_key, self.users["alice"][0].public_key()
            ),
        )
        response = self.request("POST", "/files", "alice", body)
        self.assertEqual(response.status_code, 201)
        return response.json["file_id"], file_key

    def grant(self, file_id, username, file_key, version):
        return self.request("POST", f"/files/{file_id}/access", "alice", {
            "username": username,
            "encrypted_file_key": crypto.encrypt_file_key(
                file_key, self.users[username][0].public_key()
            ),
            "expected_version_no": version,
        })

    def rotate(self, file_id, remaining, version):
        new_key = crypto.generate_file_key()
        body = self.signed(crypto.encrypt_file(b"original", new_key), "alice")
        body.update(
            username="bob",
            expected_version_no=version,
            encrypted_keys={
                name: crypto.encrypt_file_key(new_key, self.users[name][0].public_key())
                for name in remaining
            },
        )
        return self.request("POST", f"/files/{file_id}/revoke_rotate", "alice", body), new_key

    def test_stale_update_and_grant_are_rejected_after_rotation(self):
        for username in ("alice", "bob", "carol", "dave"):
            self.create_user(username)
        file_id, old_key = self.upload()
        self.assertEqual(self.grant(file_id, "bob", old_key, 1).status_code, 200)
        self.assertEqual(self.grant(file_id, "carol", old_key, 1).status_code, 200)

        stale_update = self.signed(crypto.encrypt_file(b"old-key update", old_key), "carol")
        stale_update["expected_version_no"] = 1
        response, new_key = self.rotate(file_id, ("alice", "carol"), 1)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.request("PUT", f"/files/{file_id}", "carol", stale_update).status_code, 409)
        self.assertEqual(self.grant(file_id, "dave", old_key, 1).status_code, 409)

        current = self.request("GET", f"/files/{file_id}", "alice").json
        self.assertEqual(current["version_no"], 2)
        self.assertEqual(crypto.decrypt_file(bytes.fromhex(current["encrypted_data"]), new_key), b"original")
        self.assertEqual(self.request("GET", f"/files/{file_id}", "dave").status_code, 403)

        fresh_update = self.signed(crypto.encrypt_file(b"new-key update", new_key), "carol")
        fresh_update["expected_version_no"] = 2
        self.assertEqual(self.request("PUT", f"/files/{file_id}", "carol", fresh_update).status_code, 200)
        self.assertEqual(self.grant(file_id, "dave", new_key, 3).status_code, 200)

    def test_stale_rotation_and_unversioned_requests_are_rejected(self):
        self.create_user("alice")
        self.create_user("bob")
        file_id, key = self.upload()
        self.assertEqual(self.grant(file_id, "bob", key, 1).status_code, 200)
        response, _ = self.rotate(file_id, ("alice",), 1)
        self.assertEqual(response.status_code, 200)
        response, _ = self.rotate(file_id, ("alice",), 1)
        self.assertEqual(response.status_code, 409)
        update = self.signed(crypto.encrypt_file(b"new", key), "alice")
        self.assertEqual(self.request("PUT", f"/files/{file_id}", "alice", update).status_code, 400)
        self.assertEqual(self.request("DELETE", f"/files/{file_id}/access/alice", "alice").status_code, 404)

    def test_duplicate_registration_never_replaces_local_key(self):
        with tempfile.TemporaryDirectory() as directory:
            key_dir = Path(directory)
            original, _ = crypto.generate_rsa_keypair()
            key_path = key_dir / "alice_private.pem"
            crypto.save_private_key(original, key_path, password=b"safe passphrase")
            original_pem = key_path.read_bytes()
            with patch.object(cli, "KEYS_DIR", key_dir), patch.object(cli.getpass, "getpass", return_value="safe passphrase"), \
                 patch.object(cli.requests, "post") as post, contextlib.redirect_stdout(io.StringIO()):
                cli.cmd_register("alice", "test-password")
            post.assert_not_called()
            self.assertEqual(key_path.read_bytes(), original_pem)
            with self.assertRaises(FileExistsError):
                crypto.save_private_key(original, key_path, password=b"safe passphrase")
            self.assertEqual(key_path.read_bytes(), original_pem)

    def test_rejected_registration_leaves_no_private_key(self):
        with tempfile.TemporaryDirectory() as directory:
            key_dir = Path(directory)
            response = Mock(ok=False)
            response.json.return_value = {"error": "Username already exists"}
            with patch.object(cli, "KEYS_DIR", key_dir), patch.object(cli.getpass, "getpass", return_value="safe passphrase"), \
                 patch.object(cli.requests, "post", return_value=response), contextlib.redirect_stdout(io.StringIO()):
                cli.cmd_register("alice", "test-password")
            self.assertEqual(list(key_dir.iterdir()), [])

    def test_successful_registration_saves_encrypted_private_key(self):
        with tempfile.TemporaryDirectory() as directory:
            key_dir = Path(directory)
            response = Mock(ok=True)
            response.json.return_value = {"message": "Registered successfully"}
            with patch.object(cli, "KEYS_DIR", key_dir), patch.object(cli.getpass, "getpass", return_value="safe passphrase"), \
                 patch.object(cli.requests, "post", return_value=response), contextlib.redirect_stdout(io.StringIO()):
                cli.cmd_register("alice", "test-password")
            key_path = key_dir / "alice_private.pem"
            self.assertTrue(key_path.exists())
            self.assertIn(b"BEGIN ENCRYPTED PRIVATE KEY", key_path.read_bytes())
            self.assertIsNotNone(crypto.load_private_key(key_path, password=b"safe passphrase"))
            self.assertEqual(list(key_dir.iterdir()), [key_path])

    def test_blank_passphrase_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            key_dir = Path(directory)
            with patch.object(cli, "KEYS_DIR", key_dir), patch.object(cli.getpass, "getpass", return_value=""), \
                 patch.object(cli.requests, "post") as post, contextlib.redirect_stdout(io.StringIO()):
                cli.cmd_register("alice", "test-password")
            post.assert_not_called()
            self.assertEqual(list(key_dir.iterdir()), [])
            key, _ = crypto.generate_rsa_keypair()
            with self.assertRaises(ValueError):
                crypto.save_private_key(key, key_dir / "blank.pem", password=b"")

    def test_download_rejects_missing_signature_metadata(self):
        self.create_user("alice")
        file_id, _ = self.upload()
        response_data = self.request("GET", f"/files/{file_id}", "alice").json
        response_data.pop("signature")
        response = Mock(ok=True)
        response.json.return_value = response_data
        with tempfile.TemporaryDirectory() as directory:
            output_path = Path(directory) / "output.txt"
            with patch.object(cli, "_load_session", return_value={"username": "alice", "token": self.users["alice"][1]}), \
                 patch.object(cli, "_load_private_key_interactive", return_value=self.users["alice"][0]), \
                 patch.object(cli.requests, "get", return_value=response), \
                 contextlib.redirect_stdout(io.StringIO()):
                cli.cmd_download(file_id, str(output_path))
            self.assertFalse(output_path.exists())

    def test_client_update_grant_revoke_and_download(self):
        self.create_user("alice")
        self.create_user("bob")
        file_id, _ = self.upload()

        class Adapter:
            def __init__(self, http):
                self.http = http

            def _request(self, method, url, **kwargs):
                response = self.http.open(
                    urlsplit(url).path,
                    method=method,
                    headers=kwargs.get("headers"),
                    json=kwargs.get("json"),
                )
                return Mock(ok=response.status_code < 400, json=lambda: response.json)

            def get(self, url, **kwargs):
                return self._request("GET", url, **kwargs)

            def post(self, url, **kwargs):
                return self._request("POST", url, **kwargs)

            def put(self, url, **kwargs):
                return self._request("PUT", url, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "new.txt"
            source.write_bytes(b"updated by client")
            output = Path(directory) / "output.txt"
            with patch.object(cli, "_load_session", return_value={
                "username": "alice", "token": self.users["alice"][1]
            }), patch.object(cli, "_load_private_key_interactive", return_value=self.users["alice"][0]), \
                 patch.object(cli, "requests", Adapter(self.http)), contextlib.redirect_stdout(io.StringIO()):
                cli.cmd_update(file_id, str(source))
                self.assertEqual(self.request("GET", f"/files/{file_id}", "alice").json["version_no"], 2)
                cli.cmd_grant(file_id, "bob")
                self.assertEqual(self.request("GET", f"/files/{file_id}", "bob").status_code, 200)
                cli.cmd_revoke(file_id, "bob")
                self.assertEqual(self.request("GET", f"/files/{file_id}", "bob").status_code, 403)
                cli.cmd_download(file_id, str(output))
            self.assertEqual(output.read_bytes(), b"updated by client")
            self.assertEqual(self.request("GET", f"/files/{file_id}", "alice").json["version_no"], 3)


if __name__ == "__main__":
    unittest.main()
