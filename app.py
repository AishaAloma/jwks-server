
"""SQLite-backed JWKS server with user registration and authentication."""

import time
import uuid
import sqlite3

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import (
    VerifyMismatchError,
    VerificationError,
    InvalidHashError,
)
from cryptography.hazmat.primitives import serialization
from flask import Flask, jsonify, request

from keys import KeyStore


app = Flask(__name__)
store = KeyStore()
password_hasher = PasswordHasher()


def log_auth_request(user_id=None):
    """Record an authentication request in the database."""
    with sqlite3.connect(store.db_path) as conn:
        conn.execute(
            """
            INSERT INTO auth_logs (request_ip, user_id)
            VALUES (?, ?)
            """,
            (request.remote_addr or "unknown", user_id),
        )


@app.route("/register", methods=["POST"])
def register():
    """Register a new user with a generated UUIDv4 password."""
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "JSON request body required"}), 400

    username = data.get("username")
    email = data.get("email")

    if not isinstance(username, str) or not username.strip():
        return jsonify({"error": "username is required"}), 400

    username = username.strip()

    if email is not None:
        if not isinstance(email, str) or not email.strip():
            return jsonify({"error": "email must be a non-empty string"}), 400
        email = email.strip()

    # Generate a unique UUID version 4 password.
    generated_password = str(uuid.uuid4())

    # Hash the password before saving it.
    password_hash = password_hasher.hash(generated_password)

    try:
        with sqlite3.connect(store.db_path) as conn:
            cursor = conn.cursor()

            cursor.execute(
                """
                INSERT INTO users (username, password_hash, email)
                VALUES (?, ?, ?)
                """,
                (username, password_hash, email),
            )

            user_id = cursor.lastrowid

    except sqlite3.IntegrityError:
        return jsonify({
            "error": "username or email already exists"
        }), 409

    return jsonify({
        "message": "User registered successfully",
        "user_id": user_id,
        "username": username,
        "password": generated_password,
    }), 201


@app.route("/.well-known/jwks.json", methods=["GET"])
def jwks():
    """Return public keys that have not expired."""
    keys = [key.to_jwk() for key in store.unexpired_keys()]
    return jsonify({"keys": keys}), 200


@app.route(
    "/.well-known/jwks.json",
    methods=["POST", "PUT", "DELETE", "PATCH"],
)
def jwks_method_not_allowed():
    """Reject unsupported methods on the JWKS endpoint."""
    return jsonify({"error": "method not allowed"}), 405


@app.route("/auth", methods=["POST"])
def auth():
    """Authenticate an optional registered user and issue a JWT."""

    user_id = None
    username = None

    # Preserve compatibility with the original POST /auth endpoint.
    if request.is_json:
        data = request.get_json(silent=True)

        if not isinstance(data, dict):
            log_auth_request()
            return jsonify({"error": "Invalid JSON request"}), 400

        username = data.get("username")
        password = data.get("password")

        if not isinstance(username, str) or not isinstance(password, str):
            log_auth_request()
            return jsonify({
                "error": "username and password are required"
            }), 400

        with sqlite3.connect(store.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute(
                """
                SELECT id, username, password_hash
                FROM users
                WHERE username = ?
                """,
                (username,),
            )

            user = cursor.fetchone()

        if user is None:
            log_auth_request()
            return jsonify({"error": "Invalid username or password"}), 401

        try:
            password_hasher.verify(user["password_hash"], password)
        except (
            VerifyMismatchError,
            VerificationError,
            InvalidHashError,
        ):
            log_auth_request(user["id"])
            return jsonify({"error": "Invalid username or password"}), 401

        user_id = user["id"]

        # Update the user's last login after successful verification.
        with sqlite3.connect(store.db_path) as conn:
            conn.execute(
                """
                UPDATE users
                SET last_login = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (user_id,),
            )

    elif request.data:
        log_auth_request()
        return jsonify({
            "error": "Authentication credentials must be JSON"
        }), 400

    # Record successful authentication requests.
    log_auth_request(user_id)

    use_expired = "expired" in request.args
    key = store.expired_key if use_expired else store.valid_key

    # An expired key must produce an expired JWT for the assignment.
    exp = key.expiry if use_expired else int(time.time()) + 3600

    private_pem = key.private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    payload = {
        "sub": str(user_id) if user_id is not None else "fake-user",
        "iat": int(time.time()),
        "exp": exp,
    }

    token = jwt.encode(
        payload,
        private_pem,
        algorithm="RS256",
        headers={"kid": str(key.kid)},
    )

    return token, 200, {"Content-Type": "text/plain"}


@app.route("/auth", methods=["GET", "PUT", "DELETE", "PATCH"])
def auth_method_not_allowed():
    """Reject unsupported methods on the authentication endpoint."""
    return jsonify({"error": "method not allowed"}), 405


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
