
import os
import sqlite3
import secrets
import time
import base64
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


DB_FILE = str(Path(__file__).resolve().parent / "totally_not_my_privateKeys.db")

ENCRYPTION_PREFIX = b"AESGCM1"
NONCE_SIZE = 12


def _get_encryption_key():
    secret = os.getenv("NOT_MY_KEY")

    if not secret:
        raise RuntimeError(
            "NOT_MY_KEY environment variable is not configured."
        )

    try:
        key = bytes.fromhex(secret)
    except ValueError as exc:
        raise RuntimeError(
            "NOT_MY_KEY must be a hexadecimal value."
        ) from exc

    if len(key) != 32:
        raise RuntimeError(
            "NOT_MY_KEY must decode to exactly 32 bytes."
        )

    return key


def _encrypt_private_key(private_key_pem):
    nonce = secrets.token_bytes(NONCE_SIZE)

    encrypted = AESGCM(_get_encryption_key()).encrypt(
        nonce,
        private_key_pem,
        None
    )

    return ENCRYPTION_PREFIX + nonce + encrypted


def _decrypt_private_key(encrypted_data):
    encrypted_data = bytes(encrypted_data)

    if not encrypted_data.startswith(ENCRYPTION_PREFIX):
        raise ValueError("Private key is not encrypted.")

    start = len(ENCRYPTION_PREFIX)
    nonce = encrypted_data[start:start + NONCE_SIZE]
    ciphertext = encrypted_data[start + NONCE_SIZE:]

    return AESGCM(_get_encryption_key()).decrypt(
        nonce,
        ciphertext,
        None
    )


def _base64url(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


class Key:
    def __init__(self, kid, private_key, expiry):
        self.kid = kid
        self.private_key = private_key
        self.public_key = private_key.public_key()
        self.expiry = expiry

    @property
    def exp(self):
        return self.expiry

    @property
    def key(self):
        return self.private_key

    def is_expired(self):
        return self.expiry <= int(time.time())

    def private_key_pem(self):
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def to_jwk(self):
        public_numbers = self.public_key.public_numbers()

        modulus = public_numbers.n.to_bytes(
            (public_numbers.n.bit_length() + 7) // 8,
            "big"
        )

        exponent = public_numbers.e.to_bytes(
            (public_numbers.e.bit_length() + 7) // 8,
            "big"
        )

        return {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": str(self.kid),
            "n": _base64url(modulus),
            "e": _base64url(exponent),
        }


class KeyStore:
    def __init__(self, db_path=None, db_file=None):
        self.db_path = db_path or db_file or DB_FILE
        self._initialize_database()

    def _connect(self):
        return sqlite3.connect(self.db_path)

    def _initialize_database(self):
        with self._connect() as conn:
            cursor = conn.cursor()

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS keys (
                    kid INTEGER PRIMARY KEY AUTOINCREMENT,
                    key BLOB NOT NULL,
                    exp INTEGER NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    email TEXT UNIQUE,
                    date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    last_login TIMESTAMP
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS auth_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_ip TEXT NOT NULL,
                    request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    user_id INTEGER,
                    FOREIGN KEY(user_id) REFERENCES users(id)
                )
            """)

            # Encrypt any existing private keys that are still plaintext.
            cursor.execute("SELECT kid, key FROM keys")
            existing_keys = cursor.fetchall()

            for kid, stored_key in existing_keys:
                stored_key = bytes(stored_key)

                if not stored_key.startswith(ENCRYPTION_PREFIX):
                    encrypted = _encrypt_private_key(stored_key)

                    cursor.execute(
                        "UPDATE keys SET key = ? WHERE kid = ?",
                        (encrypted, kid),
                    )

            # Ensure at least one valid key exists.
            cursor.execute(
                "SELECT COUNT(*) FROM keys WHERE exp > ?",
                (int(time.time()),),
            )

            if cursor.fetchone()[0] == 0:
                self._save_key(3600)

            # Ensure at least one expired key exists.
            cursor.execute(
                "SELECT COUNT(*) FROM keys WHERE exp <= ?",
                (int(time.time()),),
            )

            if cursor.fetchone()[0] == 0:
                self._save_key(-3600)

            conn.commit()

    def _save_key(self, lifetime):
        """
        Generate, encrypt, and save an RSA private key.

        lifetime is the number of seconds until expiration.
        A negative lifetime creates an already-expired key.
        """
        expiry = int(time.time()) + lifetime

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )

        key = Key(
            kid=None,
            private_key=private_key,
            expiry=expiry,
        )

        encrypted_pem = _encrypt_private_key(
            key.private_key_pem()
        )

        with self._connect() as conn:
            cursor = conn.cursor()

            cursor.execute(
                "INSERT INTO keys (key, exp) VALUES (?, ?)",
                (encrypted_pem, expiry),
            )

            key.kid = cursor.lastrowid
            conn.commit()

        return key

    def _load_key(self, kid, encrypted_data, expiry):
        private_pem = _decrypt_private_key(encrypted_data)

        private_key = serialization.load_pem_private_key(
            private_pem,
            password=None,
        )

        return Key(
            kid=kid,
            private_key=private_key,
            expiry=expiry,
        )

    @property
    def valid_key(self):
        with self._connect() as conn:
            cursor = conn.cursor()

            cursor.execute("""
                SELECT kid, key, exp
                FROM keys
                WHERE exp > ?
                ORDER BY exp DESC
                LIMIT 1
            """, (int(time.time()),))

            row = cursor.fetchone()

        if row is None:
            return self._save_key(3600)

        return self._load_key(row[0], row[1], row[2])

    @property
    def expired_key(self):
        with self._connect() as conn:
            cursor = conn.cursor()

            cursor.execute("""
                SELECT kid, key, exp
                FROM keys
                WHERE exp <= ?
                ORDER BY exp ASC
                LIMIT 1
            """, (int(time.time()),))

            row = cursor.fetchone()

        if row is None:
            return self._save_key(-3600)

        return self._load_key(row[0], row[1], row[2])

    def get_by_kid(self, kid):
        with self._connect() as conn:
            cursor = conn.cursor()

            cursor.execute(
                "SELECT kid, key, exp FROM keys WHERE kid = ?",
                (kid,),
            )

            row = cursor.fetchone()

        if row is None:
            return None

        return self._load_key(row[0], row[1], row[2])

    def unexpired_keys(self):
        with self._connect() as conn:
            cursor = conn.cursor()

            cursor.execute("""
                SELECT kid, key, exp
                FROM keys
                WHERE exp > ?
            """, (int(time.time()),))

            rows = cursor.fetchall()

        return [
            self._load_key(row[0], row[1], row[2])
            for row in rows
        ]
