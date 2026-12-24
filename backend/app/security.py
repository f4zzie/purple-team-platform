"""Password hashing, tokens and the signing key."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

MIN_PASSWORD = 12
DEVICE_DAYS = 90
_hasher = PasswordHasher()  # Argon2id with the library's RFC 9106 parameters
_DUMMY = _hasher.hash(secrets.token_urlsafe(16))


def hash_password(password: str) -> str:
    return str(_hasher.hash(password))


def verify_password(stored: str | None, password: str) -> bool:
    """Takes the same time for unknown users, who have no stored hash."""
    try:
        _hasher.verify(stored or _DUMMY, password)
    except (VerificationError, InvalidHashError):
        return False
    return stored is not None


def password_problem(password: str, username: str) -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"The password needs at least {MIN_PASSWORD} characters"
    if username.lower() in password.lower():
        return "The password must not contain the user name"
    if len(set(password)) < 5:
        return "The password repeats too few characters"
    return None


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    """Tokens carry 256 random bits, so a plain hash is enough."""
    return hashlib.sha256(token.encode()).hexdigest()


def _device_mac(secret: str, owner: str, body: str) -> str:
    return hmac.new(secret.encode(), f"device|{owner}|{body}".encode(), hashlib.sha256).hexdigest()


def new_device(secret: str, user_id: object, password_hash: str) -> str:
    """Marks a browser that signed in. It grants nothing except its own login limit, and ends with the password."""
    body = f"{int(time.time())}.{secrets.token_urlsafe(12)}"
    return f"{body}.{_device_mac(secret, f'{user_id}|{password_hash}', body)}"


def known_device(secret: str, cookie: str | None, user_id: object, password_hash: str) -> str | None:
    """The identifier inside a genuine, recent device cookie of this very user."""
    issued, _, rest = (cookie or "")[:200].partition(".")
    nonce, _, mac = rest.partition(".")
    if not (issued.isascii() and issued.isdigit() and nonce):
        return None
    if not hmac.compare_digest(
        mac.encode(), _device_mac(secret, f"{user_id}|{password_hash}", f"{issued}.{nonce}").encode()
    ):
        return None
    return nonce if time.time() - int(issued) < DEVICE_DAYS * 86400 else None


class Signer:
    """Ed25519 key derived from the platform secret, so there is no second secret to look after."""

    def __init__(self, secret: str):
        seed = HKDF(algorithm=SHA256(), length=32, salt=None, info=b"ptp agent signing v1").derive(secret.encode())
        self._key = Ed25519PrivateKey.from_private_bytes(seed)

    @property
    def public_key(self) -> str:
        raw = self._key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return base64.b64encode(raw).decode()

    def sign(self, payload: bytes) -> str:
        return base64.b64encode(self._key.sign(payload)).decode()

    def verify(self, payload: bytes, signature: str) -> bool:
        try:
            self._key.public_key().verify(base64.b64decode(signature), payload)
        except (InvalidSignature, ValueError):
            return False
        return True
