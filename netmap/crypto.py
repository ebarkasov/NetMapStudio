"""AES-256-GCM + PBKDF2-HMAC-SHA256 encrypted .netmap project serialization."""

import json
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"NMAPENC1"
SALT_LEN = 16
NONCE_LEN = 12
ITERATIONS = 390_000


def _derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_project(project: dict, password: str) -> bytes:
    if not password:
        raise ValueError("Укажите мастер-пароль для шифрования")
    raw = json.dumps(project, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = _derive_key(password, salt)
    ct = AESGCM(key).encrypt(nonce, raw, MAGIC)
    return MAGIC + salt + nonce + ct


def is_encrypted_blob(data: bytes) -> bool:
    return data.startswith(MAGIC)


def decrypt_project(data: bytes, password: str) -> dict:
    if not data.startswith(MAGIC):
        raise ValueError("Файл не является зашифрованным проектом .netmap")
    offset = len(MAGIC)
    salt = data[offset:offset + SALT_LEN]
    nonce = data[offset + SALT_LEN:offset + SALT_LEN + NONCE_LEN]
    ct = data[offset + SALT_LEN + NONCE_LEN:]
    key = _derive_key(password, salt)
    try:
        raw = AESGCM(key).decrypt(nonce, ct, MAGIC)
    except Exception:
        raise ValueError("Неверный мастер-пароль или повреждённый файл")
    return json.loads(raw.decode("utf-8"))
