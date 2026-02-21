import hmac
import os
import base64
import hashlib
from dataclasses import dataclass
from cryptography.fernet import Fernet

BASE_DIR = os.path.dirname(__file__)
DATA_DIR = os.path.join(BASE_DIR, "data")
KEY_PATH = os.path.join(DATA_DIR, "secret.key")

def ensure_data_dir():
    os.makedirs(DATA_DIR, exist_ok=True)

def load_or_create_fernet() -> Fernet:
    ensure_data_dir()
    if not os.path.exists(KEY_PATH):
        key = Fernet.generate_key()
        with open(KEY_PATH, "wb") as f:
            f.write(key)
    else:
        with open(KEY_PATH, "rb") as f:
            key = f.read()
    return Fernet(key)

@dataclass
class PasswordHash:
    salt_b64: str
    hash_b64: str
    iterations: int

def hash_password(password: str, iterations: int = 200_000) -> PasswordHash:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return PasswordHash(
        salt_b64=base64.b64encode(salt).decode("utf-8"),
        hash_b64=base64.b64encode(dk).decode("utf-8"),
        iterations=iterations,
    )

def verify_password(password: str, ph: PasswordHash) -> bool:
    salt = base64.b64decode(ph.salt_b64.encode("utf-8"))
    expected = base64.b64decode(ph.hash_b64.encode("utf-8"))
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ph.iterations)
    return hmac.compare_digest(dk, expected)