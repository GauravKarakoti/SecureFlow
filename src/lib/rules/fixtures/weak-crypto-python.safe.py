import hashlib
import os
import random
import secrets
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA


def compute_asset_checksum(blob: bytes) -> str:
    return hashlib.md5(blob).hexdigest()


def hash_password_scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)


def encrypt_aes_gcm(key: bytes, data: bytes) -> tuple[bytes, bytes, bytes]:
    nonce = os.urandom(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(data)
    return nonce, ct, tag


def shuffle_playlist(tracks: list[str]) -> list[str]:
    copy = list(tracks)
    random.shuffle(copy)
    return copy


def pick_ui_tip(tips: list[str]) -> str:
    return random.choice(tips)


def generate_reset_code() -> str:
    return secrets.token_urlsafe(32)


def generate_strong_rsa():
    return RSA.generate(2048)
