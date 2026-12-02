import hashlib
import random
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA


def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def encrypt_ecb(key: bytes, data: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)


def encrypt_static_iv(key: bytes, data: bytes) -> bytes:
    iv = b"\x00" * 16
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(data)


def create_session_token() -> str:
    return "".join(str(random.randint(0, 9)) for _ in range(16))


def generate_weak_rsa():
    return RSA.generate(1024)
