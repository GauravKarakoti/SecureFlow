import datetime
import os
import jwt


def decode_unverified_flag(token: str):
    return jwt.decode(token, verify=False)


def decode_unverified_option(token: str):
    return jwt.decode(
        token,
        os.environ["JWT_SECRET"],
        algorithms=["HS256"],
        options={"verify_signature": False},
    )


def decode_ignore_exp(token: str):
    return jwt.decode(
        token,
        os.environ["JWT_SECRET"],
        algorithms=["HS256"],
        options={"verify_exp": False},
    )


def decode_none_algorithm(token: str):
    return jwt.decode(
        token,
        os.environ["JWT_SECRET"],
        algorithms=["HS256", "none"],
    )


def sign_with_literal_secret(user_id: str):
    exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=15)
    return jwt.encode({"sub": user_id, "exp": exp}, "my-short-secret", algorithm="HS256")


def sign_with_excessive_expiry(user_id: str):
    exp = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=90)
    return jwt.encode({"sub": user_id, "exp": exp}, os.environ["JWT_SECRET"], algorithm="HS256")


def sign_without_expiry(user_id: str):
    return jwt.encode({"sub": user_id}, os.environ["JWT_SECRET"], algorithm="HS256")
