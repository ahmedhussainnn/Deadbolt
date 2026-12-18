import json
import secrets
import string

from flask import current_app
from cryptography.fernet import Fernet
from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)


def hash_password(password):
    return generate_password_hash(password, method="scrypt:131072:8:1")


def verify_password(stored_hash, password):
    return check_password_hash(stored_hash, password)


def encrypt_record(record):
    cipher = Fernet(current_app.config["VAULT_KEY"])
    data = json.dumps(record).encode("utf-8")
    return cipher.encrypt(data).decode("utf-8")


def decrypt_record(encrypted_data):
    cipher = Fernet(current_app.config["VAULT_KEY"])
    data = cipher.decrypt(encrypted_data.encode("utf-8"))
    return json.loads(data.decode("utf-8"))


def generate_password(length=20):
    if not 12 <= length <= 64:
        raise ValueError("Password length must be 12-64.")

    groups = [
        string.ascii_uppercase,
        string.ascii_lowercase,
        string.digits,
        "!@#$%^&*()-_+="
    ]

    alphabet = "".join(groups)

    password = [
        secrets.choice(group)
        for group in groups
    ]

    password.extend(
        secrets.choice(alphabet)
        for _ in range(length - len(groups))
    )

    secrets.SystemRandom().shuffle(password)

    return "".join(password)
