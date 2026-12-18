import re
import secrets
import pytest

from cryptography.fernet import Fernet, InvalidToken
from config import Config

# Isolate testing from the real database and keys.
Config.SQLALCHEMY_DATABASE_URI = "sqlite://"
Config.SECRET_KEY = secrets.token_hex(32)
Config.VAULT_KEY = Fernet.generate_key()

from app import app
from models import db, User, VaultEntry
from security import (
    hash_password,
    verify_password,
    encrypt_record,
    decrypt_record,
    generate_password
)


@pytest.fixture
def client():
    app.config["TESTING"] = True

    with app.app_context():
        db.create_all()

    yield app.test_client()

    with app.app_context():
        db.session.remove()
        db.drop_all()


def submit(client, path, data, form_path=None):
    page = client.get(form_path or path)

    token = re.search(
        r'name="csrf_token"\s+value="([^"]+)"',
        page.get_data(as_text=True)
    ).group(1)

    return client.post(
        path,
        data={**data, "csrf_token": token}
    )


def register(client, username):
    return submit(client, "/register", {
        "username": username,
        "password": "TestingPassword123!"
    })


def login(client, username, password="TestingPassword123!"):
    return submit(client, "/login", {
        "username": username,
        "password": password
    })


def add_credential(client, website="Example Mail"):
    return submit(client, "/vault/add", {
        "website": website,
        "username": "demo@example.com",
        "password": "ExampleSecret123!",
        "notes": "Testing only"
    })


def test_password_hashing():
    password = "TestingPassword123!"
    stored = hash_password(password)

    assert stored != password
    assert verify_password(stored, password)
    assert not verify_password(stored, "wrongpassword")
    assert hash_password(password) != stored


def test_encryption_and_integrity():
    with app.app_context():
        record = {"password": "ExampleSecret123!"}
        ciphertext = encrypt_record(record)

        assert record["password"] not in ciphertext
        assert decrypt_record(ciphertext) == record

        with pytest.raises(InvalidToken):
            decrypt_record("A" + ciphertext[1:])


def test_registration_and_login(client):
    assert register(client, "alice").status_code == 302
    assert login(client, "alice").status_code == 302
    assert b"Welcome, alice" in client.get("/").data


def test_unauthenticated_access(client):
    assert client.get("/").status_code == 302
    assert client.get("/vault/add").status_code == 302


def test_csrf_protection(client):
    response = client.post("/register", data={
        "username": "alice",
        "password": "TestingPassword123!"
    })

    assert response.status_code == 400


def test_account_lockout(client):
    register(client, "alice")

    for _ in range(5):
        login(client, "alice", "wrongpassword")

    assert login(client, "alice").status_code == 200

    with app.app_context():
        user = User.query.filter_by(username="alice").first()

        assert user.failed_attempts == 5
        assert user.locked_until is not None


def test_encrypted_storage_and_ownership(client):
    register(client, "alice")
    login(client, "alice")

    assert add_credential(client).status_code == 302

    with app.app_context():
        entry = VaultEntry.query.first()
        entry_id = entry.id

        assert "ExampleSecret123!" not in entry.encrypted_data
        assert "demo@example.com" not in entry.encrypted_data

    second_client = app.test_client()

    register(second_client, "bob")
    login(second_client, "bob")

    assert second_client.get(
        f"/vault/{entry_id}"
    ).status_code == 404

    assert second_client.get(
        f"/vault/{entry_id}/edit"
    ).status_code == 404


def test_sql_injection_resistance(client):
    register(client, "alice")
    login(client, "' OR 1=1 --", "wrongpassword")

    assert client.get("/").status_code == 302


def test_xss_escaping(client):
    register(client, "alice")
    login(client, "alice")

    payload = "<script>alert(1)</script>"
    add_credential(client, payload)

    page = client.get("/").get_data(as_text=True)

    assert payload not in page
    assert "&lt;script&gt;" in page


def test_password_generator():
    password = generate_password(20)

    assert len(password) == 20
    assert any(c.isupper() for c in password)
    assert any(c.islower() for c in password)
    assert any(c.isdigit() for c in password)
    assert any(not c.isalnum() for c in password)