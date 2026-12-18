import re
from datetime import datetime, timedelta, timezone
import secrets
import pytest

from cryptography.fernet import Fernet, InvalidToken
from itsdangerous import TimestampSigner
from werkzeug.security import generate_password_hash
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
    assert stored.startswith("scrypt:131072:8:1$")
    assert verify_password(stored, password)
    assert not verify_password(stored, "wrongpassword")
    assert hash_password(password) != stored

    # Accounts created with the earlier cost remain verifiable.
    previous_hash = generate_password_hash(password, method="scrypt:32768:8:1")
    assert verify_password(previous_hash, password)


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

# ---- Additional tests ----

def test_cross_account_post_edit_and_delete(client):
    register(client, "alice")
    login(client, "alice")
    add_credential(client)

    with app.app_context():
        entry = VaultEntry.query.first()
        entry_id = entry.id
        original = entry.encrypted_data

    second_client = app.test_client()
    register(second_client, "bob")
    login(second_client, "bob")

    edit = submit(second_client, f"/vault/{entry_id}/edit", {
        "website": "Hijacked",
        "username": "bob",
        "password": "BobPassword123!",
        "notes": ""
    }, form_path="/vault/add")

    delete = submit(
        second_client,
        f"/vault/{entry_id}/delete",
        {},
        form_path="/vault/add"
    )

    assert edit.status_code == 404
    assert delete.status_code == 404

    with app.app_context():
        entry = db.session.get(VaultEntry, entry_id)

        assert entry is not None
        assert entry.encrypted_data == original


def test_csrf_on_vault_changes(client):
    register(client, "alice")
    login(client, "alice")

    response = client.post("/vault/add", data={
        "website": "Example Mail",
        "username": "demo@example.com",
        "password": "ExampleSecret123!",
        "notes": ""
    })

    assert response.status_code == 400

    with app.app_context():
        assert VaultEntry.query.count() == 0


def test_logout_ends_session(client):
    register(client, "alice")
    login(client, "alice")

    assert client.get("/").status_code == 200

    submit(client, "/logout", {}, form_path="/")

    assert client.get("/").status_code == 302


def test_lockout_expiry(client):
    register(client, "alice")

    for _ in range(5):
        login(client, "alice", "wrongpassword")

    # Move the lockout into the past to simulate 15 minutes passing
    with app.app_context():
        user = User.query.filter_by(username="alice").first()
        user.locked_until = datetime.now(timezone.utc).replace(
            tzinfo=None
        ) - timedelta(minutes=1)
        db.session.commit()

    assert login(client, "alice").status_code == 302

    with app.app_context():
        user = User.query.filter_by(username="alice").first()

        assert user.failed_attempts == 0
        assert user.locked_until is None


def test_security_headers(client):
    headers = client.get("/login").headers

    policy = headers["Content-Security-Policy"]
    directives = {part.strip() for part in policy.split(";")}
    assert {
        "default-src 'self'", "object-src 'none'",
        "frame-ancestors 'none'", "base-uri 'none'",
        "form-action 'self'"
    } <= directives
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"


def test_session_timeout(client, monkeypatch):
    # Advance the signing clock instead of waiting 15 minutes.
    clock = [int(datetime.now(timezone.utc).timestamp())]
    monkeypatch.setattr(TimestampSigner, "get_timestamp", lambda self: clock[0])

    register(client, "alice")
    response = login(client, "alice")

    assert "Expires=" in response.headers["Set-Cookie"]
    assert app.permanent_session_lifetime == timedelta(minutes=15)
    assert app.config["SESSION_REFRESH_EACH_REQUEST"] is True

    # Activity renews the session: 20 minutes in total, but only 10 idle.
    clock[0] += 10 * 60
    assert client.get("/").status_code == 200
    clock[0] += 10 * 60
    assert client.get("/").status_code == 200

    # Without activity, a signed cookie more than 15 minutes old is rejected.
    clock[0] += 16 * 60
    assert client.get("/").status_code == 302


def test_dashboard_reports_tampered_record(client):
    register(client, "alice")
    login(client, "alice")
    add_credential(client)

    with app.app_context():
        entry = VaultEntry.query.first()
        entry.encrypted_data = "A" + entry.encrypted_data[1:]
        db.session.commit()

    page = client.get("/").get_data(as_text=True)

    assert "failed the integrity check" in page
    assert "Example Mail" not in page
