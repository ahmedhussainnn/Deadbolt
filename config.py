from datetime import timedelta
from pathlib import Path

INSTANCE = Path(__file__).resolve().parent / "instance"


class Config:
    SECRET_KEY = (INSTANCE / "session.key").read_bytes()
    VAULT_KEY = (INSTANCE / "vault.key").read_bytes()

    SQLALCHEMY_DATABASE_URI = "sqlite:///deadbolt.db"
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    # Session ends after 15 minutes without a request.
    # Flask refreshes the cookie on each request, so this acts as an idle timeout.
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=15)
    SESSION_REFRESH_EACH_REQUEST = True
