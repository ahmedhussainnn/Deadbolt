from security import generate_password
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, abort
)
from flask_login import (
    LoginManager, login_user, logout_user,
    login_required, current_user
)
from flask_wtf.csrf import CSRFProtect
from sqlalchemy.exc import IntegrityError
from cryptography.fernet import InvalidToken
from datetime import datetime, timedelta, timezone
import re

from config import Config
from models import db, User, VaultEntry
from security import (
    hash_password, verify_password,
    encrypt_record, decrypt_record
)


app = Flask(__name__)
app.config.from_object(Config)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

db.init_app(app)
CSRFProtect(app)

login_manager = LoginManager(app)
login_manager.login_view = "login"

dummy_hash = hash_password("placeholder-not-a-real-account")


# Load the authenticated user

@login_manager.user_loader
def load_user(user_id):
    try:
        return db.session.get(User, int(user_id))
    except (ValueError, TypeError):
        return None


# User dashboard

@app.route("/")
@login_required
def home():
    entries = VaultEntry.query.filter_by(
        user_id=current_user.id
    ).all()

    records = []

    for entry in entries:
        try:
            data = decrypt_record(entry.encrypted_data)
        except InvalidToken:
            continue

        records.append({
            "id": entry.id,
            "website": data["website"],
            "username": data["username"]
        })

    return render_template("home.html", records=records)


# Account registration

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get(
            "username", ""
        ).strip().lower()

        password = request.form.get("password", "")

        if not re.fullmatch(r"[a-z0-9_]{3,30}", username):
            flash("Use 3-30 letters, numbers or underscores.")

        elif not 12 <= len(password) <= 128:
            flash("Password must contain 12-128 characters.")

        else:
            user = User(
                username=username,
                password_hash=hash_password(password)
            )

            try:
                db.session.add(user)
                db.session.commit()

            except IntegrityError:
                db.session.rollback()
                flash("Username unavailable.")

            else:
                flash("Registration successful. Please sign in.")
                return redirect(url_for("login"))

    return render_template("auth.html", mode="register")


# User authentication and account lockout

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get(
            "username", ""
        ).strip().lower()

        password = request.form.get("password", "")

        if not 1 <= len(password) <= 128:
            flash("Invalid credentials or account unavailable.")
            return render_template("auth.html", mode="login")

        user = User.query.filter_by(
            username=username
        ).first()

        now = datetime.now(timezone.utc).replace(tzinfo=None)

        if user is None:
            verify_password(dummy_hash, password)

        elif user.locked_until and user.locked_until > now:
            pass

        else:
            if user.locked_until:
                user.failed_attempts = 0
                user.locked_until = None

            if verify_password(user.password_hash, password):
                user.failed_attempts = 0
                user.locked_until = None
                db.session.commit()

                session.clear()
                login_user(user)

                return redirect(url_for("home"))

            user.failed_attempts += 1

            if user.failed_attempts >= 5:
                user.locked_until = now + timedelta(minutes=15)

            db.session.commit()

        flash("Invalid credentials or account unavailable.")

    return render_template("auth.html", mode="login")


# End the authenticated session

@app.post("/logout")
@login_required
def logout():
    logout_user()
    session.clear()
    return redirect(url_for("login"))


# Verify credential ownership

def owned_entry(entry_id):
    return VaultEntry.query.filter_by(
        id=entry_id,
        user_id=current_user.id
    ).first_or_404()


# Decrypt and verify credential integrity

def read_record(entry):
    try:
        return decrypt_record(entry.encrypted_data)

    except InvalidToken:
        abort(
            409,
            description="Credential integrity check failed."
        )


# Validate incoming credential data

def form_record():
    record = {
        "website": request.form.get("website", "").strip(),
        "username": request.form.get("username", "").strip(),
        "password": request.form.get("password", ""),
        "notes": request.form.get("notes", "")
    }

    if not (
        1 <= len(record["website"]) <= 120
        and 1 <= len(record["username"]) <= 150
        and 1 <= len(record["password"]) <= 512
        and len(record["notes"]) <= 1000
    ):
        abort(400, description="Invalid credential details.")

    return record


# Add an encrypted credential

@app.route("/vault/add", methods=["GET", "POST"])
@login_required
def add_entry():
    if request.method == "POST":
        record = form_record()

        entry = VaultEntry(
            user_id=current_user.id,
            encrypted_data=encrypt_record(record)
        )

        db.session.add(entry)
        db.session.commit()

        flash("Credential saved.")
        return redirect(url_for("home"))

    return render_template(
        "entry.html",
        record={},
        mode="add"
    )


# Retrieve a stored credential

@app.route("/vault/<int:entry_id>")
@login_required
def view_entry(entry_id):
    entry = owned_entry(entry_id)
    record = read_record(entry)

    return render_template(
        "reveal.html",
        record=record
    )


# Update an existing credential

@app.route("/vault/<int:entry_id>/edit", methods=["GET", "POST"])
@login_required
def edit_entry(entry_id):
    entry = owned_entry(entry_id)

    if request.method == "POST":
        entry.encrypted_data = encrypt_record(form_record())

        db.session.commit()

        flash("Credential updated.")
        return redirect(url_for("home"))

    record = read_record(entry)

    return render_template(
        "entry.html",
        record=record,
        mode="edit"
    )


# Delete a credential

@app.post("/vault/<int:entry_id>/delete")
@login_required
def delete_entry(entry_id):
    entry = owned_entry(entry_id)

    db.session.delete(entry)
    db.session.commit()

    flash("Credential deleted.")
    return redirect(url_for("home"))


# Prevent caching of sensitive responses

@app.after_request
def prevent_caching(response):
    response.headers["Cache-Control"] = "no-store"
    return response


# Initialise the database and start Deadbolt
@app.route("/generator", methods=["GET", "POST"])
@login_required
def generator():
    password = None
    length = 20

    if request.method == "POST":
        try:
            length = int(request.form.get("length", 20))
            password = generate_password(length)

        except ValueError:
            flash("Choose a length between 12 and 64.")

    return render_template(
        "generator.html",
        password=password,
        length=length
    )

if __name__ == "__main__":
    with app.app_context():
        db.create_all()

    app.run(port=5001)