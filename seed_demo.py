from app import app
from models import db, User, VaultEntry
from security import (
    hash_password,
    encrypt_record,
    generate_password
)


with app.app_context():
    db.create_all()

    if User.query.first() is None:
        password = generate_password(20)

        user = User(
            username="demo",
            password_hash=hash_password(password)
        )

        db.session.add(user)
        db.session.flush()

        record = VaultEntry(
            user_id=user.id,
            encrypted_data=encrypt_record({
                "website": "Example Mail",
                "username": "demo@example.com",
                "password": generate_password(20),
                "notes": "Fictional demonstration credential"
            })
        )

        db.session.add(record)
        db.session.commit()

        print("Demonstration account created.")
        print("Username: demo")
        print("Password:", password)

    else:
        print("Existing database retained.")