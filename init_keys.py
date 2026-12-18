from pathlib import Path
import os
import secrets
from cryptography.fernet import Fernet

os.umask(0o077)

folder = Path(__file__).resolve().parent / "instance"
folder.mkdir(mode=0o700, exist_ok=True)

keys = {
    "session.key": secrets.token_hex(32).encode(),
    "vault.key": Fernet.generate_key()
}

for filename, key in keys.items():
    path = folder / filename

    try:
        with path.open("xb") as file:
            file.write(key)
    except FileExistsError:
        pass

print("Security keys are ready.")