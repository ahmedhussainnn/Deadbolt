
# Deadbolt

### Secure Web-Based Credential Management System

Deadbolt is a Python-based password manager developed for the B207 Cybersecurity module at GISMA University of Applied Sciences. The application provides authenticated access to an encrypted credential repository through a lightweight Flask web interface.

The implementation distinguishes between authentication passwords, which require irreversible hashing, and vault credentials, which require controlled recoverability.

## Functionality

- User registration, authentication and logout
- Encrypted credential storage and retrieval
- Credential creation, modification and deletion
- Cryptographically secure password generation
- Account lockout following repeated authentication failures
- User-specific access control
- Automated security testing

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python and Flask |
| Database | SQLite and SQLAlchemy |
| Authentication | Flask-Login |
| Password hashing | Scrypt through Werkzeug |
| Authenticated encryption | Fernet |
| CSRF protection | Flask-WTF |
| Frontend | HTML, CSS and Jinja2 |
| Testing | Pytest |

## Installation

The application was developed and tested on macOS using Python 3.14.6.

From the project directory, execute:

```bash
chmod +x setup.sh
./setup.sh
```

The installation script prepares an isolated Python environment, installs the required dependencies, generates local cryptographic keys, executes the security tests and initialises the database.

On a fresh installation, a demonstration account and fictional credential are generated. The account password is displayed in the terminal during initialisation.

Access the application at:

http://127.0.0.1:5001

## Security Architecture

Authentication passwords are processed using salted scrypt hashing. Vault records are serialised and encrypted with Fernet before being persisted in SQLite.

Each vault operation is restricted to records associated with the authenticated user's identifier. State-changing requests use POST methods and require valid CSRF tokens.

The application also incorporates server-side input validation, parameterised ORM queries, Jinja2 output escaping and temporary account lockout.

Separate cryptographic keys are maintained for session signing and vault encryption. Neither the keys nor the database is included in version control.

## Project Structure

```text
Deadbolt/
├── app.py
├── config.py
├── models.py
├── security.py
├── init_keys.py
├── seed_demo.py
├── setup.sh
├── requirements.txt
├── static/
├── templates/
└── tests/
```

## Security Testing

Run the automated test suite using:

```bash
python -m pytest -v
```

The test suite evaluates password hashing, encryption integrity, authentication, protected routes, CSRF validation, account lockout, credential ownership, SQL injection resistance, XSS escaping and password generation.

All ten tests passed during local development.

Tests use an isolated in-memory SQLite database and temporary cryptographic keys.

## Limitations

Deadbolt is an educational prototype intended for local execution. Production deployment would require HTTPS, additional key-management safeguards and further security assessment. The server-side encryption model does not provide a zero-knowledge architecture.

Only fictional credentials should be used for demonstration.

## Author

Ahmed Usman Hussain

B207 – Cybersecurity

GISMA University of Applied Sciences


