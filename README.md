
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
- Session expiry after 15 minutes without requests
- Browser security headers and credential integrity warnings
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

The setup script requires Bash, Python 3.12 or 3.14, pip and the venv module. Use macOS, Linux or WSL on Windows. The original implementation was tested on macOS with Python 3.14.6; the revised automated suite also passed on Linux with Python 3.12.16. From the project directory, execute:

```bash
bash setup.sh
```

The installation script prepares an isolated Python environment, installs the required dependencies, generates local cryptographic keys, executes the security tests and initialises the database.

On a fresh installation, a demonstration account and fictional credential are generated. The account password is displayed in the terminal during initialisation.

Access the application at:

http://127.0.0.1:5001

## Security Architecture

New authentication passwords are processed using salted scrypt hashing with N=131072, r=8 and p=1. Existing hashes retain their stored cost parameters and can still be verified; they are not automatically upgraded. Vault records are serialised and encrypted with Fernet before being persisted in SQLite.

Each vault operation is restricted to records associated with the authenticated user's identifier. State-changing requests use POST methods and require valid CSRF tokens.

The application also incorporates server-side input validation, parameterised ORM queries, Jinja2 output escaping and temporary account lockout. Permanent sessions renew on requests and expire after 15 minutes of inactivity. Responses carry a restrictive Content Security Policy, frame denial, MIME-sniffing protection, a no-referrer policy and no-store caching instructions. The dashboard warns when a stored credential cannot be authenticated and decrypted.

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

The 17-test suite covers password hashing, encryption integrity, authentication, protected routes, CSRF validation (including vault changes), account lockout and expiry, credential ownership (including attempted unauthorised POST changes), SQL injection resistance, XSS escaping, password generation, logout, security headers, sliding session expiry and dashboard integrity warnings. Run the suite to verify the results for your installation.

Tests use an isolated in-memory SQLite database and temporary cryptographic keys.

## Limitations

Deadbolt is an educational prototype intended for local execution. Production deployment would require HTTPS, Secure session cookies, additional key-management safeguards, password-hashing cost and concurrency testing, broader rate limiting and further security assessment. The server-side encryption model does not provide a zero-knowledge architecture.

Only fictional credentials should be used for demonstration.

## Author

Ahmed Usman Hussain

B207 – Cybersecurity

GISMA University of Applied Sciences
