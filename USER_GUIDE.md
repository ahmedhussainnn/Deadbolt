# Deadbolt User Guide

## Getting Started

Use macOS, Linux or WSL on Windows with Bash, Python 3.12 or 3.14, pip and the venv module.

From the project directory, run:

```bash
bash setup.sh
```

On the first run, the script creates a fictional demonstration account named `demo` and prints its generated sign-in password in the terminal. Use those details or register your own demonstration account. On subsequent runs, the existing database is retained and a new demo password is not printed.

Open http://127.0.0.1:5001 in your browser.

## Registration and Login

Create an account using a username and a password
of at least 12 characters. Sign in to access your vault.

## Credential Management

Select Add credential to store a website, username,
password and optional notes.

Use the View, Edit and Delete controls to manage
existing records.

## Password Generation

Select Password generator and choose a length
between 12 and 64 characters.

## Logout

Select Logout to terminate your session. Your sign-in also expires after 15 minutes without requests.

Use fictional credentials for demonstration purposes.
