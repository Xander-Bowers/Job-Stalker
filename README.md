# Job Stalker

Job Stalker is a small web app for organizing a job search. Create an account, log applications, track their status, and search Indeed or WhatJobs from one place.

## Languages and technologies

- **Python** runs the server and application logic.
- **HTML, CSS, and JavaScript** provide the browser interface. The page is served by the Python app.
- **FastAPI** provides the web server and JSON API.
- **Pydantic** validates API request data.
- **SQLite** stores accounts, sessions, and application records in `applications.db`.

## Features

- Create an account or sign in with email and password. Application records are scoped to the signed-in account.
- Add, filter, update, and delete job applications.
- Search Indeed and WhatJobs by keyword and location. Searches open on the job sites; job listings are not fetched or imported into Job Stalker.
- Optionally check an inbox over IMAP for replies to saved applications. Use a provider app password; it is only used for the request and is not saved.
- Optionally sign in with LinkedIn using LinkedIn's OAuth 2.0 / OpenID Connect flow.

## Run locally

Requires Python 3.10 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:8000>. The SQLite database is created next to `app.py` on first run.

## API

The FastAPI JSON endpoints include:

- `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, and `GET /api/auth/me`
- `GET`, `POST`, `PATCH`, and `DELETE /api/applications`
- `POST /api/email/check-replies` for the optional IMAP check

Interactive API documentation is available at <http://127.0.0.1:8000/docs> while the app is running.

## LinkedIn sign-in setup

LinkedIn sign-in is optional. Create an app in the LinkedIn Developer Portal, enable the relevant OpenID Connect sign-in product, and register this exact local redirect URL:

```text
http://127.0.0.1:8000/auth/linkedin/callback
```

Set the app credentials before launching Job Stalker:

```bash
export LINKEDIN_CLIENT_ID="your-client-id"
export LINKEDIN_CLIENT_SECRET="your-client-secret"
export LINKEDIN_REDIRECT_URI="http://127.0.0.1:8000/auth/linkedin/callback"
python app.py
```

Keep the client secret private. For an HTTPS deployment, set `APP_COOKIE_SECURE=1` so the session cookie is only sent over HTTPS, and register the matching HTTPS callback URL with LinkedIn.

## Data and privacy

Passwords are stored as salted PBKDF2 hashes. Session cookies are HTTP-only, and each account can access only its own application records. The local database and environment files are excluded from Git by `.gitignore`.
