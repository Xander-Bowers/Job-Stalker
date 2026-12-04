from __future__ import annotations

import email
import hashlib
import hmac
import imaplib
import json
import os
import re
import secrets
import sqlite3
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from email.header import decode_header
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field

DB_PATH = Path(__file__).with_name("applications.db")
ALLOWED_STATUSES = ("Pending", "Accepted", "Rejected", "No Reply")
StatusType = Literal["Pending", "Accepted", "Rejected", "No Reply"]
SESSION_COOKIE = "job_stalker_session"
SESSION_DAYS = 30
PASSWORD_ITERATIONS = 310_000

app = FastAPI(title="Job Stalker")


@contextmanager
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS applications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                company TEXT NOT NULL,
                role TEXT NOT NULL,
                applied_date TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'Pending',
                company_url TEXT DEFAULT '',
                contact_email TEXT DEFAULT '',
                last_email_note TEXT DEFAULT '',
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT,
                linkedin_sub TEXT UNIQUE,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                expires_at TEXT NOT NULL
            )
            """
        )
        columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(applications)")
        }
        if "user_id" not in columns:
            conn.execute(
                "ALTER TABLE applications ADD COLUMN user_id INTEGER REFERENCES users(id)"
            )


init_db()


class AccountCredentials(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=10, max_length=256)


class ApplicationCreate(BaseModel):
    company: str = Field(..., min_length=1, max_length=160)
    role: str = Field(..., min_length=1, max_length=160)
    applied_date: str = Field(default_factory=lambda: date.today().isoformat())
    status: StatusType = "Pending"
    company_url: str = ""
    contact_email: str = ""


class ApplicationUpdate(BaseModel):
    company: str | None = Field(default=None, min_length=1, max_length=160)
    role: str | None = Field(default=None, min_length=1, max_length=160)
    applied_date: str | None = None
    status: StatusType | None = None
    company_url: str | None = None
    contact_email: str | None = None
    last_email_note: str | None = None


class ImapCheckRequest(BaseModel):
    imap_host: str = Field(..., min_length=1)
    imap_port: int = 993
    email_address: str = Field(..., min_length=3)
    app_password: str = Field(..., min_length=1)
    days_back: int = Field(default=30, ge=1, le=180)


def normalized_email(value: str) -> str:
    email_address = value.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email_address):
        raise HTTPException(status_code=422, detail="Enter a valid email address")
    return email_address


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PASSWORD_ITERATIONS
    )
    return f"pbkdf2_sha256${PASSWORD_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, rounds, salt_hex, digest_hex = stored_hash.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds)
        )
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def new_session(conn: sqlite3.Connection, user_id: int, response: Response) -> None:
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    conn.execute(
        "DELETE FROM user_sessions WHERE expires_at <= ?", (now.isoformat(),)
    )
    expires_at = (now + timedelta(days=SESSION_DAYS)).isoformat()
    conn.execute(
        "INSERT INTO user_sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
        (hashlib.sha256(token.encode("utf-8")).hexdigest(), user_id, expires_at),
    )
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=SESSION_DAYS * 24 * 60 * 60,
        httponly=True,
        secure=os.environ.get("APP_COOKIE_SECURE") == "1",
        samesite="lax",
        path="/",
    )


def authenticated_user(request: Request) -> int:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise HTTPException(status_code=401, detail="Please sign in")

    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    with get_db() as conn:
        session = conn.execute(
            "SELECT user_id FROM user_sessions WHERE token_hash = ? AND expires_at > ?",
            (token_hash, now),
        ).fetchone()
    if not session:
        raise HTTPException(status_code=401, detail="Please sign in")
    return session["user_id"]


def linkedin_configured() -> bool:
    return all(
        os.environ.get(key)
        for key in ("LINKEDIN_CLIENT_ID", "LINKEDIN_CLIENT_SECRET", "LINKEDIN_REDIRECT_URI")
    )


@app.get("/api/auth/config")
def auth_config():
    return {"linkedin_enabled": linkedin_configured()}


@app.get("/api/auth/me")
def current_account(user_id: int = Depends(authenticated_user)):
    with get_db() as conn:
        user = conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="Please sign in")
    return {"email": user["email"]}


@app.post("/api/auth/register", status_code=201)
def register(payload: AccountCredentials, response: Response):
    email_address = normalized_email(payload.email)
    with get_db() as conn:
        first_user = conn.execute("SELECT COUNT(*) AS count FROM users").fetchone()["count"] == 0
        try:
            cursor = conn.execute(
                "INSERT INTO users (email, password_hash) VALUES (?, ?)",
                (email_address, hash_password(payload.password)),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="An account with that email already exists") from exc
        user_id = cursor.lastrowid
        if first_user:
            conn.execute(
                "UPDATE applications SET user_id = ? WHERE user_id IS NULL", (user_id,)
            )
        new_session(conn, user_id, response)
    return {"email": email_address}


@app.post("/api/auth/login")
def login(payload: AccountCredentials, response: Response):
    email_address = normalized_email(payload.email)
    with get_db() as conn:
        user = conn.execute(
            "SELECT id, password_hash FROM users WHERE email = ?", (email_address,)
        ).fetchone()
        if not user or not user["password_hash"] or not verify_password(
            payload.password, user["password_hash"]
        ):
            raise HTTPException(status_code=401, detail="Email or password is incorrect")
        new_session(conn, user["id"], response)
    return {"email": email_address}


@app.post("/api/auth/logout", status_code=204)
def logout(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE)
    if token:
        token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with get_db() as conn:
            conn.execute("DELETE FROM user_sessions WHERE token_hash = ?", (token_hash,))
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="lax")


@app.get("/auth/linkedin")
def linkedin_login(response: Response):
    if not linkedin_configured():
        raise HTTPException(
            status_code=503,
            detail="LinkedIn sign-in is not configured. Set LINKEDIN_CLIENT_ID, "
            "LINKEDIN_CLIENT_SECRET, and LINKEDIN_REDIRECT_URI.",
        )
    state = secrets.token_urlsafe(32)
    query = urllib.parse.urlencode(
        {
            "response_type": "code",
            "client_id": os.environ["LINKEDIN_CLIENT_ID"],
            "redirect_uri": os.environ["LINKEDIN_REDIRECT_URI"],
            "scope": "openid profile email",
            "state": state,
        }
    )
    redirect = RedirectResponse(
        f"https://www.linkedin.com/oauth/v2/authorization?{query}", status_code=302
    )
    redirect.set_cookie(
        "linkedin_oauth_state",
        state,
        max_age=600,
        httponly=True,
        secure=os.environ.get("APP_COOKIE_SECURE") == "1",
        samesite="lax",
        path="/",
    )
    return redirect


@app.get("/auth/linkedin/callback")
def linkedin_callback(
    request: Request,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
):
    if not linkedin_configured():
        raise HTTPException(status_code=503, detail="LinkedIn sign-in is not configured")
    state_cookie = request.cookies.get("linkedin_oauth_state")
    if error:
        raise HTTPException(status_code=401, detail="LinkedIn sign-in was cancelled")
    if not code or not state or not state_cookie or not hmac.compare_digest(state, state_cookie):
        raise HTTPException(status_code=400, detail="LinkedIn sign-in could not be verified")

    token_request = urllib.request.Request(
        "https://www.linkedin.com/oauth/v2/accessToken",
        data=urllib.parse.urlencode(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": os.environ["LINKEDIN_REDIRECT_URI"],
                "client_id": os.environ["LINKEDIN_CLIENT_ID"],
                "client_secret": os.environ["LINKEDIN_CLIENT_SECRET"],
            }
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(token_request, timeout=15) as result:
            token_data = json.loads(result.read())
        profile_request = urllib.request.Request(
            "https://api.linkedin.com/v2/userinfo",
            headers={"Authorization": f"Bearer {token_data['access_token']}"},
        )
        with urllib.request.urlopen(profile_request, timeout=15) as result:
            profile = json.loads(result.read())
    except (urllib.error.URLError, urllib.error.HTTPError, KeyError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="LinkedIn sign-in could not be completed") from exc

    provider_id = profile.get("sub")
    profile_email = profile.get("email", "")
    if not provider_id or not profile.get("email_verified") or not profile_email:
        raise HTTPException(
            status_code=401, detail="LinkedIn did not provide a verified email address"
        )
    email_address = normalized_email(profile_email)
    with get_db() as conn:
        user = conn.execute(
            "SELECT id FROM users WHERE linkedin_sub = ?", (provider_id,)
        ).fetchone()
        if not user:
            user = conn.execute(
                "SELECT id FROM users WHERE email = ?", (email_address,)
            ).fetchone()
            if user:
                conn.execute(
                    "UPDATE users SET linkedin_sub = ? WHERE id = ?",
                    (provider_id, user["id"]),
                )
            else:
                cursor = conn.execute(
                    "INSERT INTO users (email, linkedin_sub) VALUES (?, ?)",
                    (email_address, provider_id),
                )
                user = {"id": cursor.lastrowid}
                if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1:
                    conn.execute(
                        "UPDATE applications SET user_id = ? WHERE user_id IS NULL",
                        (user["id"],),
                    )
        session_response = RedirectResponse("/", status_code=303)
        new_session(conn, user["id"], session_response)
    session_response.delete_cookie("linkedin_oauth_state", path="/")
    return session_response


def normalize_url(url: str) -> str:
    cleaned = url.strip()
    if not cleaned:
        return ""
    if not cleaned.startswith(("http://", "https://")):
        return f"https://{cleaned}"
    return cleaned


def decode_mime_words(raw: str | None) -> str:
    if not raw:
        return ""
    parts = decode_header(raw)
    decoded: list[str] = []
    for chunk, charset in parts:
        if isinstance(chunk, bytes):
            decoded.append(chunk.decode(charset or "utf-8", errors="replace"))
        else:
            decoded.append(str(chunk))
    return "".join(decoded)


@app.get("/api/applications")
def list_applications(
    status: str | None = None,
    q: str | None = None,
    user_id: int = Depends(authenticated_user),
):
    query = "SELECT * FROM applications WHERE user_id = ?"
    params: list[str | int] = [user_id]

    if status and status in ALLOWED_STATUSES:
        query += " AND status = ?"
        params.append(status)

    if q and q.strip():
        like = f"%{q.strip()}%"
        query += " AND (company LIKE ? OR role LIKE ? OR contact_email LIKE ?)"
        params.extend([like, like, like])

    query += " ORDER BY applied_date DESC, id DESC"

    with get_db() as conn:
        rows = conn.execute(query, params).fetchall()
        counts_rows = conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM applications WHERE user_id = ? GROUP BY status",
            (user_id,),
        ).fetchall()

    counts = {s: 0 for s in ALLOWED_STATUSES}
    total = 0
    for r in counts_rows:
        counts[r["status"]] = r["cnt"]
        total += r["cnt"]

    return {
        "items": [dict(r) for r in rows],
        "summary": {"total": total, **counts},
    }


@app.post("/api/applications", status_code=201)
def create_application(payload: ApplicationCreate, user_id: int = Depends(authenticated_user)):
    clean_url = normalize_url(payload.company_url)
    with get_db() as conn:
        cur = conn.execute(
            """
            INSERT INTO applications (
                company, role, applied_date, status, company_url, contact_email, user_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload.company.strip(),
                payload.role.strip(),
                payload.applied_date.strip(),
                payload.status,
                clean_url,
                payload.contact_email.strip(),
                user_id,
            ),
        )
        row = conn.execute(
            "SELECT * FROM applications WHERE id = ? AND user_id = ?",
            (cur.lastrowid, user_id),
        ).fetchone()
    return dict(row)


@app.patch("/api/applications/{app_id}")
def update_application(
    app_id: int,
    payload: ApplicationUpdate,
    user_id: int = Depends(authenticated_user),
):
    with get_db() as conn:
        existing = conn.execute(
            "SELECT * FROM applications WHERE id = ? AND user_id = ?",
            (app_id, user_id),
        ).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Application not found")

        data = payload.model_dump(exclude_unset=True)
        if "company_url" in data and data["company_url"] is not None:
            data["company_url"] = normalize_url(data["company_url"])
        if "company" in data and data["company"] is not None:
            data["company"] = data["company"].strip()
        if "role" in data and data["role"] is not None:
            data["role"] = data["role"].strip()
        if "contact_email" in data and data["contact_email"] is not None:
            data["contact_email"] = data["contact_email"].strip()

        if data:
            assignments = ", ".join(f"{k} = ?" for k in data.keys())
            values = list(data.values()) + [app_id, user_id]
            conn.execute(
                f"UPDATE applications SET {assignments}, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ?",
                values,
            )

        updated = conn.execute(
            "SELECT * FROM applications WHERE id = ? AND user_id = ?",
            (app_id, user_id),
        ).fetchone()
    return dict(updated)


@app.delete("/api/applications/{app_id}", status_code=204)
def delete_application(app_id: int, user_id: int = Depends(authenticated_user)):
    with get_db() as conn:
        cur = conn.execute(
            "DELETE FROM applications WHERE id = ? AND user_id = ?", (app_id, user_id)
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="Application not found")


@app.post("/api/email/check-replies")
def check_email_replies(req: ImapCheckRequest, user_id: int = Depends(authenticated_user)):
    """
    Connects via IMAP SSL using a provider App Password (never your main password).
    Matches recent inbox messages against saved contact_email or company name.
    """
    with get_db() as conn:
        apps = conn.execute(
            "SELECT * FROM applications WHERE user_id = ?", (user_id,)
        ).fetchall()

    if not apps:
        return {"matched": [], "scanned_messages": 0}

    matched_updates: list[dict] = []
    scanned = 0

    try:
        mail = imaplib.IMAP4_SSL(req.imap_host.strip(), req.imap_port)
        mail.login(req.email_address.strip(), req.app_password)
        mail.select("INBOX")

        status, data = mail.search(None, "ALL")
        msg_ids = data[0].split() if status == "OK" and data and data[0] else []
        recent_ids = msg_ids[-200:]  # Cap scan for fast local responsiveness

        for msg_id in reversed(recent_ids):
            scanned += 1
            res, msg_data = mail.fetch(msg_id, "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
            if res != "OK" or not msg_data:
                continue
            raw_header = msg_data[0][1] if isinstance(msg_data[0], tuple) else b""
            parsed = email.message_from_bytes(raw_header)
            sender = decode_mime_words(parsed.get("From")).lower()
            subject = decode_mime_words(parsed.get("Subject")).strip()
            msg_date = decode_mime_words(parsed.get("Date")).strip()

            for app_row in apps:
                company_lower = app_row["company"].lower()
                contact_lower = (app_row["contact_email"] or "").lower().strip()
                is_match = (contact_lower and contact_lower in sender) or (
                    len(company_lower) >= 3 and company_lower in sender
                )
                if is_match:
                    note = f"Email from {sender[:60]} — \"{subject[:80]}\" ({msg_date[:22]})"
                    with get_db() as conn:
                        conn.execute(
                            """
                            UPDATE applications
                            SET last_email_note = ?, updated_at = CURRENT_TIMESTAMP
                            WHERE id = ? AND user_id = ?
                            """,
                            (note, app_row["id"], user_id),
                        )
                    matched_updates.append(
                        {
                            "id": app_row["id"],
                            "company": app_row["company"],
                            "role": app_row["role"],
                            "note": note,
                        }
                    )

        mail.logout()
    except imaplib.IMAP4.error as exc:
        raise HTTPException(status_code=400, detail=f"IMAP error: {exc}") from exc
    except OSError as exc:
        raise HTTPException(status_code=400, detail=f"Connection error: {exc}") from exc

    return {"matched": matched_updates, "scanned_messages": scanned}


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Job Stalker</title>
  <link rel="preconnect" href="https://fonts.googleapis.com" />
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=Newsreader:opsz,wght@6..72,500&display=swap" rel="stylesheet" />
  <style>
    :root {
      --bg: #f7f6f2;
      --surface: #ffffff;
      --surface-subtle: #f1efe9;
      --ink: #18181b;
      --ink-muted: #52525b;
      --ink-faint: #71717a;
      --border: #e4e2dc;
      --border-strong: #d0cdc4;
      --accent: #18181b;
      --accent-ink: #ffffff;

      --pending-bg: #fef9c3;
      --pending-fg: #713f12;
      --accepted-bg: #dcfce7;
      --accepted-fg: #14532d;
      --rejected-bg: #fee2e2;
      --rejected-fg: #7f1d1d;
      --noreply-bg: #f4f4f5;
      --noreply-fg: #3f3f46;

      --radius: 8px;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: "Inter", -apple-system, BlinkMacSystemFont, sans-serif;
      font-size: 14px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }

    .wrap {
      max-width: 1120px;
      margin: 0 auto;
      padding: 36px 24px 72px;
    }

    .site-nav {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      min-height: 68px;
      padding: 0 max(24px, calc((100vw - 1120px) / 2));
      border-bottom: 1px solid var(--border);
      background: var(--surface);
    }

    .brand { font-weight: 600; font-size: 16px; }
    .nav-actions, .landing-tabs { display: flex; align-items: center; gap: 8px; }
    .nav-actions button, .landing-tabs button { height: 34px; }
    .nav-email { color: var(--ink-muted); font-size: 13px; }

    .home {
      max-width: 920px;
      margin: 48px auto;
      padding: 0 24px 60px;
    }

    .hero {
      padding: 44px 0 28px;
    }

    .hero h1 { font-size: clamp(36px, 6vw, 58px); max-width: 680px; }
    .hero p { color: var(--ink-muted); font-size: 16px; max-width: 540px; }
    .home-panel { margin-top: 20px; }
    .auth-form { display: grid; gap: 12px; max-width: 380px; }
    .auth-form .field { margin-bottom: 2px; }
    .auth-message { min-height: 22px; color: var(--ink-muted); font-size: 13px; }
    .tab-button.active { background: var(--accent); color: var(--accent-ink); }
    .job-search-form { display: grid; grid-template-columns: 2fr 1fr auto; gap: 10px; align-items: end; }
    .job-results { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 18px; }
    .job-results a {
      display: inline-flex;
      align-items: center;
      min-height: 36px;
      padding: 0 14px;
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      color: var(--ink);
      font-weight: 500;
    }
    .job-results a.primary { background: var(--accent); color: var(--accent-ink); border-color: var(--accent); }
    .linkedin-button { width: fit-content; }
    .divider { color: var(--ink-faint); font-size: 12px; }
    [hidden] { display: none !important; }

    header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: flex-end;
      gap: 16px;
      padding-bottom: 20px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 24px;
    }

    h1 {
      margin: 0;
      font-family: "Newsreader", Georgia, serif;
      font-size: 32px;
      font-weight: 500;
      letter-spacing: -0.02em;
      line-height: 1.15;
    }

    .subtitle {
      margin: 4px 0 0;
      color: var(--ink-muted);
      font-size: 13.5px;
    }

    .metrics {
      display: flex;
      gap: 20px;
      font-variant-numeric: tabular-nums;
    }

    .metric {
      text-align: right;
    }

    .metric-val {
      font-size: 18px;
      font-weight: 600;
      display: block;
      line-height: 1.2;
    }

    .metric-lbl {
      font-size: 11.5px;
      color: var(--ink-faint);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 18px 20px;
      margin-bottom: 20px;
    }

    .form-grid {
      display: grid;
      grid-template-columns: repeat(6, minmax(0, 1fr));
      gap: 12px;
      align-items: end;
    }

    .field {
      display: flex;
      flex-direction: column;
      gap: 5px;
    }

    .field.span-2 { grid-column: span 2; }

    label {
      font-size: 12px;
      font-weight: 500;
      color: var(--ink-muted);
    }

    input, select {
      width: 100%;
      height: 36px;
      padding: 0 10px;
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      background: var(--surface);
      color: var(--ink);
      font-family: inherit;
      font-size: 13.5px;
      transition: border-color 0.15s ease;
    }

    input:focus, select:focus {
      outline: none;
      border-color: var(--ink);
    }

    button {
      height: 36px;
      padding: 0 14px;
      border-radius: 6px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--ink);
      font-family: inherit;
      font-size: 13px;
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
    }

    button:hover { background: var(--surface-subtle); }

    button.primary {
      background: var(--accent);
      color: var(--accent-ink);
      border-color: var(--accent);
    }

    button.primary:hover { opacity: 0.9; }

    .toolbar {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 14px;
    }

    .filters {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }

    .filter-btn {
      height: 30px;
      padding: 0 11px;
      font-size: 12.5px;
      border-radius: 999px;
      background: transparent;
      border-color: transparent;
      color: var(--ink-muted);
    }

    .filter-btn.active {
      background: var(--surface);
      border-color: var(--border-strong);
      color: var(--ink);
      font-weight: 500;
    }

    .search-box {
      width: 240px;
      height: 32px;
      font-size: 13px;
    }

    .table-wrap {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      overflow-x: auto;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      text-align: left;
    }

    th {
      font-size: 11.5px;
      font-weight: 500;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--ink-faint);
      background: var(--surface-subtle);
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
    }

    td {
      padding: 12px 14px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }

    tr:last-child td { border-bottom: none; }

    .company-name { font-weight: 600; color: var(--ink); }
    .role-title { color: var(--ink); }
    .meta-sub {
      display: block;
      font-size: 12px;
      color: var(--ink-muted);
      margin-top: 2px;
    }

    .link-anchor {
      color: var(--ink);
      text-decoration: underline;
      text-underline-offset: 3px;
      font-size: 12.5px;
    }

    .status-select {
      height: 28px;
      padding: 0 8px;
      font-size: 12px;
      font-weight: 500;
      border-radius: 999px;
      width: auto;
    }

    .status-Pending { background: var(--pending-bg); color: var(--pending-fg); border-color: transparent; }
    .status-Accepted { background: var(--accepted-bg); color: var(--accepted-fg); border-color: transparent; }
    .status-Rejected { background: var(--rejected-bg); color: var(--rejected-fg); border-color: transparent; }
    .status-No-Reply { background: var(--noreply-bg); color: var(--noreply-fg); border-color: transparent; }

    .email-note {
      margin-top: 4px;
      font-size: 11.5px;
      color: var(--ink-muted);
      background: var(--surface-subtle);
      padding: 4px 8px;
      border-radius: 4px;
      display: inline-block;
    }

    .icon-btn {
      height: 28px;
      padding: 0 9px;
      font-size: 12px;
      color: var(--ink-muted);
    }

    .icon-btn:hover { color: var(--rejected-fg); }

    details.email-drawer {
      margin-top: 24px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 14px 20px;
    }

    details.email-drawer summary {
      cursor: pointer;
      font-weight: 500;
      font-size: 13.5px;
      list-style: none;
    }

    .imap-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin-top: 14px;
      align-items: end;
    }

    .status-msg {
      margin-top: 10px;
      font-size: 12.5px;
      color: var(--ink-muted);
    }

    .empty {
      padding: 36px 16px;
      text-align: center;
      color: var(--ink-muted);
    }

    @media (max-width: 860px) {
      .form-grid, .imap-grid { grid-template-columns: 1fr 1fr; }
      .field.span-2 { grid-column: span 2; }
      .search-box { width: 100%; }
      .job-search-form { grid-template-columns: 1fr; }
      .site-nav { padding: 0 16px; }
      .nav-actions { flex-wrap: wrap; justify-content: flex-end; }
      .home { margin-top: 24px; }
    }
  </style>
</head>
<body>
  <nav class="site-nav">
    <div class="brand">Job Stalker</div>
    <div class="nav-actions" id="guest-nav">
      <button type="button" onclick="showAuth('login')">Sign in</button>
      <button type="button" class="primary" onclick="showAuth('register')">Create account</button>
    </div>
    <div class="nav-actions" id="user-nav" hidden>
      <button type="button" id="nav-log" onclick="showDashboardTab('log')">Log applications</button>
      <button type="button" id="nav-jobs" onclick="showDashboardTab('jobs')">Job search</button>
      <span class="nav-email" id="account-email"></span>
      <button type="button" onclick="signOut()">Sign out</button>
    </div>
  </nav>

  <main class="home" id="public-home">
    <section class="hero">
      <h1>Your next role, organized.</h1>
      <p>Find opportunities and keep every application, interview, and follow-up in one place.</p>
    </section>
    <div class="landing-tabs">
      <button type="button" class="tab-button active" id="guest-log-tab" onclick="showHomeTab('log')">Log application</button>
      <button type="button" class="tab-button" id="guest-jobs-tab" onclick="showHomeTab('jobs')">Job search</button>
    </div>
    <section class="card home-panel" id="guest-log-panel">
      <h2>Keep your applications together</h2>
      <p class="subtitle">Create an account to save applications privately and access them whenever you return.</p>
      <div class="nav-actions" style="margin-top: 18px;">
        <button type="button" class="primary" onclick="showAuth('register')">Create account</button>
        <button type="button" onclick="showAuth('login')">Sign in</button>
      </div>
      <form class="auth-form" id="auth-form" hidden style="margin-top: 22px;">
        <h3 id="auth-title">Sign in</h3>
        <div class="field">
          <label for="auth-email">Email</label>
          <input id="auth-email" name="email" type="email" autocomplete="email" required />
        </div>
        <div class="field">
          <label for="auth-password">Password</label>
          <input id="auth-password" name="password" type="password" minlength="10" maxlength="256" autocomplete="current-password" required />
        </div>
        <button type="submit" class="primary" id="auth-submit">Sign in</button>
        <button type="button" class="linkedin-button" id="linkedin-button" onclick="location.href='/auth/linkedin'">Continue with LinkedIn</button>
        <div class="subtitle" id="linkedin-note" hidden>To enable LinkedIn sign-in, configure a LinkedIn OAuth app and set LINKEDIN_CLIENT_ID, LINKEDIN_CLIENT_SECRET, and LINKEDIN_REDIRECT_URI.</div>
        <div class="auth-message" id="auth-message" role="status"></div>
      </form>
    </section>
    <section class="card home-panel" id="guest-jobs-panel" hidden>
      <h2>Search job boards</h2>
      <p class="subtitle">Search Indeed and WhatJobs. Searches open on the job site; listings are not imported into this app.</p>
      <form class="job-search-form" id="guest-job-form">
        <div class="field"><label for="guest-job-query">Job title or keywords</label><input id="guest-job-query" required placeholder="e.g. Product designer" /></div>
        <div class="field"><label for="guest-job-location">Location</label><input id="guest-job-location" placeholder="City, region, or remote" /></div>
        <button class="primary" type="submit">Search</button>
      </form>
      <div class="job-results" id="guest-job-results" hidden></div>
    </section>
  </main>

  <div id="app-view" hidden>
  <div class="wrap">
    <header>
      <div>
        <h1>Job Stalker</h1>
        <p class="subtitle">Track roles, dates, company links, and response status in one clean view.</p>
      </div>
      <div class="metrics" id="metrics">
        <div class="metric"><span class="metric-val" id="m-total">0</span><span class="metric-lbl">Total</span></div>
        <div class="metric"><span class="metric-val" id="m-pending">0</span><span class="metric-lbl">Pending</span></div>
        <div class="metric"><span class="metric-val" id="m-accepted">0</span><span class="metric-lbl">Accepted</span></div>
        <div class="metric"><span class="metric-val" id="m-rejected">0</span><span class="metric-lbl">Rejected</span></div>
        <div class="metric"><span class="metric-val" id="m-noreply">0</span><span class="metric-lbl">No Reply</span></div>
      </div>
    </header>

    <section class="card home-panel" id="dashboard-jobs" hidden>
      <h2>Search job boards</h2>
      <p class="subtitle">Search Indeed and WhatJobs. Searches open on the job site; listings are not imported into this app.</p>
      <form class="job-search-form" id="dashboard-job-form">
        <div class="field"><label for="dashboard-job-query">Job title or keywords</label><input id="dashboard-job-query" required placeholder="e.g. Product designer" /></div>
        <div class="field"><label for="dashboard-job-location">Location</label><input id="dashboard-job-location" placeholder="City, region, or remote" /></div>
        <button class="primary" type="submit">Search</button>
      </form>
      <div class="job-results" id="dashboard-job-results" hidden></div>
    </section>

    <div id="application-tracker">
    <section class="card">
      <form class="form-grid" id="create-form">
        <div class="field">
          <label for="company">Company *</label>
          <input id="company" name="company" type="text" placeholder="e.g. Stripe" required />
        </div>
        <div class="field">
          <label for="role">Role *</label>
          <input id="role" name="role" type="text" placeholder="e.g. Data Analyst" required />
        </div>
        <div class="field">
          <label for="applied_date">Date Applied</label>
          <input id="applied_date" name="applied_date" type="date" required />
        </div>
        <div class="field">
          <label for="status">Status</label>
          <select id="status" name="status">
            <option value="Pending">Pending</option>
            <option value="Accepted">Accepted</option>
            <option value="Rejected">Rejected</option>
            <option value="No Reply">No Reply</option>
          </select>
        </div>
        <div class="field">
          <label for="company_url">Company / Job Link</label>
          <input id="company_url" name="company_url" type="text" placeholder="https://company.com/careers" />
        </div>
        <div class="field">
          <label for="contact_email">Recruiter / App Email</label>
          <input id="contact_email" name="contact_email" type="email" placeholder="talent@company.com" />
        </div>
        <div class="field span-2">
          <button type="submit" class="primary">Add Application</button>
        </div>
      </form>
    </section>

    <div class="toolbar">
      <div class="filters" id="filters">
        <button type="button" class="filter-btn active" data-status="">All</button>
        <button type="button" class="filter-btn" data-status="Pending">Pending</button>
        <button type="button" class="filter-btn" data-status="Accepted">Accepted</button>
        <button type="button" class="filter-btn" data-status="Rejected">Rejected</button>
        <button type="button" class="filter-btn" data-status="No Reply">No Reply</button>
      </div>
      <input type="search" class="search-box" id="search" placeholder="Filter by company, role, email..." />
    </div>

    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Company</th>
            <th>Role</th>
            <th>Applied</th>
            <th>Status</th>
            <th>Link</th>
            <th></th>
          </tr>
        </thead>
        <tbody id="rows">
          <tr><td colspan="6" class="empty">Loading...</td></tr>
        </tbody>
      </table>
    </div>

    <details class="email-drawer">
      <summary>Optional: Connect Inbox (IMAP) to Detect Replies</summary>
      <p class="subtitle" style="margin-top: 6px;">
        Uses read-only header checks over SSL with an app password (not stored on disk). Matches incoming mail against your saved contact email or company name and logs the latest message note.
      </p>
      <form class="imap-grid" id="imap-form">
        <div class="field">
          <label for="imap_host">IMAP Server</label>
          <input id="imap_host" type="text" placeholder="imap.gmail.com" required />
        </div>
        <div class="field">
          <label for="email_address">Your Email</label>
          <input id="email_address" type="email" placeholder="you@gmail.com" required />
        </div>
        <div class="field">
          <label for="app_password">App Password</label>
          <input id="app_password" type="password" placeholder="xxxx xxxx xxxx xxxx" required />
        </div>
        <div class="field">
          <button type="submit">Scan Inbox for Replies</button>
        </div>
      </form>
      <div class="status-msg" id="imap-status"></div>
    </details>
    </div>
  </div>
  </div>

  <script>
    const STATUSES = ["Pending", "Accepted", "Rejected", "No Reply"];
    let activeStatus = "";
    let searchQuery = "";
    let authMode = "login";

    document.getElementById("applied_date").value = new Date().toISOString().slice(0, 10);

    function showHomeTab(tab) {
      const jobs = tab === "jobs";
      document.getElementById("guest-log-panel").hidden = jobs;
      document.getElementById("guest-jobs-panel").hidden = !jobs;
      document.getElementById("guest-log-tab").classList.toggle("active", !jobs);
      document.getElementById("guest-jobs-tab").classList.toggle("active", jobs);
    }

    function showAuth(mode) {
      showHomeTab("log");
      authMode = mode;
      document.getElementById("auth-form").hidden = false;
      document.getElementById("auth-title").textContent = mode === "register" ? "Create your account" : "Sign in";
      document.getElementById("auth-submit").textContent = mode === "register" ? "Create account" : "Sign in";
      document.getElementById("auth-password").setAttribute(
        "autocomplete", mode === "register" ? "new-password" : "current-password"
      );
      document.getElementById("auth-message").textContent =
        mode === "register" ? "Use a password with at least 10 characters." : "";
      document.getElementById("auth-form").scrollIntoView({ behavior: "smooth", block: "center" });
    }

    async function showDashboardTab(tab) {
      const jobs = tab === "jobs";
      document.getElementById("dashboard-jobs").hidden = !jobs;
      document.getElementById("application-tracker").hidden = jobs;
      document.getElementById("nav-jobs").classList.toggle("primary", jobs);
      document.getElementById("nav-log").classList.toggle("primary", !jobs);
      if (!jobs) await loadApplications();
    }

    async function enterDashboard(email) {
      document.getElementById("public-home").hidden = true;
      document.getElementById("app-view").hidden = false;
      document.getElementById("guest-nav").hidden = true;
      document.getElementById("user-nav").hidden = false;
      document.getElementById("account-email").textContent = email;
      await showDashboardTab("log");
    }

    async function initializePage() {
      try {
        const configResponse = await fetch("/api/auth/config");
        const config = await configResponse.json();
        if (!config.linkedin_enabled) {
          document.getElementById("linkedin-button").disabled = true;
          document.getElementById("linkedin-note").hidden = false;
        }
        const response = await fetch("/api/auth/me");
        if (response.ok) {
          const account = await response.json();
          await enterDashboard(account.email);
        }
      } catch {
        document.getElementById("auth-message").textContent =
          "Could not connect to the app. Refresh the page and try again.";
      }
    }

    document.getElementById("auth-form").addEventListener("submit", async (event) => {
      event.preventDefault();
      const message = document.getElementById("auth-message");
      message.textContent = "Please wait...";
      const form = event.currentTarget;
      try {
        const response = await fetch(`/api/auth/${authMode === "register" ? "register" : "login"}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: form.email.value, password: form.password.value }),
        });
        const data = await response.json();
        if (!response.ok) {
          message.textContent = data.detail || "Could not sign in.";
          return;
        }
        form.reset();
        await enterDashboard(data.email);
      } catch {
        message.textContent = "Could not connect to the app. Please try again.";
      }
    });

    async function signOut() {
      await fetch("/api/auth/logout", { method: "POST" });
      document.getElementById("app-view").hidden = true;
      document.getElementById("public-home").hidden = false;
      document.getElementById("guest-nav").hidden = false;
      document.getElementById("user-nav").hidden = true;
      document.getElementById("auth-form").hidden = true;
      showHomeTab("log");
    }

    function addJobSearchLinks(query, location, resultsId) {
      const results = document.getElementById(resultsId);
      const keywords = query.trim();
      if (!keywords) return;
      const params = new URLSearchParams({ q: keywords });
      if (location.trim()) params.set("l", location.trim());
      const indeedUrl = `https://www.indeed.com/jobs?${params.toString()}`;
      const whatJobsParams = new URLSearchParams({ keyword: keywords });
      if (location.trim()) whatJobsParams.set("location", location.trim());
      const whatJobsUrl = `https://www.whatjobs.com/jobs?${whatJobsParams.toString()}`;
      results.innerHTML = `
        <a class="primary" href="${indeedUrl}" target="_blank" rel="noopener noreferrer">Search Indeed</a>
        <a href="${whatJobsUrl}" target="_blank" rel="noopener noreferrer">Search WhatJobs</a>`;
      results.hidden = false;
    }

    document.getElementById("guest-job-form").addEventListener("submit", (event) => {
      event.preventDefault();
      addJobSearchLinks(
        document.getElementById("guest-job-query").value,
        document.getElementById("guest-job-location").value,
        "guest-job-results"
      );
    });

    document.getElementById("dashboard-job-form").addEventListener("submit", (event) => {
      event.preventDefault();
      addJobSearchLinks(
        document.getElementById("dashboard-job-query").value,
        document.getElementById("dashboard-job-location").value,
        "dashboard-job-results"
      );
    });

    function escapeHtml(str) {
      return String(str ?? "").replace(/[&<>"']/g, (m) => ({
        "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
      }[m]));
    }

    async function loadApplications() {
      const params = new URLSearchParams();
      if (activeStatus) params.set("status", activeStatus);
      if (searchQuery.trim()) params.set("q", searchQuery.trim());

      const res = await fetch(`/api/applications?${params.toString()}`);
      if (!res.ok) {
        document.getElementById("rows").innerHTML =
          `<tr><td colspan="6" class="empty">Could not load applications. Please sign in again.</td></tr>`;
        return;
      }
      const data = await res.json();

      document.getElementById("m-total").textContent = data.summary.total;
      document.getElementById("m-pending").textContent = data.summary["Pending"];
      document.getElementById("m-accepted").textContent = data.summary["Accepted"];
      document.getElementById("m-rejected").textContent = data.summary["Rejected"];
      document.getElementById("m-noreply").textContent = data.summary["No Reply"];

      const tbody = document.getElementById("rows");
      if (!data.items.length) {
        tbody.innerHTML = `<tr><td colspan="6" class="empty">No matching applications yet.</td></tr>`;
        return;
      }

      tbody.innerHTML = data.items.map((item) => {
        const options = STATUSES.map(
          (s) => `<option value="${s}" ${item.status === s ? "selected" : ""}>${s}</option>`
        ).join("");

        const linkHtml = item.company_url
          ? `<a class="link-anchor" href="${escapeHtml(item.company_url)}" target="_blank" rel="noopener noreferrer">Open link</a>`
          : `<span class="meta-sub">—</span>`;

        const noteHtml = item.last_email_note
          ? `<div class="email-note">${escapeHtml(item.last_email_note)}</div>`
          : "";

        return `
          <tr>
            <td>
              <span class="company-name">${escapeHtml(item.company)}</span>
              ${item.contact_email ? `<span class="meta-sub">${escapeHtml(item.contact_email)}</span>` : ""}
            </td>
            <td>
              <span class="role-title">${escapeHtml(item.role)}</span>
              ${noteHtml}
            </td>
            <td style="font-variant-numeric: tabular-nums; white-space: nowrap;">${escapeHtml(item.applied_date)}</td>
            <td>
              <select class="status-select status-${escapeHtml(item.status.replaceAll(" ", "-"))}" onchange="changeStatus(${item.id}, this.value, this)">
                ${options}
              </select>
            </td>
            <td>${linkHtml}</td>
            <td style="text-align: right;">
              <button type="button" class="icon-btn" onclick="removeApp(${item.id})">Delete</button>
            </td>
          </tr>
        `;
      }).join("");
    }

    async function changeStatus(id, status, selectEl) {
      selectEl.className = `status-select status-${status.replaceAll(" ", "-")}`;
      const response = await fetch(`/api/applications/${id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status }),
      });
      if (!response.ok) {
        alert("Could not update this application.");
        await loadApplications();
        return;
      }
      loadApplications();
    }

    async function removeApp(id) {
      const response = await fetch(`/api/applications/${id}`, { method: "DELETE" });
      if (!response.ok) {
        alert("Could not delete this application.");
        return;
      }
      loadApplications();
    }

    document.getElementById("create-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const form = e.target;
      const payload = {
        company: form.company.value,
        role: form.role.value,
        applied_date: form.applied_date.value,
        status: form.status.value,
        company_url: form.company_url.value,
        contact_email: form.contact_email.value,
      };
      const res = await fetch("/api/applications", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (res.ok) {
        form.company.value = "";
        form.role.value = "";
        form.company_url.value = "";
        form.contact_email.value = "";
        form.status.value = "Pending";
        loadApplications();
      } else {
        const data = await res.json();
        alert(data.detail || "Could not save this application.");
      }
    });

    document.querySelectorAll(".filter-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll(".filter-btn").forEach((b) => b.classList.remove("active"));
        btn.classList.add("active");
        activeStatus = btn.dataset.status;
        loadApplications();
      });
    });

    document.getElementById("search").addEventListener("input", (e) => {
      searchQuery = e.target.value;
      loadApplications();
    });

    document.getElementById("imap-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const statusEl = document.getElementById("imap-status");
      statusEl.textContent = "Scanning recent inbox headers...";
      const payload = {
        imap_host: document.getElementById("imap_host").value,
        email_address: document.getElementById("email_address").value,
        app_password: document.getElementById("app_password").value,
      };
      const res = await fetch("/api/email/check-replies", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        statusEl.textContent = data.detail || "Could not scan inbox.";
        return;
      }
      statusEl.textContent = `Scanned ${data.scanned_messages} recent messages; matched ${data.matched.length} application(s).`;
      document.getElementById("app_password").value = "";
      loadApplications();
    });

    initializePage();
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host="127.0.0.1", port=8000, reload=True)