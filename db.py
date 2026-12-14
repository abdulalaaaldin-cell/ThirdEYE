"""
Database helpers shared by the API and every script.

ensure_schema() keeps leaks.db in the current shape:
- Passwords are stored ONLY as a SHA-256 hash (column password_sha256),
  never in plaintext. An old database that still has a plaintext
  `password` column is migrated automatically (after a backup copy).
- A UNIQUE index on (email_sha256, leak_source) makes duplicates impossible,
  so running an import script twice doesn't insert the same breach twice.
- The notified_emails table tracks who has already been alerted, shared by
  instant_notify.py and auto_notify.py so nobody gets the same alert twice.
"""
import hashlib
import os
import shutil
import sqlite3
import datetime

from config import DB_PATH


def hash_email(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode()).hexdigest()


def hash_password(password):
    if not password:
        return None
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def mask_email(email: str):
    email = email.strip()
    local, domain = email.rsplit("@", 1)
    visible = local[:2] + "*" * max(len(local) - 2, 1)
    return f"{visible}@{domain.lower()}", domain.lower()


def _columns(cur, table):
    return [r[1] for r in cur.execute(f"PRAGMA table_info({table})")]


def _migrate_plaintext_passwords(conn):
    """Rebuilds the leaks table without the plaintext password column."""
    backup = os.path.splitext(DB_PATH)[0] + "_backup_before_migration.db"
    if not os.path.exists(backup):
        shutil.copy2(DB_PATH, backup)
        print(f"[db] Backup of the old database saved to {backup}")

    cur = conn.cursor()
    rows = cur.execute(
        "SELECT id, email_masked, email_sha256, password, leak_source, leak_year, domain FROM leaks"
    ).fetchall()

    cur.execute("ALTER TABLE leaks RENAME TO leaks_old")
    _create_leaks_table(cur)
    seen = set()
    for (id_, masked, eh, pw, src, yr, dom) in rows:
        key = (eh, src)
        if key in seen:          # drop duplicates while migrating
            continue
        seen.add(key)
        cur.execute(
            "INSERT INTO leaks (id, email_masked, email_sha256, password_sha256, leak_source, leak_year, domain) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (id_, masked, eh, hash_password(pw), src, yr, dom),
        )
    cur.execute("DROP TABLE leaks_old")
    conn.commit()
    cur.execute("VACUUM")  # physically remove the old plaintext pages from the file
    print(f"[db] Migrated {len(seen)} record(s): plaintext passwords replaced with SHA-256 hashes.")


def _create_leaks_table(cur):
    cur.execute("""
        CREATE TABLE IF NOT EXISTS leaks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email_masked TEXT NOT NULL,
            email_sha256 TEXT NOT NULL,
            password_sha256 TEXT,
            leak_source TEXT,
            leak_year INTEGER,
            domain TEXT
        )
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_email_sha256 ON leaks(email_sha256)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_domain ON leaks(domain)")
    cur.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_email_source ON leaks(email_sha256, leak_source)")


def ensure_schema(conn):
    cur = conn.cursor()
    tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    if "leaks" in tables and "password" in _columns(cur, "leaks"):
        _migrate_plaintext_passwords(conn)
    _create_leaks_table(cur)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS notified_emails (
            email_sha256 TEXT PRIMARY KEY,
            notified_at TEXT
        )
    """)
    # One row per email actually sent, for the dashboard's "alerts sent" counter.
    had_log = cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='alert_log'").fetchone()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alert_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email_sha256 TEXT,
            sent_at TEXT,
            kind TEXT
        )
    """)
    # One row per file loaded in the dashboard: only the file name and how many emails it had (no emails stored).
    cur.execute("""
        CREATE TABLE IF NOT EXISTS upload_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_name TEXT,
            emails INTEGER,
            uploaded_at TEXT
        )
    """)
    if not had_log:   # first run: count the alerts that were already sent before the counter existed
        cur.execute("INSERT INTO alert_log (email_sha256, sent_at, kind) "
                    "SELECT email_sha256, notified_at, 'alert' FROM notified_emails")
    conn.commit()


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    ensure_schema(conn)
    return conn


def insert_leak(cur, email, password, leak_source, leak_year) -> bool:
    """Inserts one breach record. Returns False if it was already in the database."""
    masked, domain = mask_email(email)
    cur.execute(
        "INSERT OR IGNORE INTO leaks (email_masked, email_sha256, password_sha256, leak_source, leak_year, domain) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (masked, hash_email(email), hash_password(password), leak_source, leak_year, domain),
    )
    return cur.rowcount == 1


def mark_notified(cur, email_hash: str):
    now = datetime.datetime.now().isoformat()
    cur.execute(
        "INSERT OR REPLACE INTO notified_emails (email_sha256, notified_at) VALUES (?, ?)",
        (email_hash, now),
    )
    log_alert(cur, email_hash, "alert", now)


def log_alert(cur, email_hash: str, kind: str, when: str = None):
    """kind: 'alert' (sent to the person) or 'test' (test-mode copy sent to you)."""
    cur.execute("INSERT INTO alert_log (email_sha256, sent_at, kind) VALUES (?, ?, ?)",
                (email_hash, when or datetime.datetime.now().isoformat(), kind))


def log_upload(cur, file_name: str, emails: int):
    cur.execute("INSERT INTO upload_log (file_name, emails, uploaded_at) VALUES (?, ?, ?)",
                (file_name, emails, datetime.datetime.now().isoformat(timespec="seconds")))


def upload_counts(cur):
    files, emails = cur.execute("SELECT COUNT(*), COALESCE(SUM(emails), 0) FROM upload_log").fetchone()
    saved = cur.execute("SELECT COUNT(*) FROM leaks").fetchone()[0]
    return {"emails": emails, "files": files, "saved": saved}


def alert_counts(cur):
    rows = dict(cur.execute("SELECT kind, COUNT(*) FROM alert_log GROUP BY kind").fetchall())
    return {"alerts": rows.get("alert", 0), "tests": rows.get("test", 0)}
