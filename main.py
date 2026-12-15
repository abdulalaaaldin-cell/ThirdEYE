import os
from config import DEMO_MODE, RESOURCE_DIR  # also loads .env
from db import get_connection, insert_leak, hash_email, hash_password, mask_email
from config import KNOWN_EMAILS_PATH

from fastapi import FastAPI, Query, HTTPException, Request
from typing import List, Optional
import re
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
import hashlib
import requests
from verification import generate_code, verify_code, seconds_until_resend
from email_sender import send_verification_email, send_breach_alert, gmail_configured
from db import mark_notified, log_alert, alert_counts, log_upload, upload_counts
import threading
from url_check import check_url
import time
import datetime

app = FastAPI(title="ThirdEYE API")

# Allow the frontend (opened as a local file) to call the API
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # in real production, restrict this to your website's domain
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.on_event("startup")
def _startup():
    get_connection().close()   # creates/migrates the schema once at startup
    if DEMO_MODE:
        print("[ThirdEYE] DEMO MODE is ON: verification codes are shown on the page, not emailed. "
              "Never use demo mode on a public server.")


@app.get("/")
def root():
    # The web pages are served under /ui (used by the desktop app)
    return RedirectResponse("/ui/")


@app.get("/health")
def health():
    return {"status": "ok", "message": "ThirdEYE API is running", "demo_mode": DEMO_MODE}


@app.post("/request-code")
def request_code(email: str = Query(..., description="The email address to send the verification code to")):
    """
    Generates a 6-digit verification code and sends it via Gmail.

    The code is returned in the response ONLY when DEMO_MODE=true is set
    explicitly in .env. Otherwise a failed send is reported as an error,
    so nobody can read the code (and then someone else's breaches) just
    because email delivery is down.
    """
    email = email.strip()
    if "@" not in email or len(email) > 254:
        raise HTTPException(status_code=400, detail="Invalid email address")

    wait = seconds_until_resend(email)
    if wait:
        raise HTTPException(status_code=429, detail=f"Please wait {wait} seconds before requesting a new code")

    code = generate_code(email)

    if DEMO_MODE:
        return {
            "message": "Demo mode is ON — the code is shown here instead of being emailed.",
            "demo_code": code,
        }

    if send_verification_email(email, code):
        return {"message": f"Verification code sent to {email}, check your inbox."}

    raise HTTPException(
        status_code=503,
        detail="Could not send the verification email right now. Try again later.",
    )


@app.get("/search")
def search_email(
    email: str = Query(..., description="The email address to check"),
    verification_code: str = Query(..., description="The verification code sent to the email")
):
    """
    Accepts an email and a verification code. Ownership must be confirmed
    before returning any result, so no one can look up someone else's email.
    """
    if not verify_code(email, verification_code):
        raise HTTPException(status_code=401, detail="Incorrect or expired verification code")

    email_clean = email.strip().lower()
    email_hash = hashlib.sha256(email_clean.encode()).hexdigest()

    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT email_masked, leak_source, leak_year FROM leaks WHERE email_sha256 = ?",
        (email_hash,)
    )
    rows = cur.fetchall()
    conn.close()

    leaks = [
        {"email_masked": r[0], "leak_source": r[1], "leak_year": r[2]}
        for r in rows
    ]

    return {
        "email_hash": email_hash,
        "breached": bool(leaks),
        "count": len(leaks),
        "leaks": leaks
    }


class PasswordCheck(BaseModel):
    password: str


@app.post("/check-password")
def check_password(body: PasswordCheck):
    """
    Checks the password against the real Pwned Passwords database (HIBP)
    using k-anonymity: only the first 5 characters of the SHA-1 hash are
    sent to HIBP. The password reaches this server in the POST body (not
    in the URL), so it never ends up in server access logs or browser history.
    """
    sha1 = hashlib.sha1(body.password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    try:
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"Add-Padding": "true"},
            timeout=5,
        )
        resp.raise_for_status()
    except requests.RequestException:
        raise HTTPException(status_code=503, detail="Could not reach the Pwned Passwords service right now")

    count = 0
    for line in resp.text.splitlines():
        if ":" not in line:
            continue
        line_suffix, line_count = line.split(":", 1)
        if line_suffix.strip() == suffix:
            count = int(line_count)
            break

    return {
        "pwned": count > 0,
        "times_seen": count,
        "message": (
            f"This password has appeared in known breaches {count:,} times. Change it immediately."
            if count > 0
            else "This password was not found in the known Pwned Passwords database."
        )
    }


@app.get("/search-domain")
def search_domain(domain: str = Query(..., description="The domain to check, e.g. company.com")):
    """
    Returns all exposed records under a given domain.
    Important note: in a real application, this must be protected by domain
    ownership verification (e.g. a DNS TXT record) before being exposed to
    anyone, exactly like HIBP's Domain Search. Here it's open with no
    verification for demo purposes only.
    """
    domain_clean = domain.strip().lower()

    conn = get_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT email_masked, leak_source, leak_year FROM leaks WHERE domain = ?",
        (domain_clean,)
    )
    rows = cur.fetchall()
    conn.close()

    leaks = [
        {"email_masked": r[0], "leak_source": r[1], "leak_year": r[2]}
        for r in rows
    ]

    return {
        "domain": domain_clean,
        "total_exposed_accounts": len(leaks),
        "leaks": leaks
    }


@app.get("/stats")
def stats():
    """General stats for the demo: total records, plus breakdowns by source, domain and year."""
    conn = get_connection()
    cur = conn.cursor()
    total = cur.execute("SELECT COUNT(*) FROM leaks").fetchone()[0]
    by_source = cur.execute(
        "SELECT leak_source, COUNT(*) FROM leaks GROUP BY leak_source ORDER BY 2 DESC").fetchall()
    by_domain = cur.execute(
        "SELECT domain, COUNT(*) FROM leaks GROUP BY domain ORDER BY 2 DESC").fetchall()
    by_year = cur.execute(
        "SELECT leak_year, COUNT(*) FROM leaks GROUP BY leak_year ORDER BY 1").fetchall()
    conn.close()
    return {
        "total_records": total,
        "by_source": [{"name": n, "count": c} for n, c in by_source],
        "by_domain": [{"name": n, "count": c} for n, c in by_domain],
        "by_year": [{"name": n, "count": c} for n, c in by_year],
    }


_EMAIL_OK = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

# ---- Folder import (desktop only): the backend reads a folder on this computer
# and pulls out email / password / source records. Same parsing idea as the
# dashboard: labeled "Login/Password/Host" blocks, plus plain email:password lines.
_FOLDER_EXT = {".txt", ".csv", ".tsv", ".json"}
_EMAIL_FIND = re.compile(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
_LBL_EMAIL = re.compile(r"^\s*(?:login|e-?mail|mail|user(?:name)?|account)\s*[:=]\s*(.*)$", re.I)
_LBL_PW = re.compile(r"^\s*(?:password|passwd|pass|pwd)\s*[:=]\s*(.*)$", re.I)
_LBL_HOST = re.compile(r"^\s*(?:url|host|uri|site|website|link|domain|server)\s*[:=]\s*(.*)$", re.I)
# Stealer-log blocks start with a "Soft:" line (the browser/app). It marks the
# start of a new record; we don't store it, but flushing on it keeps blocks apart
# even when there is no blank line between them.
_LBL_SOFT = re.compile(r"^\s*(?:soft|software|application|app|browser)\s*[:=]", re.I)
_TOKEN_SPLIT = re.compile(r"[\t;|,]|\s+")
_DASH_ONLY_PW = re.compile(r"^[-–—_\s]+$")
_TG_NOISE = re.compile(r"[-+]*\s*(?:t\.me|https?://t\.me|Telegram:).*", re.I)
# Stealer-log files that never hold email/password credentials (cookies, history, etc.)
_SKIP_TXT_KW = (
    "cookie", "autofill", "history", "bookmark", "download",
    "installed", "process", "clipboard", "domaindetect",
    "userinformation", "system_info", "credit", "wallet",
)


def _clean_password(pw: Optional[str]) -> str:
    """Drop empty or dash-only placeholder passwords (e.g. '-', '--', '---')."""
    pw = (pw or "").strip().strip("\"'")
    if not pw or _DASH_ONLY_PW.match(pw):
        return ""
    return pw


def _read_text_file(path):
    for enc in ("utf-8-sig", "cp1256", "latin-1"):
        try:
            with open(path, encoding=enc) as f:
                return f.read()
        except UnicodeDecodeError:
            continue
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def _host_to_source(v):
    """Turn a Host/URL value into a short source name. Handles real stealer-log
    shapes: https://site.com/..., android://tok@com.app/, android:@com.app/,
    android:==@com.app/, a bare domain, a Windows path, or an empty https://."""
    v = (v or "").strip()
    if not v:
        return ""
    s = re.sub(r"^[a-z][a-z0-9+.-]*:(?://)?", "", v, flags=re.I)  # drop the scheme (http://, android://, android:, C:)
    if "@" in s:                                                  # app links put the package after an @
        s = s.rsplit("@", 1)[1]
    s = re.split(r"[\\/:?#]", s, 1)[0].strip()                    # cut at the first path/query separator
    s = re.sub(r"^www\.", "", s, flags=re.I)
    return s[:100]


def _extract_records(text):
    """Yields (email, password, source) from one file's text."""
    out, cur = [], {}

    def flush():
        if cur.get("email"):
            out.append((cur["email"], _clean_password(cur.get("password", "")), _host_to_source(cur.get("host", ""))))
        cur.clear()

    for raw in text.splitlines():
        line = raw.rstrip("\r\n")
        if not line.strip():
            flush()
            continue
        if "@" not in line and ":" not in line and "=" not in line:
            continue
        if _LBL_SOFT.match(line):     # "Soft:" begins a new stealer-log block
            flush()
            continue
        m = _LBL_HOST.match(line)
        if m:
            if "host" in cur:
                flush()
            cur["host"] = m.group(1).strip()
            continue
        m = _LBL_EMAIL.match(line)
        if m:
            if "email" in cur:
                flush()
            cleaned_login = _TG_NOISE.sub("", m.group(1)).strip()
            em = _EMAIL_FIND.search(cleaned_login)
            cur["email"] = em.group(0) if em else None
            continue
        m = _LBL_PW.match(line)
        if m:
            if "password" in cur:
                flush()
            cur["password"] = _clean_password(m.group(1))
            continue
        em = _EMAIL_FIND.search(line)
        if em:
            flush()
            rest = line[em.end():].lstrip(" :;|,\"'")
            pw = _TOKEN_SPLIT.split(rest)[0] if rest else ""
            if not pw:
                before = _TOKEN_SPLIT.split(line[:em.start()].rstrip(" :;|,\"'"))
                pw = before[-1] if before else ""
            out.append((em.group(0), _clean_password(pw), ""))
    flush()
    return out


class ImportRecord(BaseModel):
    email: str
    password: Optional[str] = None
    source: Optional[str] = None
    year: Optional[int] = None


class ImportBatch(BaseModel):
    records: List[ImportRecord]
    default_source: str
    default_year: Optional[int] = None


def _require_same_origin(request: Request):
    """Only the app's own pages may call these: another website open in a browser can't."""
    origin = request.headers.get("origin")
    if origin and origin.rstrip("/") != str(request.base_url).rstrip("/"):
        raise HTTPException(status_code=403, detail="Only allowed from the ThirdEYE app itself")


class AlertStatusQuery(BaseModel):
    emails: List[str]


@app.post("/alert-status")
def alert_status(q: AlertStatusQuery, request: Request):
    """When was each email last alerted? (null = never). Looked up by hash only."""
    _require_same_origin(request)
    if len(q.emails) > 50000:
        raise HTTPException(status_code=413, detail="Too many emails in one request")
    hashes = {hash_email(e): e for e in q.emails}
    conn = get_connection()
    cur = conn.cursor()
    found = {}
    keys = list(hashes)
    for i in range(0, len(keys), 900):
        part = keys[i:i + 900]
        cur.execute(f"SELECT email_sha256, notified_at FROM notified_emails WHERE email_sha256 IN ({','.join('?' * len(part))})", part)
        for h, at in cur.fetchall():
            found[hashes[h]] = at
    conn.close()
    return {"gmail_configured": gmail_configured(), "last_alert": {e: found.get(e) for e in q.emails}}


class SendAlert(BaseModel):
    email: str
    source: Optional[str] = None
    year: Optional[int] = None
    test_to: Optional[str] = None


_send_lock = threading.Lock()
_last_send = [0.0]
SEND_GAP_SECONDS = 2.0   # Gmail flags accounts that blast many emails per second


@app.post("/send-alert")
def send_alert(body: SendAlert, request: Request):
    """Sends one breach notice and records when. With test_to, it goes there instead and is not recorded."""
    _require_same_origin(request)
    email = body.email.strip()
    if not _EMAIL_OK.match(email):
        raise HTTPException(status_code=400, detail="Invalid email address")
    test_to = (body.test_to or "").strip()
    if test_to and not _EMAIL_OK.match(test_to):
        raise HTTPException(status_code=400, detail="Invalid test address")
    if not gmail_configured():
        raise HTTPException(status_code=503, detail="Gmail is not set up: put GMAIL_ADDRESS and GMAIL_APP_PASSWORD in .env next to the program")

    h = hash_email(email)
    conn = get_connection()
    breaches = conn.execute("SELECT leak_source, leak_year FROM leaks WHERE email_sha256 = ?", (h,)).fetchall()
    conn.close()
    if not breaches and body.source:
        breaches = [(body.source.strip()[:100], body.year)]

    with _send_lock:   # one at a time, spaced out
        wait = SEND_GAP_SECONDS - (time.time() - _last_send[0])
        if wait > 0:
            time.sleep(wait)
        ok = send_breach_alert(test_to or email, email, breaches)
        _last_send[0] = time.time()
    if not ok:
        raise HTTPException(status_code=502, detail="Gmail refused or could not send the email (check the app password in .env)")

    conn = get_connection()
    cur = conn.cursor()
    if test_to:
        log_alert(cur, h, "test")
        conn.commit()
        counts = alert_counts(cur)
        conn.close()
        return {"sent": True, "test": True, "notified_at": None, "counts": counts}
    at = datetime.datetime.now().isoformat(timespec="seconds")
    mark_notified(cur, h)
    conn.execute("UPDATE notified_emails SET notified_at = ? WHERE email_sha256 = ?", (at, h))
    conn.commit()
    counts = alert_counts(cur)
    conn.close()
    return {"sent": True, "test": False, "notified_at": at, "counts": counts}


@app.get("/alert-count")
def alert_count():
    """How many alert emails have been sent so far (for the dashboard counter)."""
    conn = get_connection()
    counts = alert_counts(conn.cursor())
    conn.close()
    return counts


class UploadLog(BaseModel):
    file_name: str
    emails: int


@app.post("/log-upload")
def log_upload_endpoint(body: UploadLog, request: Request):
    """The dashboard reports each loaded file: its name and how many emails it had (a number only)."""
    _require_same_origin(request)
    if body.emails < 0 or body.emails > 50_000_000:
        raise HTTPException(status_code=400, detail="Bad count")
    conn = get_connection()
    cur = conn.cursor()
    log_upload(cur, body.file_name.strip()[:200], body.emails)
    conn.commit()
    counts = upload_counts(cur)
    conn.close()
    return counts


@app.get("/upload-count")
def upload_count():
    """Total emails uploaded from files so far (for the dashboard's second counter)."""
    conn = get_connection()
    counts = upload_counts(conn.cursor())
    conn.close()
    return counts


@app.post("/import-records")
def import_records(batch: ImportBatch, request: Request):
    """
    Saves records extracted by the dashboard into leaks.db, so Personal Check and
    Company Watch can find them. Emails are stored hashed + masked and passwords only
    as SHA-256, exactly like add_from_csv.py. No alert emails are sent from here.
    Only the app's own pages may call this: another website open in a browser can't.
    """
    _require_same_origin(request)
    if len(batch.records) > 20000:
        raise HTTPException(status_code=413, detail="Send at most 20,000 records per request")
    default_source = batch.default_source.strip()[:100]
    if not default_source:
        raise HTTPException(status_code=400, detail="Leak source name is required")

    added = duplicates = invalid = 0
    conn = get_connection()
    cur = conn.cursor()
    new_emails = []
    for r in batch.records:
        email = r.email.strip()
        if len(email) > 254 or not _EMAIL_OK.match(email):
            invalid += 1
            continue
        source = (r.source or "").strip()[:100] or default_source
        year = r.year if r.year is not None else batch.default_year
        pw = (r.password or "").strip() or None
        if pw and re.fullmatch(r"[0-9a-fA-F]{64}", pw):
            # Already a SHA-256 hash in the file: store it as is (hashing it again would be wrong).
            ok = insert_leak(cur, email, None, source, year)
            if ok:
                cur.execute("UPDATE leaks SET password_sha256 = ? WHERE id = last_insert_rowid()", (pw.lower(),))
        else:
            ok = insert_leak(cur, email, pw, source, year)
        if ok:
            added += 1
            new_emails.append(email)
        else:
            duplicates += 1
    conn.commit()
    total = cur.execute("SELECT COUNT(*) FROM leaks").fetchone()[0]
    conn.close()
    # Same as add_from_csv.py: remember hash -> email locally so auto_notify.py can alert later.
    if new_emails:
        with open(KNOWN_EMAILS_PATH, "a", encoding="utf-8") as f:
            for e in new_emails:
                f.write(f"{hash_email(e)},{e}" + "\n")
    return {"added": added, "already_existed": duplicates, "invalid": invalid, "total_records": total}


class FolderImport(BaseModel):
    path: Optional[str] = None
    files: Optional[list] = None
    source: Optional[str] = None
    year: Optional[int] = None


_import_progress = {
    "active": False,
    "pct": 0,
    "stage": "",
    "files_done": 0,
    "files_total": 0,
    "found": 0,
    "added": 0,
}


@app.get("/import-progress")
def get_import_progress():
    return dict(_import_progress)


@app.post("/import-folder")
def import_folder(body: FolderImport, request: Request):
    """
    Desktop only: reads CSV/TSV/TXT/JSON files in a folder ON THIS COMPUTER
    (and its subfolders), cleans dash-only passwords, deduplicates (email + password)
    and saves to leaks.db. Only the app's own window may call this.
    """
    _require_same_origin(request)
    _import_progress.update({"active": True, "pct": 0, "stage": "Scanning folder…", "files_done": 0, "files_total": 0, "found": 0, "added": 0})
    try:
        if body.files:
            # Specific files the user picked (not a whole folder).
            files = []
            for f in body.files:
                f = (f or "").strip().strip('"')
                if f and os.path.isfile(f) and os.path.splitext(f)[1].lower() in _FOLDER_EXT:
                    files.append(f)
            if not files:
                raise HTTPException(status_code=400, detail="No CSV, TSV, TXT or JSON files were selected")
        else:
            folder = (body.path or "").strip().strip('"')
            if not folder or not os.path.isdir(folder):
                raise HTTPException(status_code=400, detail="That folder was not found on this computer")
            files = []
            for dirpath, _dirs, names in os.walk(folder):
                for n in names:
                    ext = os.path.splitext(n)[1].lower()
                    if ext not in _FOLDER_EXT:
                        continue
                    if ext == ".txt":
                        n_low = n.lower()
                        if any(kw in n_low for kw in _SKIP_TXT_KW):
                            continue
                    files.append(os.path.join(dirpath, n))
            if not files:
                raise HTTPException(status_code=400, detail="No CSV, TSV, TXT or JSON files in that folder")

        total_files = len(files)
        _import_progress.update({"pct": 5, "stage": f"Found {total_files:,} file(s)…", "files_total": total_files})

        default_source = (body.source or "").strip()[:100]
        added = duplicates = invalid = read_errors = found = 0
        new_emails = []
        preview = []                       # capped list so the dashboard can show a table
        prev_seen = set()
        PREVIEW_CAP = 100000
        conn = get_connection()
        cur = conn.cursor()
        # Load existing keys once into RAM for O(1) deduplication (avoids per-row SQLite SELECTs)
        existing_src = set()
        existing_pw = set()
        for eh, ph, src in cur.execute("SELECT email_sha256, password_sha256, leak_source FROM leaks"):
            existing_src.add((eh, src))
            if ph:
                existing_pw.add((eh, ph))
        rows_to_insert = []
        for idx, fp in enumerate(files, 1):
            try:
                text = _read_text_file(fp)
            except OSError:
                read_errors += 1
                _import_progress.update({
                    "files_done": idx,
                    "pct": 5 + int((idx / total_files) * 90),
                    "stage": f"Parsing file {idx:,} / {total_files:,} ({found:,} emails found)…",
                })
                continue
            file_src = default_source or os.path.splitext(os.path.basename(fp))[0][:100]
            for email, pw, src in _extract_records(text):
                email = email.strip().lower()
                if len(email) > 254 or not _EMAIL_OK.match(email):
                    invalid += 1
                    continue
                pw = _clean_password(pw)
                found += 1
                source = (src or file_src)[:100]
                eh = hash_email(email)
                ph = hash_password(pw) if pw else None
                if ph:
                    ep_key = (eh, ph)
                    if ep_key in existing_pw:
                        duplicates += 1
                        continue
                    existing_pw.add(ep_key)
                src_key = (eh, source)
                if src_key in existing_src:
                    duplicates += 1
                    continue
                existing_src.add(src_key)
                # preview: unique by email+password+source, up to the cap
                pkey = (email, pw, source)
                if pkey not in prev_seen and len(preview) < PREVIEW_CAP:
                    prev_seen.add(pkey)
                    preview.append({"email": email, "password": pw, "source": source})
                masked, domain = mask_email(email)
                rows_to_insert.append((masked, eh, ph, source, body.year, domain))
                added += 1
                new_emails.append(email)
            _import_progress.update({
                "files_done": idx,
                "found": found,
                "added": added,
                "pct": 5 + int((idx / total_files) * 90),
                "stage": f"Parsing file {idx:,} / {total_files:,} ({found:,} emails found)…",
            })
        _import_progress.update({"pct": 96, "stage": "Saving to database…"})
        if rows_to_insert:
            cur.executemany(
                "INSERT OR IGNORE INTO leaks (email_masked, email_sha256, password_sha256, leak_source, leak_year, domain) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                rows_to_insert,
            )
        conn.commit()
        total = cur.execute("SELECT COUNT(*) FROM leaks").fetchone()[0]
        conn.close()
        if new_emails:
            with open(KNOWN_EMAILS_PATH, "a", encoding="utf-8") as f:
                for e in new_emails:
                    f.write(f"{hash_email(e)},{e}\n")
        _import_progress.update({"pct": 100, "stage": "Done", "found": found, "added": added})
        return {"files": len(files), "added": added, "already_existed": duplicates,
                "invalid": invalid, "read_errors": read_errors, "total_records": total,
                "found": found, "preview": preview, "preview_truncated": found > len(preview)}
    finally:
        _import_progress["active"] = False


@app.post("/clear-database")
def clear_database(request: Request):
    """Desktop only: wipes leaks, upload_log, alert_log, and notified_emails from leaks.db."""
    _require_same_origin(request)
    conn = get_connection()
    cur = conn.cursor()
    for tbl in ("leaks", "upload_log", "alert_log", "notified_emails"):
        cur.execute(f"DELETE FROM {tbl}")
    cur.execute("DELETE FROM sqlite_sequence WHERE name IN ('leaks', 'upload_log', 'alert_log')")
    conn.commit()
    conn.close()
    if os.path.exists(KNOWN_EMAILS_PATH):
        with open(KNOWN_EMAILS_PATH, "w", encoding="utf-8") as f:
            f.write("")
    return {"cleared": True, "total_records": 0}


class UrlCheck(BaseModel):
    url: str


@app.post("/check-url")
def check_url_endpoint(body: UrlCheck):
    """Scores a link Low / Medium / High risk and explains why. The page itself is never opened."""
    if not body.url.strip() or len(body.url) > 4000:
        raise HTTPException(status_code=400, detail="Paste a link (up to 4000 characters)")
    return check_url(body.url)


# Only the page files and the assets folder are served — never leaks.db, .env or the Python files.
class _UIFiles(StaticFiles):
    ALLOWED = {"index.html", "dashboard.html"}

    async def get_response(self, path, scope):
        path = path.replace("\\", "/")   # Windows gives assets\logo.png
        if not (path in ("", ".") or path in self.ALLOWED or path.startswith("assets/")):
            from starlette.exceptions import HTTPException as StarletteHTTPException
            raise StarletteHTTPException(status_code=404)
        return await super().get_response(path, scope)


app.mount("/ui", _UIFiles(directory=RESOURCE_DIR, html=True), name="ui")
