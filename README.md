<table>
  <tr>
    <td><img src="assets/logo.png" alt="ThirdEYE" width="110"></td>
    <td>
      <h1>ThirdEYE — Breach Intelligence &amp; Data Parsing Platform</h1>
      <p>Local-first breach intelligence desktop app &amp; FastAPI backend for parsing credential dumps, checking exposed emails/domains/passwords, and sending verified breach alerts — running strictly on <code>127.0.0.1</code>.</p>
    </td>
  </tr>
</table>

### Live Folder Parsing (0–100% Progress)
![ThirdEYE Live Folder Parsing — 79% (61,630 / 74,087 files)](assets/screenshot_progress.png)

### Data Dashboard & Import Summary
![ThirdEYE Data Dashboard — 74,087 files parsed](assets/screenshot_parsing.png)

## Key Features

- **Personal Check (`index.html`):** Verify email ownership via a 6-digit code (with rate-limiting, max 5 attempts, and demo mode fallback) and check if the email appears in `leaks.db`.
- **Company Watch:** Search exposed accounts by corporate domain (`@company.com`) and configure domain-level security contacts (`domain_contacts.csv`).
- **Password Audit:** Check password exposure safely using **k-anonymity** against the Pwned Passwords API without sending plaintext passwords.
- **Link Check (`url_check.py`):** Offline phishing/risk scoring (`Low` / `Medium` / `High`) for suspicious URLs without opening them.
- **Data Dashboard (`dashboard.html`):**
  - **Unlimited Folder Parsing (`CHOOSE DATA`):** Recursively scans folders and subfolders for `.txt`, `.csv`, `.tsv`, and `.json` files (supports `Login / Password / Host` stealer-log blocks, `email:password` lines, and structured tables) with a **live 0–100% progress bar**.
  - **Smart Filtering &amp; Cleanup:** Skips non-credential stealer noise (`Cookies`, `Autofills`, `History`, `System`, etc.), strips Telegram promo noise, ignores dash-only placeholder passwords (`-`, `--`, `---`), and deduplicates records by `(email + password)` and `(email + source)`.
  - **Privacy &amp; Clear Database:** Emails are stored masked + SHA-256 hashed, passwords are stored **only as SHA-256 hashes** (blurred in preview until hover), and the **Clear** button lets you wipe `leaks.db` back to `0` at any time.

## Project Structure

| File | Purpose |
|---|---|
| `app.py` | Desktop launcher: splash screen + local FastAPI server (`127.0.0.1`) + `pywebview` window (with automatic free-port fallback) |
| `main.py` | FastAPI backend: `/import-folder`, `/import-progress`, `/clear-database`, `/check-password`, `/check-url`, and verification/alert endpoints |
| `db.py` | SQLite schema, SHA-256 hashing, email masking, and duplicate protection |
| `dedupe.py` | Standalone cleanup script to clear dash-only passwords and deduplicate `(email + source)` / `(email + password)` |
| `config.py` | Portable path &amp; `.env` configuration (works from source or bundled `.exe`) |
| `index.html` / `dashboard.html` | Frontend UI: Personal Check, Company Watch, Password Audit, Link Check, and Data Dashboard |
| `build.bat` / `ThirdEYE.spec` | One-click Windows build script for `dist\ThirdEYE.exe` (PyInstaller) |
| `run_dev.bat` | Run directly from Python without building `.exe` |

## Quick Start (Windows)

### Option A: Build &amp; Run as a Desktop App (`.exe`)
1. Double-click `build.bat` (creates `.venv`, installs `requirements-desktop.txt`, and builds `dist\ThirdEYE.exe`).
2. Run `dist\ThirdEYE.exe`.
   - Starts with a clean empty `leaks.db` on first run.
   - All data stays local on `127.0.0.1`.

### Option B: Run from Python Source
```bash
pip install -r requirements.txt
python app.py
```
Or run `python app.py --browser` (or `python -m uvicorn main:app --reload` and open `http://127.0.0.1:8000/ui/`).

## Optional: Real Email Alerts &amp; AI Messages

1. Rename `env_example.txt` to `.env` (next to `app.py` or next to `dist\ThirdEYE.exe`).
2. Configure Gmail 2-Step Verification + App Password:
   ```env
   GMAIL_ADDRESS=youraccount@gmail.com
   GMAIL_APP_PASSWORD=your16charapppassword
   SENDER_DISPLAY_NAME=ThirdEYE Security Team
   SUPPORT_EMAIL=support@example.com
   PROJECT_NAME=ThirdEYE
   ```
3. *(Optional)* Add `ANTHROPIC_API_KEY=sk-ant-...` in `.env` for AI-generated alert copy (`ai_agent.py`), otherwise the built-in template is used.

## Security &amp; Privacy Notes

- Local-only binding (`127.0.0.1`).
- No leaked datasets or `.db` files are committed to this repository (`.gitignore` excludes `*.db`, `.env`, `dist/`, `build/`, `.venv/`, `*.zip`, and `*.mp4`).
- Passwords are never stored in plaintext in `leaks.db` (SHA-256 only).
