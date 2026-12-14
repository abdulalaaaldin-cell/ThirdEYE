# ThirdEYE — Breach Intelligence Platform (Graduation Project)

## Files

| File | Purpose |
|---|---|
| main.py | FastAPI backend — all API endpoints |
| app.py | Desktop launcher: splash screen + backend + app window (pywebview) |
| build.bat / ThirdEYE.spec | One-click Windows build of ThirdEYE.exe (PyInstaller) |
| assets/ | Logo (logo.png) and app icon (icon.ico / icon.png) |
| config.py | Shared settings and absolute file paths (scripts work from any folder) |
| db.py | Database helpers: schema, auto-migration, password hashing, duplicate protection |
| dashboard.html | Data dashboard: pick a CSV/JSON file from your laptop, view stats + table, passwords blurred until hover |
| sample_leaks.csv | 60 synthetic rows to try the dashboard with |
| verification.py | Email ownership verification (demo code system) |
| email_sender.py | Sends real emails via Gmail, with HTML template + display name |
| ai_agent.py | Generates alert messages (Claude API or fallback template) |
| instant_notify.py | Instant alert on new breach insertion (person + company) |
| auto_notify.py | Scheduled catch-up notifier (for Task Scheduler) |
| leaks.db | Database (213 records, 100% synthetic data; passwords stored only as SHA-256) |
| index.html | ThirdEYE frontend — Personal Check / Company Watch / Password Audit |
| add_custom_records.py | Add emails by editing a Python list |
| add_from_csv.py | Add emails via CSV (easier) |
| add_from_txt.py | Add emails from TXT files written as Login / Password / Host blocks |
| records_input.csv | Input file for add_from_csv.py |
| domain_contacts.csv | Company domain -> contact email mapping |
| dedupe.py | Removes duplicate records |
| env_example.txt | Settings template (rename to `.env`) |

## 0) Desktop app (Windows .exe)

Double-click `build.bat` on Windows (full Arabic steps in `BUILD_EXE_AR.txt`). It produces `dist\ThirdEYE.exe`:
a splash screen with the logo, then the whole app (breach check + data dashboard) in one window.
The backend runs inside the app on 127.0.0.1 only. `.env`, `leaks.db` and the CSV files live next to the exe, never inside it.
`app.py` is the launcher, `ThirdEYE.spec` the PyInstaller recipe, `assets/` the logo and icon. Run without building: `python app.py` (or `--browser`).

## 1) Basic run

```bash
pip install -r requirements.txt
python -m uvicorn main:app --reload
```
Open `index.html` in your browser. A green status line means the server is reachable.
Open `dashboard.html` (no server needed) and choose a data file, e.g. `sample_leaks.csv`.

**Ready-to-try emails in the Personal Check tab:**
- `test@example.com`, `ahmed.student@gmail.com`, `sara.dev@outlook.com` → breached
- `test_user1@gmail.com` through `test_user9@yahoo.com` → breached
- `safe.user@yahoo.com` → not in the database

## 2) Enable real email delivery (optional)

1. Enable 2-Step Verification on Gmail: myaccount.google.com/security
2. Create an App Password: myaccount.google.com/apppasswords
3. Rename `env_example.txt` to `.env` and fill it in:
```
GMAIL_ADDRESS=youraccount@gmail.com
GMAIL_APP_PASSWORD=your16characoderemovespaces
SENDER_DISPLAY_NAME=ThirdEYE Security Team
SUPPORT_EMAIL=support@example.com
PROJECT_NAME=ThirdEYE
```
4. Restart the server.

Without Gmail configured, demo mode turns on by itself and the code shows up in the page.
Once Gmail is configured, demo mode is OFF: if an email fails to send, the API returns an error
and the code is **never** shown. To force demo mode during the presentation, add `DEMO_MODE=true`.

## 3) Add new emails (triggers instant notification automatically)

Edit `records_input.csv`:
```
email,password,leak_source,leak_year
new.email@gmail.com,SomePass123,CanvaLeak2022,2022
```
Run:
```bash
python add_from_csv.py
```
The owner gets an alert email immediately (if Gmail is configured). Running the script again is safe:
records already in the database are skipped and not alerted again.

## 4) Instant company alerts

Edit `domain_contacts.csv`:
```
domain,contact_email
company.com,security@company.com
```
Any new breached email under that domain triggers an alert to the contact too.

## 5) Manual check / notify from the terminal

```bash
python ai_agent.py person ahmed.student@gmail.com
python ai_agent.py company gmail.com security@company.com
```

## 6) Scheduled auto-notify (Windows Task Scheduler)

`auto_notify.py` scans the whole database and alerts anyone not yet notified.
Program: full path to `python.exe` — Arguments: `auto_notify.py` — Start in: project folder.

## 7) Real AI-written messages (optional)

Add to `.env`:
```
ANTHROPIC_API_KEY=sk-ant-...
```
Without it, messages use a fallback template and the system keeps working.

## Security fixes (December 2026)

- Verification code is never returned in the response unless demo mode is on (before: any email-send failure leaked it).
- Max 5 wrong code attempts, then the code is burned; 30-second cooldown between code requests; codes come from `secrets`.
- `/check-password` is now `POST` with a JSON body, so the password is not in the URL or server logs.
- Passwords in `leaks.db` are stored as SHA-256 hashes. An old database is migrated automatically on first run
  (a backup copy `leaks_backup_before_migration.db` is made first; delete it after checking, it still has plaintext).
- UNIQUE (email, source) index: no duplicate records; instant and scheduled alerts share `notified_emails`, so nobody gets the same alert twice.
- All server data is escaped before display (frontend) and in alert emails, preventing HTML/script injection.

## Notes for the defense

- All data in `leaks.db` is **entirely synthetic** — no real person's data.
- Emails and passwords are stored as **SHA-256 hashes**, never in plaintext.
- `/check-password` uses real **k-anonymity** against the Pwned Passwords API.
- `/search-domain` currently has no domain-ownership verification — a noted future security step.
- Instant alerts trigger at **data-ingestion time** (event-driven), not at real-world breach discovery time — an important distinction to explain.
- The AI component is scoped specifically to `generate_ai_message()` in `ai_agent.py`; search, matching, and verification logic are conventional code.
