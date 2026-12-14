"""
Shared paths and settings, so every script works no matter which folder
it is started from (Task Scheduler, terminal, IDE...).
"""
import os
import shutil
import sys
from dotenv import load_dotenv

if getattr(sys, "frozen", False):
    # Running as ThirdEYE.exe (PyInstaller):
    # - BASE_DIR = the folder that contains the .exe -> data you can edit (.env, leaks.db, CSVs, logs)
    # - RESOURCE_DIR = files bundled inside the .exe (HTML pages, logo, the starting database)
    BASE_DIR = os.path.dirname(os.path.abspath(sys.executable))
    RESOURCE_DIR = getattr(sys, "_MEIPASS", BASE_DIR)
else:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    RESOURCE_DIR = BASE_DIR

# First run of the .exe: copy the starting data files next to it, so they can be
# edited and so the database keeps its changes between runs. Never overwrites.
for _name in ("leaks.db", "records_input.csv", "domain_contacts.csv", "sample_leaks.csv", "env_example.txt"):
    _src, _dst = os.path.join(RESOURCE_DIR, _name), os.path.join(BASE_DIR, _name)
    if RESOURCE_DIR != BASE_DIR and os.path.exists(_src) and not os.path.exists(_dst):
        try:
            shutil.copy2(_src, _dst)
        except OSError:
            pass

# Secrets live ONLY in .env next to the program, never inside the .exe
load_dotenv(os.path.join(BASE_DIR, ".env"))

DB_PATH = os.path.join(BASE_DIR, "leaks.db")
KNOWN_EMAILS_PATH = os.path.join(BASE_DIR, "known_emails.txt")
DOMAIN_CONTACTS_PATH = os.path.join(BASE_DIR, "domain_contacts.csv")
RECORDS_CSV_PATH = os.path.join(BASE_DIR, "records_input.csv")
LOG_PATH = os.path.join(BASE_DIR, "auto_notify_log.txt")

# Demo mode: the verification code is shown on the page instead of emailed.
# - If DEMO_MODE is set in .env, that value wins (true/false).
# - If it is not set: demo mode is ON only when Gmail is not configured at all.
# When demo mode is OFF, a code is NEVER returned in the API response,
# even if sending the email fails (that was the old security hole).
_gmail_configured = bool(os.environ.get("GMAIL_ADDRESS") and os.environ.get("GMAIL_APP_PASSWORD"))
_demo_env = os.environ.get("DEMO_MODE", "").strip().lower()
DEMO_MODE = (_demo_env in ("1", "true", "yes")) if _demo_env else (not _gmail_configured)
