<p align="center">
  <img src="assets/logo.png" alt="ThirdEYE" width="220">
</p>

<h1 align="center">ThirdEYE</h1>
<p align="center"><strong>Local-first breach intelligence and credential exposure monitoring</strong></p>
<p align="center">We find what others can't see.</p>

---

ThirdEYE is a Windows desktop application for analyzing breach datasets locally. It parses stealer logs and credential files, stores records in a local SQLite database with masked emails and hashed passwords, and provides tools to check personal and corporate exposure, audit passwords, score suspicious links, and notify affected users.

All processing runs on the user's machine. The application binds to `127.0.0.1` only, and no breach data is uploaded to a server.

![ThirdEYE folder parsing](assets/screenshot_progress.png)
![ThirdEYE data dashboard](assets/screenshot_parsing.png)

## Features

- **Breach data import** — Recursively parses folders containing `.txt`, `.csv`, `.tsv`, and `.json` files, including `Host / Login / Password` stealer-log blocks and `email:password` records, with live import progress.
- **Data cleaning** — Filters non-credential files, removes placeholder passwords and promotional noise, normalizes source hosts, and deduplicates records.
- **Personal check** — Verifies email ownership with a one-time code before showing exposure results.
- **Company watch** — Searches imported data by corporate domain to identify exposed employee accounts.
- **Password audit** — Checks passwords against Have I Been Pwned using the k-anonymity range model; only a five-character hash prefix leaves the device.
- **Link check** — Scores suspicious URLs offline and explains the risk indicators found.
- **Victim notification** — Sends clear, link-free security notices by email, with optional AI-assisted message drafting and a built-in fallback template.
- **Privacy by design** — Emails are masked and SHA-256 hashed, passwords are stored only as SHA-256 digests, and the local database can be cleared at any time.

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI, Uvicorn |
| Desktop shell | pywebview (Edge WebView2), PyInstaller |
| Database | SQLite |
| Frontend | HTML, CSS, JavaScript |

## Getting started

### Run from source

```bash
pip install -r requirements.txt
python app.py
```

To open the interface in a browser instead of the desktop window:

```bash
python app.py --browser
```

### Build the Windows executable

Run `build.bat`. It creates a virtual environment, installs the desktop dependencies, and builds `dist\ThirdEYE.exe` with PyInstaller.

On first run, ThirdEYE creates an empty local database. Imported data stays on the machine.

## Configuration

Email alerts and AI-assisted messages are optional. Copy `env_example.txt` to `.env` next to `app.py` (or next to `ThirdEYE.exe`) and fill in your own values:

```env
GMAIL_ADDRESS=youraccount@gmail.com
GMAIL_APP_PASSWORD=your-app-password
SENDER_DISPLAY_NAME=ThirdEYE Security Team
SUPPORT_EMAIL=support@example.com
PROJECT_NAME=ThirdEYE
ANTHROPIC_API_KEY=your-api-key
```

Never commit a real `.env` file or breach dataset. Both are excluded by `.gitignore`.

## Project structure

```text
app.py              Desktop launcher and local server startup
main.py             FastAPI backend and import engine
db.py               SQLite schema, hashing, and masking
dashboard.html      Data import and dashboard interface
index.html          Personal check, company watch, password and link tools
url_check.py        Offline URL risk scoring
verification.py     Email ownership verification
ai_agent.py         Optional AI-assisted alert drafting
email_sender.py     Email notification delivery
config.py           Paths and environment configuration
build.bat           Windows executable build
```

## Security notes

- Local-only network binding (`127.0.0.1`).
- Passwords are never stored in plaintext.
- No datasets, databases, or credentials are included in this repository.
- Use ThirdEYE only with data you are authorized to process, and only to protect or notify affected users.

## Team

Graduation project, Faculty of Computers and Information, Tanta University.
Supervisor: Assoc. Prof. Dr. Aida Nasr Abou El-Soud.

Abdelrahman Waleed Hamdy Galal Gabr · Mahmoud Gamal El-Din Mamdouh Bastawisy · Omar Hashem Rezk Shaaban El-Deiry · Mohamed Reda Hassan Ibrahim Hammad · Abdulrahman Alaaaldin Alsayyid · Abdelrahman Emad El-Din Ahmed El-Assy · Ahmed Ashraf Anwar El-Saeed · Mohamed Mahmoud Abdelfattah El-Sayed Abdelhafez · Mohamed Gamal Taher Saad · Mostafa Osama Khalil Khalil AbouGabal
