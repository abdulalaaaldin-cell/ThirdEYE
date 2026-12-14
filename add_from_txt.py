"""
Adds records to the database from TXT files written as "Label: value" blocks,
one account per block, separated by a blank line. Fields may appear in any
order and under common alternative names. Example input::

    Host: android://xxxx@com.banggood.client/
    Login: diones.c1991@gmail.com
    Password:

    Email: sara@yahoo.com
    Pass: mypass
    URL: https://facebook.com

Mapping used when saving:
    Login / Username / Email  -> email   (must be a valid e-mail; block skipped otherwise)
    Password / Pass / Pwd     -> password (stored only as a SHA-256 hash)
    Host / URL / Site / Domain-> leak_source (defaults to "TXT import" if missing)

Usage::

    python add_from_txt.py                 # reads records_input.txt next to the project
    python add_from_txt.py file1.txt dir2  # one or more .txt files and/or folders (recursive)
    python add_from_txt.py all.txt --source MyBreach --year 2024
    python add_from_txt.py all.txt --notify   # ALSO send an alert for each new record

Safe to run more than once: a record already in the database (same email +
same leak source) is skipped and NOT alerted again. Alerts are OFF by default
on purpose, because importing a large list could otherwise e-mail many people;
pass --notify to turn them on (real e-mail still needs Gmail set up in .env).
"""
import argparse
import os
import sys

from config import RECORDS_CSV_PATH, KNOWN_EMAILS_PATH
from db import get_connection, insert_leak, hash_email, mask_email

# Label spellings -> the three fields we store. Same idea as the File Collector.
FIELD_ALIASES = {
    "login": "login", "username": "login", "user name": "login", "user": "login",
    "email": "login", "e-mail": "login", "mail": "login", "account": "login",
    "password": "password", "pass": "password", "pwd": "password", "passwd": "password",
    "host": "host", "url": "host", "uri": "host", "website": "host", "web site": "host",
    "site": "host", "domain": "host", "link": "host", "server": "host",
}
ENCODINGS = ("utf-8-sig", "cp1256", "latin-1")   # latin-1 never fails: last resort
DEFAULT_SOURCE = "TXT import"


def read_text(path):
    for enc in ENCODINGS:
        try:
            with open(path, encoding=enc) as f:
                return f.read()
        except UnicodeDecodeError:
            continue
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def parse_blocks(text):
    """Yields {'login':..., 'password':..., 'host':...} dicts, one per block."""
    record, last = {}, None

    def ready():
        return dict(record) if record else None

    for raw in text.splitlines():
        line = raw.rstrip("\r\n")
        if not line.strip():                       # blank line ends a record
            out = ready()
            record.clear(); last = None
            if out:
                yield out
            continue
        label, sep, value = line.partition(":")
        field = FIELD_ALIASES.get(label.strip().lower()) if sep else None
        if field is None:                          # a wrapped value with no label
            if last:
                record[last] = (record.get(last, "") + line).strip()
            continue
        if field in record:                        # same field again => new record
            out = ready()
            record.clear()
            if out:
                yield out
        record[field] = value.strip()
        last = field
    if record:
        yield ready()


def gather_files(paths):
    files = []
    for p in paths:
        if os.path.isdir(p):
            for dirpath, _dirs, names in os.walk(p):
                files += [os.path.join(dirpath, n) for n in names if n.lower().endswith(".txt")]
        elif os.path.isfile(p):
            files.append(p)
        else:
            print(f"Skipped (not found): {p}")
    return files


def remember_email(email_hash: str, email: str):
    """hash -> original email, in a local file so the scheduled agent can
    send real e-mails later. leaks.db itself only stores the hash."""
    with open(KNOWN_EMAILS_PATH, "a", encoding="utf-8") as f:
        f.write(f"{email_hash},{email}\n")


def main():
    ap = argparse.ArgumentParser(description="Import Login/Password/Host TXT blocks into leaks.db.")
    ap.add_argument("paths", nargs="*", help=".txt files and/or folders (default: records_input.txt)")
    ap.add_argument("--source", help="Use this leak source for every record (overrides Host).")
    ap.add_argument("--year", type=int, help="Leak year for every record.")
    ap.add_argument("--notify", action="store_true", help="Send an alert for each new record (off by default).")
    args = ap.parse_args()

    paths = args.paths or [os.path.splitext(RECORDS_CSV_PATH)[0] + ".txt"]
    files = gather_files(paths)
    if not files:
        print("No .txt files to import.")
        return

    conn = get_connection()
    cur = conn.cursor()
    added, duplicates, errors = 0, 0, 0
    new_records = []

    for path in files:
        print(f"\nReading: {path}")
        for i, block in enumerate(parse_blocks(read_text(path)), 1):
            email = (block.get("login") or "").strip()
            password = (block.get("password") or "").strip()
            leak_source = args.source or (block.get("host") or "").strip() or DEFAULT_SOURCE

            if not email or email.count("@") != 1:
                print(f"  Block {i}: skipped, no valid e-mail.")
                errors += 1
                continue

            if not insert_leak(cur, email, password or None, leak_source, args.year):
                print(f"  Block {i}: already in the database: {email} ({leak_source})")
                duplicates += 1
                continue

            remember_email(hash_email(email), email)
            masked, domain = mask_email(email)
            new_records.append((email, leak_source, args.year, domain))
            added += 1
            print(f"  Added: {email}  ->  {masked}  (source: {leak_source})")

    conn.commit()   # save first, then alert, so an alert is never sent for an unsaved record
    conn.close()

    if args.notify and new_records:
        from instant_notify import notify_new_leak   # imported only when needed (sends e-mail)
        print(f"\nSending alerts for {len(new_records)} new record(s)...")
        for email, leak_source, leak_year, domain in new_records:
            notify_new_leak(email, leak_source, leak_year, domain)
    elif new_records:
        print("\nNo alerts sent (run again with --notify to send them).")

    print(f"\nSummary: {added} added, {duplicates} already existed, {errors} block(s) had no valid e-mail.")


if __name__ == "__main__":
    main()
