"""
Adds records to the database from a CSV file instead of editing Python
code manually. Open records_input.csv with Excel or Notepad, add a row
per email, save, then run this script.

Required file format (4 columns in this order):
email,password,leak_source,leak_year

To mark an email as "safe" (not breached), leave password, leak_source
and leak_year empty, but keep the commas. Example:
safe.user@yahoo.com,,,

Safe to run more than once: a record that is already in the database
(same email + same leak source) is skipped and NOT alerted again.
Passwords are stored only as a SHA-256 hash.
"""
import csv
from config import RECORDS_CSV_PATH, KNOWN_EMAILS_PATH
from db import get_connection, insert_leak, hash_email, mask_email
from instant_notify import notify_new_leak


def remember_email(email_hash: str, email: str):
    """
    Records (hash -> original email) in a separate local file so the
    scheduled agent (auto_notify.py) can send real emails. The main
    leaks.db database only stores the hash.
    """
    with open(KNOWN_EMAILS_PATH, "a", encoding="utf-8") as f:
        f.write(f"{email_hash},{email}\n")


def main():
    conn = get_connection()
    cur = conn.cursor()

    added, duplicates, skipped_safe, errors = 0, 0, 0, 0
    new_records = []

    with open(RECORDS_CSV_PATH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row_num, row in enumerate(reader, start=2):  # row 2 because row 1 is headers
            email = (row.get("email") or "").strip()
            password = (row.get("password") or "").strip()
            leak_source = (row.get("leak_source") or "").strip()
            leak_year_raw = (row.get("leak_year") or "").strip()

            if not email or email.count("@") != 1:
                print(f"Row {row_num}: skipped, invalid or empty email.")
                errors += 1
                continue

            if not leak_source:
                print(f"Row {row_num} (safe - not added to the database): {email}")
                skipped_safe += 1
                continue

            try:
                leak_year = int(leak_year_raw) if leak_year_raw else None
            except ValueError:
                print(f"Row {row_num}: invalid leak year ({leak_year_raw}), using None.")
                leak_year = None

            if not insert_leak(cur, email, password or None, leak_source, leak_year):
                print(f"Row {row_num}: already in the database, skipped: {email} ({leak_source})")
                duplicates += 1
                continue

            remember_email(hash_email(email), email)
            masked, domain = mask_email(email)
            new_records.append((email, leak_source, leak_year, domain))
            added += 1
            print(f"Added: {email}  ->  {masked}  (breach: {leak_source})")

    conn.commit()   # save first, then alert, so an alert is never sent for an unsaved record
    conn.close()

    for email, leak_source, leak_year, domain in new_records:
        notify_new_leak(email, leak_source, leak_year, domain)

    print(f"\nSummary: {added} added, {duplicates} already existed, "
          f"{skipped_safe} safe email(s), {errors} row(s) had issues.")


if __name__ == "__main__":
    main()
