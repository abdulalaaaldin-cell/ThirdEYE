"""
Automated script: scans for breached emails that haven't been notified
yet, and sends them an alert. Designed to run on a schedule via Task
Scheduler (daily or hourly) with no manual command needed.

Logs everything it does to auto_notify_log.txt so you can verify it
ran correctly even when you weren't at the machine.
"""
import datetime
import os
import config  # noqa: F401  (loads .env)
from config import LOG_PATH, KNOWN_EMAILS_PATH
from ai_agent import generate_ai_message
from email_sender import send_email
from db import get_connection, mark_notified


def log(message: str):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{timestamp}] {message}"
    print(line)
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def load_known_emails() -> dict:
    """Returns a dict: {hash: email} from known_emails.txt."""
    mapping = {}
    if not os.path.exists(KNOWN_EMAILS_PATH):
        return mapping
    with open(KNOWN_EMAILS_PATH, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or "," not in line:
                continue
            h, email = line.split(",", 1)
            mapping[h] = email
    return mapping


def main():
    conn = get_connection()   # also creates the notified_emails table if needed
    cur = conn.cursor()

    cur.execute("""
        SELECT DISTINCT email_sha256 FROM leaks
        WHERE email_sha256 NOT IN (SELECT email_sha256 FROM notified_emails)
    """)
    new_hashes = [row[0] for row in cur.fetchall()]

    if not new_hashes:
        log("No new emails need notifying. Nothing was sent.")
        conn.close()
        return

    known = load_known_emails()
    sent_count, skipped_count = 0, 0

    for h in new_hashes:
        email = known.get(h)
        if not email:
            # No original email registered for this hash (e.g. part of the
            # initial untracked synthetic dataset), so skip it.
            skipped_count += 1
            continue

        cur.execute("SELECT leak_source, leak_year FROM leaks WHERE email_sha256 = ?", (h,))
        rows = cur.fetchall()
        leak_list = ", ".join(f"{src} ({yr})" for src, yr in rows)
        context = f"The owner of {email} was found in the following breaches: {leak_list}."
        message = generate_ai_message(context)

        sent = send_email(email, "Alert: your data appeared in a breach", message)
        if sent:
            mark_notified(cur, h)
            conn.commit()
            sent_count += 1
            log(f"Alert sent to {email}")
        else:
            log(f"Failed to send alert to {email} (likely a Gmail configuration issue)")

    conn.close()
    log(f"Summary: {sent_count} message(s) sent, {skipped_count} email(s) skipped (no original email registered).")


if __name__ == "__main__":
    main()
