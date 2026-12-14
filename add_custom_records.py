"""
Script for adding custom emails (in plaintext) to the database. Just
edit the CUSTOM_RECORDS list below and run the script. Useful for
testing with emails you know, for a live demo.

Safe to run more than once: records already in the database are skipped
and not alerted again. Passwords are stored only as a SHA-256 hash.
"""
from config import KNOWN_EMAILS_PATH
from db import get_connection, insert_leak, hash_email, mask_email
from instant_notify import notify_new_leak

# Add or remove entries from this list freely
CUSTOM_RECORDS = [
    # (full email,                password,         leak source,        year)
    ("ahmed.student@gmail.com", "Ahmed2024!",     "LinkedInLeak2021", 2021),
    ("sara.dev@outlook.com",    "Sara_1234",       "AdobeBreach2019",  2019),
    ("safe.user@yahoo.com",     None,              None,               None),  # won't be inserted - it's "safe"

    # 10 additional demo records (clearly synthetic names and passwords)
    ("test_user1@gmail.com",   "Demo_Pass1!",     "LinkedInLeak2021",  2021),
    ("test_user2@yahoo.com",   "Demo_Pass2!",     "AdobeBreach2019",   2019),
    ("test_user3@yahoo.com",   "Demo_Pass3!",     "CanvaLeak2022",     2022),
    ("test_user4@gmail.com",   "Demo_Pass4!",     "DropboxIncident2020", 2020),
    ("test_user5@outlook.com", "Demo_Pass5!",     "FacebookLeak2021",  2021),
    ("test_user6@gmail.com",   "Demo_Pass6!",     "TwitterAPIExposure",2022),
    ("test_user7@hotmail.com", "Demo_Pass7!",     "MyFitnessPalBreach",2020),
    ("test_user8@gmail.com",   "Demo_Pass8!",     "MGMResortsLeak",    2023),
    ("test_user9@yahoo.com",   "Demo_Pass9!",     "LinkedInLeak2021",  2021),
    ("test_user10@gmail.com",  None,              None,                None),  # safe
]


def remember_email(email_hash: str, email: str):
    with open(KNOWN_EMAILS_PATH, "a", encoding="utf-8") as f:
        f.write(f"{email_hash},{email}\n")


def main():
    conn = get_connection()
    cur = conn.cursor()

    new_records = []
    for email, password, leak_source, leak_year in CUSTOM_RECORDS:
        if leak_source is None:
            print(f"(safe - not added to the database): {email}")
            continue
        if not insert_leak(cur, email, password, leak_source, leak_year):
            print(f"Already in the database, skipped: {email} ({leak_source})")
            continue
        remember_email(hash_email(email), email)
        masked, domain = mask_email(email)
        new_records.append((email, leak_source, leak_year, domain))
        print(f"Added: {email}  ->  {masked}  (breach: {leak_source})")

    conn.commit()   # save first, then alert
    conn.close()

    for email, leak_source, leak_year, domain in new_records:
        notify_new_leak(email, leak_source, leak_year, domain)

    print(f"\nSuccessfully added {len(new_records)} new record(s).")


if __name__ == "__main__":
    main()
