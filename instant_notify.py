"""
Instant notification module: called from the data-ingestion scripts
(add_from_csv.py / add_custom_records.py) right after a NEW breach record
is saved, sending an alert immediately without waiting for a schedule.

If the email's domain is registered in domain_contacts.csv, a second
alert is sent to the company's contact as well.

A successful alert is recorded in the notified_emails table, so the
scheduled auto_notify.py won't send the same person a second alert.
"""
import os
import csv
import config  # noqa: F401  (loads .env)
from config import DOMAIN_CONTACTS_PATH
from ai_agent import generate_ai_message
from email_sender import send_email
from db import get_connection, hash_email, mark_notified


def load_domain_contacts() -> dict:
    """Returns a dict: {domain: contact_email} from domain_contacts.csv."""
    contacts = {}
    if not os.path.exists(DOMAIN_CONTACTS_PATH):
        return contacts
    with open(DOMAIN_CONTACTS_PATH, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            d = (row.get("domain") or "").strip().lower()
            c = (row.get("contact_email") or "").strip()
            if d and c:
                contacts[d] = c
    return contacts


def notify_new_leak(email: str, leak_source: str, leak_year, domain: str):
    """
    Call only AFTER the new record has been committed to the database.
    Sends an alert to the email owner, and another to the company contact
    if the domain is registered in domain_contacts.csv.
    """
    # 1) Notify the person
    context_person = f"The owner of {email} was found in a new breach: {leak_source} ({leak_year})."
    person_message = generate_ai_message(context_person)
    person_sent = send_email(
        email,
        f"Urgent security alert about your account ({leak_source})",
        person_message,
        cta_text="Change your password now",
        cta_note="We also recommend enabling two-factor authentication on your important accounts."
    )
    print(f"[instant alert - person] {email} -> {'sent' if person_sent else 'failed'}")

    if person_sent:
        conn = get_connection()
        mark_notified(conn.cursor(), hash_email(email))
        conn.commit()
        conn.close()

    # 2) Notify the company if the domain is registered
    contacts = load_domain_contacts()
    contact_email = contacts.get(domain.lower()) if domain else None

    company_sent = None
    if contact_email:
        context_company = (
            f"An employee account under domain {domain} was found in a new breach: {leak_source} ({leak_year})."
        )
        company_message = generate_ai_message(context_company)
        company_sent = send_email(
            contact_email,
            f"Security alert: employee account exposed under domain {domain}",
            company_message,
            cta_text="Review company dashboard",
            cta_note="We recommend notifying the affected employee and enforcing a password reset."
        )
        print(f"[instant alert - company] {domain} -> {contact_email} -> {'sent' if company_sent else 'failed'}")

    return {"person_notified": person_sent, "company_notified": company_sent}
