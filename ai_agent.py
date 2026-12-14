"""
ThirdEYE notification agent: scans the database for breaches and writes
a professional alert message (via Claude API if a key is available,
otherwise a fallback template), then sends it through Gmail.

Usage:
    python ai_agent.py person ahmed.student@gmail.com
    python ai_agent.py company gmail.com security@company.com
"""
import os
import sys
import hashlib
import requests
import config  # noqa: F401  (loads .env)
from db import get_connection, mark_notified
from email_sender import send_email

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY")
# Model id can be changed from .env without touching the code
ANTHROPIC_MODEL = os.environ.get("ANTHROPIC_MODEL", "claude-sonnet-5-5")


def generate_ai_message(context: str) -> str:
    """
    Uses the Claude API to write a professional alert message based on context.
    If no API key is set, or a call fails, falls back to a template message
    so the agent keeps working even without AI connectivity.
    """
    fallback_message = (
        "Security alert: data associated with your account was found in a known data breach. "
        "We recommend changing your password immediately and enabling two-factor authentication "
        "on your important accounts."
    )

    if not ANTHROPIC_API_KEY:
        print("ANTHROPIC_API_KEY not set, using fallback template instead of AI.")
        return fallback_message

    try:
        response = requests.post(
            "https://api.anthropic.com/v1/messages",
            headers={
                "x-api-key": ANTHROPIC_API_KEY,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json={
                "model": ANTHROPIC_MODEL,
                "max_tokens": 300,
                "messages": [
                    {
                        "role": "user",
                        "content": (
                            "Write a short, professional email message in English notifying "
                            "a person or company that their data appeared in a data breach. "
                            "Keep it concise, serious in tone, and include practical advice "
                            "(change password, enable 2FA). Context:\n\n" + context
                        ),
                    }
                ],
            },
            timeout=15,
        )
        response.raise_for_status()
        data = response.json()
        return data["content"][0]["text"].strip()
    except Exception as e:
        print(f"Claude API call failed: {e}, using fallback template instead.")
        return fallback_message


def notify_person(email: str) -> dict:
    """Checks a person's email, and if found in a breach, sends them an alert."""
    email_hash = hashlib.sha256(email.lower().strip().encode()).hexdigest()

    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT leak_source, leak_year FROM leaks WHERE email_sha256 = ?", (email_hash,))
    rows = cur.fetchall()
    conn.close()

    if not rows:
        return {"notified": False, "reason": "This email does not appear in any breach."}

    leak_list = ", ".join(f"{src} ({yr})" for src, yr in rows)
    context = f"The owner of {email} was found in the following breaches: {leak_list}."
    message = generate_ai_message(context)

    sent = send_email(email, "Alert: your data appeared in a breach", message, cta_text="Change your password now")
    if sent:
        conn = get_connection()
        mark_notified(conn.cursor(), email_hash)
        conn.commit()
        conn.close()
    return {"notified": sent, "message_used": message, "leaks_found": len(rows)}


def notify_company(domain: str, contact_email: str) -> dict:
    """Checks a company domain, and if accounts are exposed, sends a report to the contact."""
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM leaks WHERE domain = ?", (domain.strip().lower(),))
    count = cur.fetchone()[0]
    conn.close()

    if count == 0:
        return {"notified": False, "reason": "No exposed accounts under this domain."}

    context = f"The company domain {domain} has {count} employee account(s) exposed across various data breaches."
    message = generate_ai_message(context)

    sent = send_email(
        contact_email,
        f"Security alert: {count} exposed account(s) under domain {domain}",
        message,
        cta_text="Review company dashboard"
    )
    return {"notified": sent, "message_used": message, "accounts_exposed": count}


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python ai_agent.py person <email>")
        print("   or: python ai_agent.py company <domain> <contact_email>")
        sys.exit(1)

    mode = sys.argv[1]
    if mode == "person":
        result = notify_person(sys.argv[2])
    elif mode == "company":
        if len(sys.argv) < 4:
            print("Usage: python ai_agent.py company <domain> <contact_email>")
            sys.exit(1)
        result = notify_company(sys.argv[2], sys.argv[3])
    else:
        print("First argument must be 'person' or 'company'")
        sys.exit(1)

    print(result)
