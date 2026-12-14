"""
Gmail SMTP email sender.
Credentials are read from environment variables, never hardcoded,
so pushing this code to GitHub never leaks your Gmail password.

Note: the sender's actual Gmail address will always be technically
visible in the email header (that's inherent to SMTP, no legitimate
way around it). What we control is the "Display Name" shown to the
recipient as the first thing they see instead of the raw address.
"""
import smtplib
import os
import html
import config  # noqa: F401  (loads .env before the settings below are read)
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.utils import formataddr, formatdate, make_msgid
from email.header import Header

GMAIL_ADDRESS = os.environ.get("GMAIL_ADDRESS")
GMAIL_APP_PASSWORD = os.environ.get("GMAIL_APP_PASSWORD")
SENDER_DISPLAY_NAME = os.environ.get("SENDER_DISPLAY_NAME", "ThirdEYE Security Team")
SUPPORT_EMAIL = os.environ.get("SUPPORT_EMAIL", GMAIL_ADDRESS or "support@example.com")
PROJECT_NAME = os.environ.get("PROJECT_NAME", "ThirdEYE")


def _build_from_header() -> str:
    """Builds a professional From header with a display name instead of the raw address."""
    return formataddr((str(Header(SENDER_DISPLAY_NAME, "utf-8")), GMAIL_ADDRESS))


def _html_wrapper(title: str, body_html: str, cta_text: str = None, cta_note: str = None) -> str:
    """Full professional HTML template: logo, title, body, optional CTA button, signature, footer."""
    cta_html = ""
    if cta_text:
        cta_html = f"""
        <div style="text-align:center; margin:22px 0;">
          <span style="display:inline-block; background-color:#4cfa2f; color:#03140a;
                       padding:12px 28px; border-radius:7px; font-weight:bold; font-size:14px;">
            {cta_text}
          </span>
        </div>
        {f'<p style="color:#6b7280; font-size:12px; text-align:center;">{cta_note}</p>' if cta_note else ''}
        """

    return f"""
    <html dir="ltr" lang="en">
    <body style="margin:0; padding:0; background-color:#0b0a14; font-family: Georgia, Arial, sans-serif;">
      <div style="max-width:480px; margin:30px auto; background-color:#15132a; border:1px solid #2a2748; border-radius:10px; overflow:hidden;">

        <div style="background-color:#4cfa2f; padding:20px 24px;">
          <span style="color:#03140a; font-size:19px; font-weight:bold; letter-spacing:0.5px;">Third<b>EYE</b></span>
        </div>

        <div style="padding:26px 24px;">
          <h2 style="margin-top:0; margin-bottom:14px; font-size:18px; color:#edeaf6;">{title}</h2>
          <div style="font-size:14px; line-height:1.9; color:#c7c4de;">
            {body_html}
          </div>
          {cta_html}
        </div>

        <div style="padding:18px 24px; border-top:1px solid #2a2748;">
          <p style="font-size:12px; color:#8d89a8; margin:0 0 6px;">
            — The {PROJECT_NAME} Team
          </p>
          <p style="font-size:11px; color:#5b5775; margin:0;">
            Questions? Reach us at
            <a href="mailto:{SUPPORT_EMAIL}" style="color:#4cfa2f; text-decoration:none;">{SUPPORT_EMAIL}</a>
          </p>
        </div>

        <div style="padding:12px 24px; background-color:#0b0a14; text-align:center;">
          <p style="font-size:10px; color:#4b5563; margin:0; line-height:1.6;">
            Automated message from {PROJECT_NAME} — graduation project demo.<br>
            Didn't expect this email? You can safely ignore it.
          </p>
        </div>

      </div>
    </body>
    </html>
    """


def send_verification_email(to_email: str, code: str) -> bool:
    """Sends the verification code with the professional template."""
    if not GMAIL_ADDRESS or not GMAIL_APP_PASSWORD:
        print("GMAIL_ADDRESS or GMAIL_APP_PASSWORD not set in environment variables.")
        return False

    msg = MIMEMultipart("alternative")
    msg["From"] = _build_from_header()
    msg["To"] = to_email
    msg["Subject"] = Header(f"Your verification code - {PROJECT_NAME}", "utf-8")
    _add_trust_headers(msg)

    plain_body = f"Your verification code is: {code}\nValid for 5 minutes only."
    html_body = _html_wrapper(
        "Verify your email address",
        f"""
        <p>Enter the code below on the website to complete verification:</p>
        <div style="background-color:#0b0a14; border:1px solid #4cfa2f; border-radius:8px;
                    padding:18px; text-align:center; font-size:30px; letter-spacing:8px;
                    color:#4cfa2f; font-weight:bold; margin:18px 0;">
          {code}
        </div>
        <p style="color:#8d89a8; font-size:12px;">Valid for 5 minutes only. If you didn't request this, you can safely ignore this email.</p>
        """
    )

    msg.attach(MIMEText(plain_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    try:
        with smtplib.SMTP("smtp.gmail.com", 587) as server:
            server.starttls()
            server.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)
            server.sendmail(GMAIL_ADDRESS, to_email, msg.as_string())
        return True
    except Exception as e:
        print(f"Failed to send email: {e}")
        return False


def _add_trust_headers(msg):
    """Headers that real mail clients send and spam filters expect to see."""
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=(GMAIL_ADDRESS or "thirdeye.local").split("@")[-1])
    msg["Reply-To"] = SUPPORT_EMAIL
    msg["List-Unsubscribe"] = f"<mailto:{SUPPORT_EMAIL}?subject=unsubscribe>"
    msg["Auto-Submitted"] = "auto-generated"


def _deliver(msg, to_email: str) -> bool:
    try:
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
            server.starttls()
            server.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)
            server.sendmail(GMAIL_ADDRESS, to_email, msg.as_string())
        return True
    except Exception as e:
        print(f"Failed to send email: {e}")
        return False


def gmail_configured() -> bool:
    return bool(GMAIL_ADDRESS and GMAIL_APP_PASSWORD)


def send_breach_alert(to_email: str, account_email: str, breaches) -> bool:
    """
    The alert sent from the dashboard buttons. Written calmly and personally on purpose:
    "URGENT", "act now" and button-like links are what phishing looks like, so spam
    filters punish them. No links at all, so it can't be mistaken for a phishing mail.
    breaches: list of (source, year).
    """
    if not gmail_configured():
        return False
    lines = [f"- {src}" + (f" ({yr})" if yr else "") for src, yr in breaches] or ["- a known data breach"]
    plain = (
        f"Hello,\n\n"
        f"This is a notice from {PROJECT_NAME} about the address {account_email}.\n"
        f"It appears in the following data breach records:\n\n" + "\n".join(lines) + "\n\n"
        "What we suggest:\n"
        "1. Change the password of this account, and of any other account where you used the same password.\n"
        "2. Turn on two-step verification where it is offered.\n"
        "3. Be careful with emails that ask for your password; we will never ask for it.\n\n"
        f"If you have questions, simply reply to this email.\n\n"
        f"The {PROJECT_NAME} team\n"
        f"(You received this because the address appeared in data checked by {PROJECT_NAME}. "
        f"Reply with \"unsubscribe\" and we will not contact you again.)"
    )
    items = "".join(f"<li>{html.escape(l[2:])}</li>" for l in lines)
    body_html = (
        f"<p>Hello,</p><p>This is a notice from {html.escape(PROJECT_NAME)} about the address "
        f"<b>{html.escape(account_email)}</b>. It appears in the following data breach records:</p>"
        f"<ul>{items}</ul><p><b>What we suggest:</b></p><ol>"
        "<li>Change the password of this account, and of any other account where you used the same password.</li>"
        "<li>Turn on two-step verification where it is offered.</li>"
        "<li>Be careful with emails that ask for your password; we will never ask for it.</li></ol>"
        "<p>If you have questions, simply reply to this email.</p>"
    )
    msg = MIMEMultipart("alternative")
    msg["From"] = _build_from_header()
    msg["To"] = to_email
    msg["Subject"] = Header(f"Security notice for {account_email}", "utf-8")
    _add_trust_headers(msg)
    msg.attach(MIMEText(plain, "plain", "utf-8"))
    msg.attach(MIMEText(_html_wrapper("Security notice", body_html), "html", "utf-8"))
    return _deliver(msg, to_email)


def send_email(to_email: str, subject: str, body: str, cta_text: str = None, cta_note: str = None) -> bool:
    """General-purpose alert email sender, same professional template."""
    if not GMAIL_ADDRESS or not GMAIL_APP_PASSWORD:
        print("GMAIL_ADDRESS or GMAIL_APP_PASSWORD not set in environment variables.")
        return False

    msg = MIMEMultipart("alternative")
    msg["From"] = _build_from_header()
    msg["To"] = to_email
    msg["Subject"] = Header(subject, "utf-8")
    _add_trust_headers(msg)

    # Escape the text (it may come from an AI model or from ingested data) so it
    # can never inject HTML into the email; keep line breaks readable.
    safe_body = html.escape(body).replace("\n", "<br>")
    html_body = _html_wrapper(html.escape(subject), f"<p>{safe_body}</p>",
                              cta_text=html.escape(cta_text) if cta_text else None,
                              cta_note=html.escape(cta_note) if cta_note else None)

    msg.attach(MIMEText(body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))

    try:
        with smtplib.SMTP("smtp.gmail.com", 587) as server:
            server.starttls()
            server.login(GMAIL_ADDRESS, GMAIL_APP_PASSWORD)
            server.sendmail(GMAIL_ADDRESS, to_email, msg.as_string())
        return True
    except Exception as e:
        print(f"Failed to send email: {e}")
        return False
