"""
Email ownership verification.

Security rules:
- Codes come from `secrets` (cryptographically secure), not `random`.
- A code is valid for 5 minutes and can be used once.
- Only MAX_ATTEMPTS wrong tries are allowed; after that the code is burned
  and a new one must be requested (stops brute-forcing the 6 digits).
- A new code can't be requested for the same email more often than
  RESEND_COOLDOWN_SECONDS (stops spamming someone's inbox).

The store is in memory, so codes are lost when the server restarts.
"""
import hmac
import secrets
import time

CODE_EXPIRY_SECONDS = 300      # 5 minutes
MAX_ATTEMPTS = 5
RESEND_COOLDOWN_SECONDS = 30

# {email: {"code": "123456", "expires_at": ts, "attempts": 0, "created_at": ts}}
verification_store = {}


def _clean(email: str) -> str:
    return email.lower().strip()


def seconds_until_resend(email: str) -> int:
    """0 if a new code may be sent now, otherwise seconds left to wait."""
    record = verification_store.get(_clean(email))
    if not record:
        return 0
    left = RESEND_COOLDOWN_SECONDS - (time.time() - record["created_at"])
    return max(0, int(left + 0.999))


def generate_code(email: str) -> str:
    code = f"{secrets.randbelow(1_000_000):06d}"
    now = time.time()
    verification_store[_clean(email)] = {
        "code": code,
        "expires_at": now + CODE_EXPIRY_SECONDS,
        "attempts": 0,
        "created_at": now,
    }
    return code


def verify_code(email: str, submitted_code: str) -> bool:
    email_clean = _clean(email)
    record = verification_store.get(email_clean)
    if not record:
        return False
    if time.time() > record["expires_at"]:
        del verification_store[email_clean]
        return False

    if not hmac.compare_digest(record["code"], (submitted_code or "").strip()):
        record["attempts"] += 1
        if record["attempts"] >= MAX_ATTEMPTS:
            del verification_store[email_clean]   # burned: must request a new code
        return False

    del verification_store[email_clean]           # one-time use
    return True
