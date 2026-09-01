"""Transactional email for account verification.

Sends the registration verification code via Resend (https://resend.com).
If RESEND_API_KEY is not configured, falls back to logging the code so the
whole verification flow is testable in development without a provider.

Env:
    RESEND_API_KEY   Resend API key. When unset, dev mode (log the code).
    EMAIL_FROM       Sender, e.g. "ConvoSatya <noreply@convosatya.com>".
                     For real delivery the domain must be verified in Resend.
                     During testing you may use "onboarding@resend.dev"
                     (Resend only delivers that sender to your own account email).
    EMAIL_VERIFICATION_TTL_MIN  Shown in the email copy (default 10).
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict

import requests

logger = logging.getLogger("convosatya.email")

RESEND_API_URL = "https://api.resend.com/emails"


def _from_address() -> str:
    return (os.getenv("EMAIL_FROM") or "ConvoSatya <onboarding@resend.dev>").strip()


def _ttl_minutes() -> int:
    try:
        return int(os.getenv("EMAIL_VERIFICATION_TTL_MIN") or "10")
    except ValueError:
        return 10


def _build_html(code: str, ttl: int) -> str:
    return f"""\
<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:480px;margin:0 auto;padding:32px 24px;color:#0f172a">
  <h1 style="font-size:20px;margin:0 0 8px">Confirm your email</h1>
  <p style="font-size:14px;line-height:22px;color:#475569;margin:0 0 24px">
    Use the code below to finish creating your ConvoSatya account.
  </p>
  <div style="font-size:34px;font-weight:700;letter-spacing:10px;text-align:center;
              background:#f1f5f9;border-radius:12px;padding:18px 0;margin:0 0 24px">
    {code}
  </div>
  <p style="font-size:13px;line-height:20px;color:#64748b;margin:0">
    This code expires in {ttl} minutes. If you didn't request it, you can ignore this email.
  </p>
</div>"""


def _build_text(code: str, ttl: int) -> str:
    return (
        f"Your ConvoSatya verification code is: {code}\n\n"
        f"It expires in {ttl} minutes. If you didn't request it, ignore this email."
    )


def send_verification_email(to_email: str, code: str) -> Dict[str, Any]:
    """Send the verification code. Returns {ok, dev_mode?}.

    Raises RuntimeError if a real send is attempted and the provider fails."""
    to_email = (to_email or "").strip()
    ttl = _ttl_minutes()
    api_key = os.getenv("RESEND_API_KEY", "").strip()

    if not api_key:
        # Dev mode: no provider configured. Log the code so the flow is testable.
        logger.warning(
            "[email dev-mode] RESEND_API_KEY unset. Verification code for %s: %s",
            to_email,
            code,
        )
        return {"ok": True, "dev_mode": True}

    try:
        resp = requests.post(
            RESEND_API_URL,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "from": _from_address(),
                "to": [to_email],
                "subject": "Your ConvoSatya verification code",
                "html": _build_html(code, ttl),
                "text": _build_text(code, ttl),
            },
            timeout=20,
        )
    except Exception as e:  # network failure
        raise RuntimeError(f"email send failed: {type(e).__name__}: {e}")

    if resp.status_code >= 400:
        raise RuntimeError(
            f"email provider returned {resp.status_code}: {resp.text[:300]}"
        )

    return {"ok": True, "dev_mode": False}


def _password_reset_ttl_minutes() -> int:
    try:
        return int(os.getenv("PASSWORD_RESET_TTL_MIN") or "10")
    except ValueError:
        return 10


def _build_password_reset_html(code: str, ttl: int) -> str:
    return f"""\
<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;
            max-width:480px;margin:0 auto;padding:32px 24px;color:#0f172a">
  <h1 style="font-size:20px;margin:0 0 8px">Reset your password</h1>

  <p style="font-size:14px;line-height:22px;color:#475569;margin:0 0 24px">
    Use the code below to reset your ConvoSatya password.
  </p>

  <div style="font-size:34px;font-weight:700;letter-spacing:10px;
              text-align:center;background:#f1f5f9;border-radius:12px;
              padding:18px 0;margin:0 0 24px">
    {code}
  </div>

  <p style="font-size:13px;line-height:20px;color:#64748b;margin:0">
    This code expires in {ttl} minutes. If you did not request a password
    reset, you can ignore this email.
  </p>
</div>"""


def _build_password_reset_text(code: str, ttl: int) -> str:
    return (
        f"Your ConvoSatya password reset code is: {code}\n\n"
        f"It expires in {ttl} minutes. "
        "If you did not request a password reset, ignore this email."
    )


def send_password_reset_email(
    to_email: str,
    code: str,
) -> Dict[str, Any]:
    to_email = (to_email or "").strip()
    ttl = _password_reset_ttl_minutes()
    api_key = os.getenv("RESEND_API_KEY", "").strip()

    if not api_key:
        logger.warning(
            "[email dev-mode] RESEND_API_KEY unset. " "Password reset code for %s: %s",
            to_email,
            code,
        )
        return {
            "ok": True,
            "dev_mode": True,
        }

    try:
        response = requests.post(
            RESEND_API_URL,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json={
                "from": _from_address(),
                "to": [to_email],
                "subject": "Reset your ConvoSatya password",
                "html": _build_password_reset_html(code, ttl),
                "text": _build_password_reset_text(code, ttl),
            },
            timeout=20,
        )
    except Exception as exc:
        raise RuntimeError(f"email send failed: {type(exc).__name__}: {exc}") from exc

    if response.status_code >= 400:
        raise RuntimeError(
            "email provider returned " f"{response.status_code}: {response.text[:300]}"
        )

    return {
        "ok": True,
        "dev_mode": False,
    }
