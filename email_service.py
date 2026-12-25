"""Transactional email delivery for DishFinder account emails."""

from hashlib import sha256
from html import escape
import os
from urllib.parse import quote

import httpx


RESEND_EMAILS_URL = "https://api.resend.com/emails"


class EmailConfigurationError(RuntimeError):
    """Raised when required email configuration is missing or invalid."""


class EmailDeliveryError(RuntimeError):
    """Raised when the transactional email provider rejects a request."""


def _verification_url(verification_token: str) -> str:
    base_url = os.environ.get("FRONTEND_URL", "").strip().rstrip("/")
    if not base_url.startswith(("https://", "http://")):
        raise EmailConfigurationError(
            "FRONTEND_URL must be the public http(s) origin that serves the API"
        )
    return f"{base_url}/api/auth/verify-email?token={quote(verification_token, safe='')}"


def send_verification_email(email: str, verification_token: str) -> None:
    """Send a mobile-friendly verification email through Resend's HTTPS API."""
    app_name = os.environ.get("APP_NAME", "DishFinder").strip() or "DishFinder"
    expiry_minutes = os.environ.get("EMAIL_VERIFICATION_EXPIRE_MINUTES", "60").strip()

    verification_url = _verification_url(verification_token)
    safe_app_name = escape(app_name)
    safe_url = escape(verification_url, quote=True)

    text_content = (
        f"Welcome to {app_name}!\n\n"
        f"Verify your email address within {expiry_minutes} minutes:\n{verification_url}\n\n"
        "If you did not create this account, you can ignore this email."
    )
    html_content = f"""\
<!doctype html>
<html lang="en">
  <body style="margin:0;background:#f3f4f6;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#303743;">
    <div style="display:none;max-height:0;overflow:hidden;">Verify your email to finish creating your {safe_app_name} account.</div>
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#f3f4f6;padding:28px 12px;">
      <tr><td align="center">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;background:#ffffff;border-radius:16px;overflow:hidden;">
          <tr><td style="background:#303743;padding:24px;text-align:center;color:#D6C5AB;font-size:26px;font-weight:700;">{safe_app_name}</td></tr>
          <tr><td style="padding:32px 28px;">
            <h1 style="margin:0 0 16px;font-size:24px;line-height:1.3;">Verify your email</h1>
            <p style="margin:0 0 24px;font-size:16px;line-height:1.6;color:#555d68;">Welcome to {safe_app_name}. Please confirm your email address to finish creating your account.</p>
            <p style="margin:0 0 24px;text-align:center;">
              <a href="{safe_url}" style="display:inline-block;background:#D6C5AB;color:#303743;text-decoration:none;font-size:16px;font-weight:700;padding:14px 24px;border-radius:10px;">Verify Email</a>
            </p>
            <p style="margin:0 0 18px;font-size:14px;line-height:1.6;color:#6b7280;">This verification link expires in {escape(expiry_minutes)} minutes. If you did not create this account, no action is needed.</p>
            <p style="margin:0;font-size:13px;line-height:1.6;color:#6b7280;word-break:break-all;">If the button does not work, open this link:<br><a href="{safe_url}" style="color:#5f503d;">Verification Link</a></p>
          </td></tr>
        </table>
      </td></tr>
    </table>
  </body>
</html>
"""

    _send(email, f"Verify your {app_name} email", text_content, html_content,
          f"email-verification-{sha256(verification_token.encode()).hexdigest()}")


def send_password_reset_email(email: str, code: str, request_id: str) -> None:
    message = (f"Your DishFinder password reset code is {code}. It expires in 10 minutes. "
               "If you did not request a password reset, you can ignore this email.")
    html = f"""<!doctype html>
<html lang="en"><body style="margin:0;background:#f5f3ef;color:#303743;font-family:Arial,sans-serif">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0"><tr><td align="center" style="padding:28px 12px">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;background:#ffffff;border-radius:16px">
    <tr><td style="padding:20px 28px;background:#303743;color:#e6d5bb;border-radius:16px 16px 0 0;font-size:23px;font-weight:bold">DishFinder</td></tr>
    <tr><td style="padding:28px">
      <h1 style="margin:0 0 12px;font-size:25px">Reset your password</h1>
      <p style="margin:0 0 20px;font-size:16px;line-height:1.5">Enter this code in the DishFinder app to choose a new password.</p>
      <div style="padding:20px 8px;text-align:center;background:#f5f1ea;border-radius:10px">
        <p style="margin:0 0 8px;color:#514a42;font-size:14px">Your reset code</p>
        <strong style="font-family:monospace;font-size:34px;letter-spacing:5px">{escape(code)}</strong>
      </div>
      <p style="margin:16px 0 24px;text-align:center;font-size:14px">This code expires in <strong>10 minutes</strong>.</p>
      <p style="border-top:1px solid #e8e5df;padding-top:18px;margin:0;color:#535965;font-size:14px;line-height:1.5">If you didn’t request a password reset, you can ignore this email. Keep this code private.</p>
    </td></tr>
  </table>
</td></tr></table></body></html>"""
    _send(email, "Reset your DishFinder password", message, html,
          f"password-reset-{request_id}")


def _send(email: str, subject: str, text: str, html: str, idempotency_key: str) -> None:
    api_key = os.environ.get("RESEND_API_KEY", "").strip()
    sender = os.environ.get("EMAIL_FROM", "").strip()
    if not api_key or not sender:
        raise EmailConfigurationError("RESEND_API_KEY and EMAIL_FROM must be configured")
    try:
        response = httpx.post(
            RESEND_EMAILS_URL,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Idempotency-Key": idempotency_key,
                "User-Agent": "dishfinder-api/1.0",
            },
            json={
                "from": sender,
                "to": [email],
                "subject": subject,
                "text": text,
                "html": html,
            },
            timeout=20,
        )
        response.raise_for_status()
    except httpx.HTTPError as exc:
        # Do not expose provider responses: they may contain account or recipient details.
        raise EmailDeliveryError("Resend could not deliver the email") from exc
