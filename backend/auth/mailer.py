"""
PhantomGuard - OTP email delivery.

Configured entirely through environment variables so no credentials live in the
repository:

    PG_SMTP_HOST      smtp.gmail.com
    PG_SMTP_PORT      587            (587 = STARTTLS, 465 = implicit TLS)
    PG_SMTP_USER      you@gmail.com
    PG_SMTP_PASS      an app-specific password, never your account password
    PG_SMTP_FROM      "PhantomGuard <you@gmail.com>"   (defaults to PG_SMTP_USER)
    PG_SMTP_TLS       1 to force STARTTLS (default when port is 587)

When SMTP is not configured, delivery is reported as unavailable. A code is
printed only for explicit local development with PG_DEV_SHOW_CODE=1; hosted
deployments never log or echo an email code.
"""
from __future__ import annotations

import os
import smtplib
import ssl
from email.message import EmailMessage

from .service import dev_code_echo_enabled


def is_configured() -> bool:
    return not config_summary()["missing"]


def config_summary() -> dict:
    required = ("PG_SMTP_HOST", "PG_SMTP_USER", "PG_SMTP_PASS")
    missing = [key for key in required if not (os.environ.get(key) or "").strip()]
    try:
        port = int(os.environ.get("PG_SMTP_PORT", "587"))
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        port = None
        missing.append("PG_SMTP_PORT (must be between 1 and 65535)")
    return {
        "configured": not missing,
        "missing": missing,
        "host": (os.environ.get("PG_SMTP_HOST") or "").strip() or None,
        "port": port,
        "from": (os.environ.get("PG_SMTP_FROM") or
                 os.environ.get("PG_SMTP_USER") or "").strip() or None,
        "mode": "smtp" if not missing else "dev-console",
    }


def _body(code: str, ttl_minutes: int) -> tuple[str, str]:
    text = f"""Your PhantomGuard sign-in code is:

    {code}

It expires in {ttl_minutes} minutes and can only be used once.

If you did not try to sign in, you can ignore this email — nobody can access
your account without this code. PhantomGuard will never ask you for this code
by phone, chat or reply.
"""
    html = f"""<!doctype html><html><body style="margin:0;padding:0;background:#05070f;
  font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif">
  <div style="max-width:480px;margin:40px auto;background:#0c1222;border:1px solid #1e2a4a;
    border-radius:18px;padding:36px;color:#e8eeff">
    <div style="font-size:13px;letter-spacing:.14em;color:#31e6ff;font-weight:700">
      PHANTOMGUARD</div>
    <h1 style="font-size:22px;margin:14px 0 8px;font-weight:700">Your sign-in code</h1>
    <p style="color:#93a1c4;font-size:14px;line-height:1.6;margin:0 0 26px">
      Enter this code to sign in. It expires in {ttl_minutes} minutes and works once.</p>
    <div style="font-family:ui-monospace,Menlo,Consolas,monospace;font-size:38px;
      font-weight:800;letter-spacing:.24em;text-align:center;padding:22px;
      background:#070b16;border:1px solid #1e2a4a;border-radius:14px;color:#31e6ff">
      {code}</div>
    <p style="color:#5f6d90;font-size:12px;line-height:1.65;margin:26px 0 0">
      If you did not try to sign in, ignore this email — nobody can reach your account
      without this code. PhantomGuard will never ask you for it by phone, chat or reply.</p>
  </div></body></html>"""
    return text, html


def send_mail(to_email: str, subject: str, text: str,
              html: str | None = None) -> dict:
    """Deliver one message over the configured SMTP relay.

    The single place that talks to SMTP, so sign-in codes and scam alerts
    cannot drift apart in how they connect or how they fail.
    """
    if not is_configured():
        return {"delivered": False, "mode": "dev-console",
                "note": "SMTP is not configured."}

    host = os.environ["PG_SMTP_HOST"]
    port = int(os.environ.get("PG_SMTP_PORT", "587"))
    user = os.environ["PG_SMTP_USER"]
    password = os.environ["PG_SMTP_PASS"]
    sender = os.environ.get("PG_SMTP_FROM") or user

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = to_email
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")

    ctx = ssl.create_default_context()
    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, context=ctx, timeout=25) as s:
                s.login(user, password)
                s.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=25) as s:
                s.ehlo()
                if os.environ.get("PG_SMTP_TLS", "1") != "0":
                    s.starttls(context=ctx)
                    s.ehlo()
                s.login(user, password)
                s.send_message(msg)
        return {"delivered": True, "mode": "smtp"}
    except Exception as exc:
        # Never leak SMTP credentials or internals to the browser.
        print(f"[mailer] SMTP delivery failed: {exc}", flush=True)
        return {"delivered": False, "mode": "smtp-failed", "error": str(exc)[:200],
                "note": "Email delivery failed. Check the PG_SMTP_* settings."}


def send_code(to_email: str, code: str, ttl_seconds: int = 600) -> dict:
    """Deliver a one-time code. Returns {'delivered': bool, 'mode': str, ...}."""
    ttl_minutes = max(1, ttl_seconds // 60)
    show_code = dev_code_echo_enabled()

    def console(reason: str) -> None:
        if show_code:
            print("\n" + "=" * 58)
            print(f"  PhantomGuard — SIGN-IN CODE ({reason})")
            print(f"  to:   {to_email}")
            print(f"  code: {code}")
            print(f"  valid for {ttl_minutes} minutes")
            print("=" * 58 + "\n", flush=True)
        else:
            print(f"[mailer] {reason}; code and recipient were not logged",
                  flush=True)

    if not is_configured():
        if show_code:
            console("dev mode, SMTP not configured")
        return {"delivered": False, "mode": "dev-console",
                "note": ("SMTP is not configured — the code is shown only in "
                         "local development. Set PG_SMTP_* to send real email."
                         if show_code else
                         "SMTP is not configured, and the code was not logged. "
                         "Set PG_SMTP_HOST, PG_SMTP_USER, and PG_SMTP_PASS to "
                         "send real email.")}

    text, html = _body(code, ttl_minutes)
    result = send_mail(to_email, f"{code} is your PhantomGuard sign-in code",
                       text, html)
    if result["delivered"]:
        return result

    console("SMTP delivery failed")
    return {"delivered": False, "mode": "smtp-failed",
            "error": result.get("error"),
            "note": ("Email delivery failed — the code is shown only in local "
                     "development. Check the PG_SMTP_* settings."
                     if show_code else
                     "Email delivery failed, and the code was not logged. "
                     "Check the Gmail app password, SMTP settings, and provider "
                     "delivery limits.")}
