"""
PhantomGuard - OTP delivery by SMS.

There is no SMS equivalent of "just use Gmail": every gateway needs an account,
and in India the bulk routes additionally need DLT registration. So this module
speaks to whichever gateway the user actually has, configured entirely through
environment variables, and falls back to printing the code on the server
console exactly like the mailer does — so phone sign-in works on a laptop with
no gateway at all.

    PG_SMS_PROVIDER    twilio | fast2sms | http      (unset = dev console)

  Twilio — global, free trial credit, but a trial account may only send to
  numbers you have verified in the console.
    PG_TWILIO_SID      ACxxxxxxxx
    PG_TWILIO_TOKEN    auth token
    PG_TWILIO_FROM     +15551234567, or a messaging service SID

  Fast2SMS — India. The OTP route works without DLT template approval.
    PG_FAST2SMS_KEY    api key

  http — any other gateway with a plain HTTP API.
    PG_SMS_URL         https://gw.example/send?to={to}&text={message}
    PG_SMS_METHOD      GET (default) or POST
    PG_SMS_AUTH        value for an Authorization header, optional
    PG_SMS_BODY        POST body template, optional

Placeholders {to}, {code} and {message} are substituted and URL-encoded.
"""
from __future__ import annotations

import base64
import os
import urllib.error
import urllib.parse
import urllib.request

TIMEOUT = 20


def provider() -> str:
    return (os.environ.get("PG_SMS_PROVIDER") or "").strip().lower()


def is_configured() -> bool:
    return not config_summary()["missing"]


def config_summary() -> dict:
    p = provider()
    required = {
        "twilio": ("PG_TWILIO_SID", "PG_TWILIO_TOKEN", "PG_TWILIO_FROM"),
        "fast2sms": ("PG_FAST2SMS_KEY",),
        "http": ("PG_SMS_URL",),
    }
    keys = required.get(p, ())
    missing = ([key for key in keys if not (os.environ.get(key) or "").strip()]
               if p else ["PG_SMS_PROVIDER"])
    if p and not keys:
        missing = ["PG_SMS_PROVIDER (twilio, fast2sms, or http)"]
    return {
        "configured": not missing,
        "missing": missing,
        "provider": p or None,
        "from": os.environ.get("PG_TWILIO_FROM") or None,
        "mode": p if not missing else "dev-console",
    }


def message_for(code: str, ttl_minutes: int) -> str:
    # "Never share" matters more here than anywhere: the product exists because
    # people are talked into reading codes aloud.
    return (f"{code} is your PhantomGuard sign-in code. It expires in "
            f"{ttl_minutes} minutes. PhantomGuard will never phone or message "
            f"you to ask for it.")


def _post(url: str, data: bytes | None, headers: dict[str, str],
          method: str = "POST") -> tuple[int, str]:
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            return r.status, r.read(2000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(2000).decode("utf-8", "replace")


def _twilio(to: str, body: str) -> tuple[bool, str]:
    sid = os.environ["PG_TWILIO_SID"]
    token = os.environ["PG_TWILIO_TOKEN"]
    sender = os.environ["PG_TWILIO_FROM"]
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"
    fields = {"To": to, "Body": body}
    # A messaging service SID goes in a different field from a phone number.
    fields["MessagingServiceSid" if sender.startswith("MG") else "From"] = sender
    auth = base64.b64encode(f"{sid}:{token}".encode()).decode()
    status, text = _post(url, urllib.parse.urlencode(fields).encode(), {
        "Authorization": f"Basic {auth}",
        "Content-Type": "application/x-www-form-urlencoded",
    })
    return (200 <= status < 300), text


def _fast2sms(to: str, code: str) -> tuple[bool, str]:
    # The OTP route takes bare 10-digit Indian numbers.
    national = to[3:] if to.startswith("+91") else to.lstrip("+")
    if len(national) != 10:
        return False, (f"Fast2SMS only sends to Indian 10-digit numbers; "
                       f"got {to}")
    query = urllib.parse.urlencode({
        "route": "otp", "variables_values": code, "numbers": national,
        "flash": "0",
    })
    status, text = _post(f"https://www.fast2sms.com/dev/bulkV2?{query}", None,
                         {"authorization": os.environ["PG_FAST2SMS_KEY"]},
                         method="GET")
    ok = 200 <= status < 300 and '"return":true' in text.replace(" ", "")
    return ok, text


def _generic(to: str, code: str, body: str) -> tuple[bool, str]:
    def fill(template: str) -> str:
        return (template.replace("{to}", urllib.parse.quote(to))
                        .replace("{code}", urllib.parse.quote(code))
                        .replace("{message}", urllib.parse.quote(body)))

    url = fill(os.environ["PG_SMS_URL"])
    method = (os.environ.get("PG_SMS_METHOD") or "GET").strip().upper()
    headers = {}
    if os.environ.get("PG_SMS_AUTH"):
        headers["Authorization"] = os.environ["PG_SMS_AUTH"]
    data = None
    if method == "POST":
        raw = os.environ.get("PG_SMS_BODY") or ""
        data = fill(raw).encode() if raw else b""
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    status, text = _post(url, data, headers, method=method)
    return (200 <= status < 300), text


def send_code(to_phone: str, code: str, ttl_seconds: int = 600) -> dict:
    """Deliver a one-time code by SMS. Returns {'delivered': bool, 'mode': str}."""
    ttl_minutes = max(1, ttl_seconds // 60)
    body = message_for(code, ttl_minutes)

    def console(reason: str) -> None:
        print("\n" + "=" * 58)
        print(f"  PhantomGuard — SIGN-IN CODE BY SMS ({reason})")
        print(f"  to:   {to_phone}")
        print(f"  code: {code}")
        print(f"  valid for {ttl_minutes} minutes")
        print("=" * 58 + "\n", flush=True)

    if not is_configured():
        console("dev mode, no SMS gateway configured")
        return {"delivered": False, "mode": "dev-console",
                "note": "No SMS gateway is configured — the code was printed to "
                        "the server console. Set PG_SMS_PROVIDER to send real "
                        "text messages."}

    p = provider()
    try:
        if p == "twilio":
            ok, detail = _twilio(to_phone, body)
        elif p == "fast2sms":
            ok, detail = _fast2sms(to_phone, code)
        else:
            ok, detail = _generic(to_phone, code, body)
    except Exception as exc:                      # never leak gateway secrets
        ok, detail = False, str(exc)[:200]

    if ok:
        return {"delivered": True, "mode": p}

    print(f"[sms] {p} delivery failed: {detail[:300]}", flush=True)
    console(f"{p} failed, console fallback")
    return {"delivered": False, "mode": f"{p}-failed",
            "note": "Text message delivery failed — the code was printed to "
                    "the server console. Check the gateway settings."}
