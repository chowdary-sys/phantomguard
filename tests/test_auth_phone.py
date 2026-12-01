#!/usr/bin/env python3
"""
PhantomGuard - checks for two-channel sign-in.

The property that matters is that one phone equals one account. If the same
handset can be written four ways and three of them make new accounts, people
lose their own history and the rate limits stop meaning anything. These checks
pin that down, plus the things that quietly break an auth path: channel
detection, masking in logs, and the shared code-consuming routine.

Runs against a throwaway database, so it never touches storage/phantomguard.db.

    python tests/test_auth_phone.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from unittest.mock import patch

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

# Must be set before auth.service imports store, which reads it at import time.
_fd, _db = tempfile.mkstemp(suffix=".db")
os.close(_fd)
os.unlink(_db)
os.environ["PG_DB"] = _db

from auth import service as auth        # noqa: E402
from auth import sms                    # noqa: E402

results: list[tuple[bool, str]] = []


def check(ok: bool, label: str, detail: str = "") -> None:
    results.append((bool(ok), label))
    print(f"  {'PASS' if ok else 'FAIL'}  {label}" + (f"   {detail}" if detail else ""))


# --------------------------------------------------------------------------
def test_normalisation() -> None:
    print("\nphone normalisation to E.164")
    os.environ["PG_DEFAULT_COUNTRY_CODE"] = "+91"
    same = ["9876543210", "98765 43210", "098765-43210", "+91 98765 43210",
            "+919876543210", "00919876543210", "(98765) 43210"]
    got = {auth.normalise_phone(s) for s in same}
    check(got == {"+919876543210"},
          f"{len(same)} spellings of one number collapse to one", str(got))

    check(auth.normalise_phone("+1 555 123 4567") == "+15551234567",
          "a foreign number keeps its own country code")

    os.environ["PG_DEFAULT_COUNTRY_CODE"] = "44"
    check(auth.normalise_phone("7700900123") == "+447700900123",
          "country code without a plus is still accepted")
    os.environ["PG_DEFAULT_COUNTRY_CODE"] = "+91"

    for bad in ("", "123", "abcdefghij", "+0123456789", "+" + "9" * 20):
        try:
            auth.normalise_phone(bad)
            check(False, f"rejects {bad!r}")
        except auth.AuthError:
            check(True, f"rejects {bad!r}")


def test_channel_detection() -> None:
    print("\nchannel detection")
    check(auth.normalise_destination("a@b.co") == ("a@b.co", "email"),
          "an address is detected as email")
    check(auth.normalise_destination("9876543210")[1] == "sms",
          "a number is detected as sms")
    check(auth.normalise_destination("9876543210", "sms")[1] == "sms",
          "an explicit channel is honoured")
    try:
        auth.normalise_destination("9876543210", "carrier-pigeon")
        check(False, "an unknown channel is refused")
    except auth.AuthError:
        check(True, "an unknown channel is refused")
    try:
        auth.normalise_destination("not-an-email", "email")
        check(False, "email channel still validates the address")
    except auth.AuthError:
        check(True, "email channel still validates the address")


def test_dev_code_echo_requires_explicit_local_opt_in() -> None:
    assert not auth.dev_code_echo_enabled({"RENDER": "true"})
    assert not auth.dev_code_echo_enabled({"RENDER": "true", "PG_DEV_SHOW_CODE": "1"})
    assert not auth.dev_code_echo_enabled({})
    assert auth.dev_code_echo_enabled({"PG_DEV_SHOW_CODE": "1"})
    assert not auth.dev_code_echo_enabled({"PG_DEV_SHOW_CODE": "0"})


def test_masking() -> None:
    print("\nmasking for logs")
    m = auth.mask_destination("chowdarysaikiran47@gmail.com", "email")
    check("@gmail.com" in m and "saikiran" not in m,
          "an address keeps its domain but loses the name", m)
    p = auth.mask_destination("+919876543210", "sms")
    check("9876543" not in p and p.startswith("+91"),
          "a number keeps country and last digits only", p)


def test_one_account_per_number() -> None:
    print("\none phone, one account")
    code, info = auth.request_code("98765 11111")
    check(info["channel"] == "sms", "a code is issued on the sms channel")
    r = auth.verify_code("+919876511111", code)
    uid = r["user"]["id"]
    check(r["user"]["phone"] == "+919876511111", "the account stores E.164")
    check(r["user"]["email"] is None, "a phone account needs no email")
    check(r["user"]["identifier"] == "+919876511111",
          "identifier falls back to the phone")

    ids = {auth.get_user_by_phone(auth.normalise_phone(s))["id"]
           for s in ("9876511111", "098765 11111", "+91-98765-11111")}
    check(ids == {uid}, "every spelling finds that same account", str(ids))

    code2, _ = auth.request_code("second@example.com")
    r2 = auth.verify_code("second@example.com", code2)
    check(r2["user"]["id"] != uid, "a different identifier is a different account")
    check(r2["user"]["phone"] is None, "an email account needs no phone")


def test_linking() -> None:
    print("\nlinking the second identifier")
    code, info = auth.request_code("+919876522222")
    user = auth.verify_code(info["destination"], code)["user"]

    code2, info2 = auth.request_code("linkable@example.com")
    auth.consume_code(info2["destination"], code2)
    linked = auth.link_identifier(user["id"], info2["destination"], "email")
    check(linked["id"] == user["id"] and linked["email"] == "linkable@example.com"
          and linked["phone"] == "+919876522222",
          "one account ends up holding both identifiers")

    check(auth.get_user_by_email("linkable@example.com")["id"] == user["id"],
          "it is now reachable by either one")
    try:
        auth.link_identifier("someone-else", "linkable@example.com", "email")
        check(False, "an identifier already in use is refused")
    except auth.AuthError:
        check(True, "an identifier already in use is refused")


def test_code_rules_hold_on_both_channels() -> None:
    print("\ncode rules apply to sms exactly as to email")
    code, info = auth.request_code("98765 33333")
    dest = info["destination"]

    try:
        auth.consume_code(dest, "000000")
        check(False, "a wrong code is refused")
    except auth.AuthError:
        check(True, "a wrong code is refused")

    try:
        auth.consume_code(dest, "12345")
        check(False, "a short code is refused")
    except auth.AuthError:
        check(True, "a short code is refused")

    auth.consume_code(dest, code)
    check(True, "the correct code is accepted")
    try:
        auth.consume_code(dest, code)
        check(False, "a code cannot be used twice")
    except auth.AuthError:
        check(True, "a code cannot be used twice")

    # The cooldown is keyed on the destination, so the same handset written
    # differently must still be throttled.
    auth.request_code("98765 44444")
    try:
        auth.request_code("+91-98765-44444")
        check(False, "resend cooldown follows the normalised number")
    except auth.AuthError as exc:
        check(exc.status == 429, "resend cooldown follows the normalised number")


def test_sms_sender() -> None:
    print("\nsms sender")
    keys = ("PG_SMS_PROVIDER", "PG_TWILIO_SID", "PG_TWILIO_TOKEN",
            "PG_TWILIO_FROM", "PG_FAST2SMS_KEY", "PG_FAST2SMS_OTP_ID",
            "PG_SMS_URL", "PG_DEV_SHOW_CODE", "RENDER")
    previous = {key: os.environ.get(key) for key in keys}
    try:
        for key in keys:
            os.environ.pop(key, None)
        summary = sms.config_summary()
        check(summary["mode"] == "dev-console",
              "with no gateway configured it reports dev-console")
        check(summary["missing"] == ["PG_SMS_PROVIDER"],
              "no-provider setup reports which setting to configure")
        check(sms.is_configured() is False, "and is not treated as configured")
        out = sms.send_code("+919876543210", "123456", 600)
        check(out["delivered"] is False and out["mode"] == "dev-console",
              "an unconfigured send is reported honestly, never as delivered")
        body = sms.message_for("123456", 10)
        check("123456" in body and "never" in body.lower(),
              "the message carries the code and a do-not-share warning")

        os.environ["PG_SMS_PROVIDER"] = "fast2sms"
        summary = sms.config_summary()
        check(summary["missing"] == ["PG_FAST2SMS_KEY", "PG_FAST2SMS_OTP_ID"],
              "Fast2SMS setup reports both required settings")
        os.environ["PG_FAST2SMS_KEY"] = "dummy"
        summary = sms.config_summary()
        check(summary["missing"] == ["PG_FAST2SMS_OTP_ID"],
              "Fast2SMS setup requires a Smart OTP template")
        os.environ["PG_FAST2SMS_OTP_ID"] = "otp-template"
        check(sms.is_configured(),
              "Fast2SMS counts as configured with a key and template ID")
        ok, detail = sms._fast2sms("+15551234567", "123456")
        check(ok is False and "Indian" in detail,
              "fast2sms refuses a non-Indian number instead of silently failing")

        with patch.object(
            sms, "_post",
            return_value=(200, '{"return":true,"status_code":200}'),
        ) as post:
            ok, _ = sms._fast2sms("+919876543210", "123456", 600)
        url, data, headers = post.call_args.args
        request = json.loads(data)
        check(ok and url == "https://www.fast2sms.com/dev/otp/send"
              and request == {
                  "mobile": "9876543210",
                  "otp_id": "otp-template",
                  "otp_expiry": 10,
                  "otp_length": 6,
                  "otp": "123456",
              } and headers["Content-Type"] == "application/json",
              "Fast2SMS uses its current Smart OTP API")

        os.environ["RENDER"] = "true"
        os.environ["PG_DEV_SHOW_CODE"] = "0"
        with patch.object(
            sms, "_post",
            return_value=(401, '{"return":false,"message":"Unauthorized"}'),
        ), patch("builtins.print") as printed:
            result = sms.send_code("+919876543210", "654321")
        logs = " ".join(str(arg) for call in printed.call_args_list
                        for arg in call.args)
        check(result["delivered"] is False
              and "654321" not in logs
              and "not written to logs" in result["note"],
              "hosted gateway failures do not print the OTP")
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def main() -> int:
    print("PhantomGuard - two-channel sign-in checks")
    print(f"  scratch database: {_db}")
    try:
        test_normalisation()
        test_channel_detection()
        test_masking()
        test_one_account_per_number()
        test_linking()
        test_code_rules_hold_on_both_channels()
        test_sms_sender()
    finally:
        for suffix in ("", "-wal", "-shm"):
            try:
                os.unlink(_db + suffix)
            except OSError:
                pass

    failed = [l for ok, l in results if not ok]
    print(f"\n  {len(results) - len(failed)}/{len(results)} passed")
    for l in failed:
        print("   failed:", l)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
