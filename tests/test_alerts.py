#!/usr/bin/env python3
"""
PhantomGuard - checks for the alert and configuration plumbing.

Covers the three pieces that silently break without noticing:

  * .env parsing, because sign-in codes fall back to dev mode when the SMTP
    credentials are not picked up.
  * the alert threshold ladder, because a wrong comparison means either no
    alerts at all or an alert on every harmless message.
  * toast escaping, because the title and body are scam text and therefore
    attacker-controlled.

    python tests/test_alerts.py
"""
from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
from unittest.mock import patch

for _s in (sys.stdout, sys.stderr):      # cp1252 consoles choke on · and →
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

results: list[tuple[bool, str]] = []


def check(ok: bool, label: str) -> None:
    results.append((bool(ok), label))
    print(f"  {'PASS' if ok else 'FAIL'}  {label}")


def _load_run_py():
    """run.py sits at the project root and is not a package."""
    spec = importlib.util.spec_from_file_location("pg_run", os.path.join(ROOT, "run.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # main() is __main__-guarded
    return mod


# --------------------------------------------------------------------------
def test_env_parsing() -> None:
    print("\n.env parsing")
    run = _load_run_py()

    body = (
        "# a comment\n"
        "\n"
        "PG_TEST_PLAIN=hello\n"
        '  PG_TEST_QUOTED = "spaced value"  \n'
        "PG_TEST_SINGLE='single'\n"
        "export PG_TEST_EXPORTED=from_bash\n"
        "PG_TEST_ALREADY_SET=file_value\n"
        "PG_TEST_URL=smtp://host:587/path?a=b\n"
        "not a setting line\n"
        "PG_TEST_EMPTY=\n"
    )
    fd, path = tempfile.mkstemp(suffix=".env")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(body)

    for k in list(os.environ):
        if k.startswith("PG_TEST_"):
            del os.environ[k]
    os.environ["PG_TEST_ALREADY_SET"] = "shell_value"

    try:
        loaded = run.load_env(path)
        check(os.environ.get("PG_TEST_PLAIN") == "hello", "plain KEY=value")
        check(os.environ.get("PG_TEST_QUOTED") == "spaced value",
              "surrounding whitespace and double quotes stripped")
        check(os.environ.get("PG_TEST_SINGLE") == "single", "single quotes stripped")
        check(os.environ.get("PG_TEST_EXPORTED") == "from_bash",
              "pasted bash 'export ' prefix tolerated")
        check(os.environ.get("PG_TEST_ALREADY_SET") == "shell_value",
              "real environment wins over the file")
        check("PG_TEST_ALREADY_SET" not in loaded,
              "an overridden key is not reported as loaded")
        check(os.environ.get("PG_TEST_URL") == "smtp://host:587/path?a=b",
              "value containing '=' and ':' survives intact")
        check(os.environ.get("PG_TEST_EMPTY") == "", "empty value allowed")
        check(run.load_env(os.path.join(path, "nope")) == [],
              "a missing .env is not an error")
    finally:
        os.unlink(path)
        for k in list(os.environ):
            if k.startswith("PG_TEST_"):
                del os.environ[k]


def test_alert_threshold() -> None:
    print("\nalert threshold")
    from monitor import notify

    cases = {
        "high":   {"high": True,  "medium": False, "low": False},
        "medium": {"high": True,  "medium": True,  "low": False},
        "low":    {"high": True,  "medium": True,  "low": True},
    }
    for threshold, expected in cases.items():
        os.environ["PG_ALERT_LEVEL"] = threshold
        got = {lvl: notify.should_alert(lvl) for lvl in expected}
        check(got == expected, f"threshold '{threshold}' alerts on {
            ', '.join(k for k, v in expected.items() if v)}")

    os.environ["PG_ALERT_LEVEL"] = "not-a-level"
    check(notify.alert_threshold() == "high", "invalid threshold falls back to high")
    check(notify.should_alert("nonsense") is False, "unknown level never alerts")
    del os.environ["PG_ALERT_LEVEL"]
    check(notify.alert_threshold() == "high", "default threshold is high")


def test_smtp_configuration() -> None:
    print("\nSMTP configuration")
    from auth import mailer

    names = ("PG_SMTP_HOST", "PG_SMTP_USER", "PG_SMTP_PASS")
    previous = {name: os.environ.get(name) for name in names}
    try:
        for name in names:
            os.environ.pop(name, None)
        summary = mailer.config_summary()
        check(summary["configured"] is False, "missing SMTP credentials disable delivery")
        check(summary["missing"] == list(names), "missing SMTP variable names are reported")

        os.environ["PG_SMTP_HOST"] = " smtp.example.test "
        os.environ["PG_SMTP_USER"] = " "
        os.environ["PG_SMTP_PASS"] = "secret"
        summary = mailer.config_summary()
        check(summary["configured"] is False, "whitespace-only credentials are incomplete")
        check(summary["host"] == "smtp.example.test", "SMTP host whitespace is trimmed")
        check(summary["missing"] == ["PG_SMTP_USER"],
              "only the incomplete SMTP setting is reported")
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def test_smtp_failure_diagnostics() -> None:
    print("\nSMTP delivery failure")
    from auth import mailer

    settings = {
        "PG_SMTP_HOST": "smtp.example.test",
        "PG_SMTP_USER": "mailer@example.test",
        "PG_SMTP_PASS": "test-only",
    }
    with patch.dict(os.environ, settings), \
            patch.object(mailer, "send_mail",
                         return_value={"delivered": False, "error": "535 auth failed"}), \
            patch("builtins.print"):
        result = mailer.send_code("user@example.test", "123456")
    check(result["mode"] == "smtp-failed", "failed SMTP send is not reported as delivered")
    check(result.get("error") == "535 auth failed",
          "SMTP response is preserved for local diagnosis")


def test_toast_escaping() -> None:
    print("\ntoast payload safety")
    from monitor.notify import toast_xml
    from xml.dom.minidom import parseString

    # The exact shape that broke the old build: closing the PowerShell string
    # literal and appending a command.
    injection = "'); Start-Process calc.exe; ('"
    xml = toast_xml("PhantomGuard", injection)
    check("Start-Process" in xml, "hostile text is still shown to the user")

    nasty = toast_xml('Alert <b>"x"</b> & co', "a < b > c & d ' \" e")
    try:
        parseString(nasty)
        check(True, "XML stays well-formed with <, >, & and quotes in the text")
    except Exception as exc:
        check(False, f"XML broke on special characters: {exc}")

    check("<text><b>" not in nasty, "markup in scam text is escaped, not embedded")
    doc = parseString(nasty)
    texts = [n.firstChild.data for n in doc.getElementsByTagName("text") if n.firstChild]
    check(texts[0] == 'Alert <b>"x"</b> & co',
          "escaped text round-trips to exactly the original")
    check(texts[1] == "a < b > c & d ' \" e",
          "body round-trips to exactly the original")


def test_alert_preview_shows_score_before_title() -> None:
    from monitor import notify

    with patch.object(notify, "should_alert", return_value=True), \
            patch.object(notify, "notify") as desktop, \
            patch.object(notify.threading, "Thread"):
        notify.scam_alert("high", "HIGH RISK", 79.5, "folder", "index.html")

    check(desktop.call_args.args[1] == "SEPS 79.5/100 · folder\nindex.html",
          "desktop alert preview exposes the actual score and source")


def main() -> int:
    print("PhantomGuard - alert plumbing checks")
    test_env_parsing()
    test_alert_threshold()
    test_smtp_configuration()
    test_smtp_failure_diagnostics()
    test_toast_escaping()
    test_alert_preview_shows_score_before_title()

    failed = [label for ok, label in results if not ok]
    print(f"\n  {len(results) - len(failed)}/{len(results)} passed")
    if failed:
        print("\n  failures:")
        for label in failed:
            print(f"   · {label}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
