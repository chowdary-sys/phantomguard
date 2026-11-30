"""Scam alerts: native desktop notifications plus email, best effort.

Desktop toasts only reach someone sitting at the machine, so a detection that
happens while they are away would otherwise be seen only when they next open
the dashboard. Email closes that gap and reuses the same SMTP relay as the
sign-in codes, so configuring one configures both.

    PG_NOTIFY          0 to silence desktop toasts
    PG_ALERT_LEVEL     minimum level that alerts: high (default), medium, low
    PG_ALERT_EMAIL     where to email alerts; defaults to the account that
                       granted monitoring permission
    PG_ALERT_COOLDOWN  seconds between emails, default 300, so a folder of
                       flagged files cannot empty itself into the inbox
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import threading
import time

_ENABLED = os.environ.get("PG_NOTIFY", "1") != "0"

_RANK = {"low": 1, "medium": 2, "high": 3}
_last_email = 0.0
_email_lock = threading.Lock()


def _run(cmd: list[str], env: dict[str, str] | None = None) -> bool:
    """Run a notifier. Reports real success — PowerShell happily exits 0 with
    errors on stderr, and silently believing a toast appeared is worse than
    knowing it did not."""
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=12, text=True,
                           env={**os.environ, **env} if env else None)
        if r.returncode != 0:
            print(f"[notify] {cmd[0]} exited {r.returncode}: "
                  f"{(r.stderr or '').strip()[:200]}", flush=True)
            return False
        return True
    except Exception as exc:
        print(f"[notify] {cmd[0]} failed: {exc}", flush=True)
        return False


def _notify_sync(title: str, message: str) -> bool:
    system = platform.system()

    if system == "Linux":
        if shutil.which("notify-send"):
            return _run(["notify-send", "-u", "critical", "-a", "PhantomGuard",
                         title, message])
        if shutil.which("zenity"):
            return _run(["zenity", "--warning", "--title", title, "--text", message])
        return False

    if system == "Darwin":
        if shutil.which("terminal-notifier"):
            return _run(["terminal-notifier", "-title", title, "-message", message,
                         "-sound", "Basso"])
        # The text is scam content, so it never goes into AppleScript source.
        # `system attribute` reads it from the environment instead.
        return _run(
            ["osascript", "-e",
             'display notification (system attribute "PG_TOAST_MSG") '
             'with title (system attribute "PG_TOAST_TITLE") sound name "Basso"'],
            env={"PG_TOAST_TITLE": title, "PG_TOAST_MSG": message.replace("\n", " ")},
        )

    if system == "Windows":
        try:
            from win10toast import ToastNotifier  # type: ignore
            ToastNotifier().show_toast(title, message, duration=12, threaded=True)
            return True
        except Exception:
            pass
        return _toast_windows(title, message)

    return False


# Toasts will not display under an unregistered app id, so borrow the one
# Windows already trusts for PowerShell.
_AUMID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"

# Loading the XML in one go avoids GetElementsByTagName('text')[0], which
# throws "Collection was modified" because indexing enumerates a live node
# list that AppendChild then mutates.
_TOAST_PS = (
    "$ErrorActionPreference='Stop';"
    "try{"
    "[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,"
    "ContentType=WindowsRuntime]>$null;"
    "[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom,"
    "ContentType=WindowsRuntime]>$null;"
    "$x=New-Object Windows.Data.Xml.Dom.XmlDocument;"
    "$x.LoadXml($env:PG_TOAST_XML);"
    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
    "$env:PG_TOAST_APPID).Show("
    "[Windows.UI.Notifications.ToastNotification]::new($x));"
    "}catch{[Console]::Error.WriteLine($_.Exception.Message);exit 1}"
)


def toast_xml(title: str, message: str) -> str:
    """Build the toast payload with scam text escaped.

    The title and body are attacker-controlled: they come from a scammer's
    message, file name or mail subject. They are escaped here and passed to
    PowerShell through the environment, never interpolated into the command,
    which would be a code-execution hole.
    """
    from xml.sax.saxutils import escape

    return (
        "<toast duration='long'><visual><binding template='ToastGeneric'>"
        f"<text>{escape(title)}</text>"
        f"<text>{escape(message)}</text>"
        "</binding></visual>"
        "<audio src='ms-winsoundevent:Notification.Looping.Alarm2'/></toast>"
    )


def _toast_windows(title: str, message: str) -> bool:
    return _run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", _TOAST_PS],
        env={"PG_TOAST_XML": toast_xml(title, message), "PG_TOAST_APPID": _AUMID},
    )


def notify(title: str, message: str) -> None:
    """Fire and forget — a notification must never block a scan."""
    if not _ENABLED:
        return
    threading.Thread(target=_notify_sync, args=(title, message),
                     daemon=True, name="pg-notify").start()


# --------------------------------------------------------------------------
# email alerts
# --------------------------------------------------------------------------
def alert_threshold() -> str:
    level = (os.environ.get("PG_ALERT_LEVEL") or "high").strip().lower()
    return level if level in _RANK else "high"


def should_alert(level: str) -> bool:
    """True when this risk level is at or above the configured threshold."""
    return _RANK.get(level, 0) >= _RANK[alert_threshold()]


def _recipient() -> str | None:
    """Explicit address, else whoever granted monitoring permission."""
    explicit = (os.environ.get("PG_ALERT_EMAIL") or "").strip()
    if explicit:
        return explicit
    try:                                    # imported late: auth imports store
        from auth.service import consent_owner
        owner = consent_owner()
        # A phone-only account has no address to mail; it still gets the toast
        # and the dashboard alert.
        return (owner or {}).get("email") or None
    except Exception:
        return None


def _alert_body(level: str, label: str, seps: float, source: str,
                title: str, indicators: list[str]) -> tuple[str, str]:
    colour = {"high": "#ff4d6a", "medium": "#ffb340"}.get(level, "#31e6ff")
    reasons = [i for i in (indicators or []) if i]
    text = f"""PhantomGuard flagged something on your device.

    Verdict : {label} ({seps:.0f}/100)
    Found in: {source}
    Item    : {title}
"""
    if reasons:
        text += "\n    Why    : " + ", ".join(reasons[:4]) + "\n"
    text += """
Do not act on it yet. Do not send money, share a code, or click a link.
If it claims to be someone you know, contact them on a number you already
have rather than any number in the message.

Open your PhantomGuard dashboard for the full report.
"""
    rows = "".join(
        f'<li style="margin-bottom:4px">{r}</li>' for r in reasons[:4])
    html = f"""<!doctype html><html><body style="margin:0;padding:0;background:#05070f;
  font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif">
  <div style="max-width:520px;margin:40px auto;background:#0c1222;border:1px solid #1e2a4a;
    border-radius:18px;padding:34px;color:#e8eeff">
    <div style="font-size:13px;letter-spacing:.14em;color:#31e6ff;font-weight:700">
      PHANTOMGUARD</div>
    <h1 style="font-size:21px;margin:14px 0 18px;font-weight:700">
      Scam detected on your device</h1>
    <div style="display:inline-block;padding:7px 14px;border-radius:9px;font-weight:700;
      font-size:13px;color:#04060d;background:{colour}">{label} · {seps:.0f}/100</div>
    <table style="width:100%;margin:22px 0 0;font-size:14px;color:#93a1c4">
      <tr><td style="padding:6px 0;width:90px">Found in</td>
          <td style="color:#e8eeff">{source}</td></tr>
      <tr><td style="padding:6px 0">Item</td>
          <td style="color:#e8eeff">{title}</td></tr>
    </table>
    {f'<p style="color:#93a1c4;font-size:13px;margin:18px 0 6px">Why it was flagged</p><ul style="color:#e8eeff;font-size:13.5px;padding-left:20px;margin:0">{rows}</ul>' if rows else ''}
    <div style="margin:26px 0 0;padding:15px 17px;border-radius:12px;
      background:rgba(255,77,106,.1);border:1px solid rgba(255,77,106,.3)">
      <p style="margin:0;color:#ffb3c1;font-size:13.5px;line-height:1.6">
        Do not act on it yet. Do not send money, share a code, or click a link.
        If it claims to be someone you know, reach them on a number you already
        have, not one from the message.</p>
    </div>
    <p style="color:#5f6d90;font-size:12px;line-height:1.65;margin:24px 0 0">
      Open your PhantomGuard dashboard for the full report. This alert was sent
      because the 24/7 agent is running with your permission.</p>
  </div></body></html>"""
    return text, html


def _email_sync(level: str, label: str, seps: float, source: str,
                title: str, indicators: list[str]) -> None:
    global _last_email
    to = _recipient()
    if not to:
        return
    try:
        from auth import mailer
        if not mailer.is_configured():
            return                          # dev mode: toast + dashboard only

        cooldown = float(os.environ.get("PG_ALERT_COOLDOWN", "300"))
        with _email_lock:
            if time.time() - _last_email < cooldown:
                return
            _last_email = time.time()       # claimed before sending, so two
                                            # threads cannot both get through

        text, html = _alert_body(level, label, seps, source, title, indicators)
        result = mailer.send_mail(
            to, f"PhantomGuard: {label} detected on your device", text, html)
        if not result["delivered"]:
            detail = result.get("error") or result.get("note") or "unknown SMTP error"
            print(f"[notify] alert email was not delivered: {detail}", flush=True)
    except Exception as exc:
        print(f"[notify] alert email failed: {exc}", flush=True)


def scam_alert(level: str, label: str, seps: float, source: str, title: str,
               indicators: list[str] | None = None) -> None:
    """Raise every alert channel for one detection. Fire and forget."""
    if not should_alert(level):
        return
    notify(f"PhantomGuard — {label} detected",
           f"{title}\nSEPS {seps:.0f}/100 · {source}")
    threading.Thread(target=_email_sync,
                     args=(level, label, seps, source, title, indicators or []),
                     daemon=True, name="pg-alert-email").start()
