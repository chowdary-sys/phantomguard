"""Native desktop notifications, best effort, on all three platforms."""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
import threading

_ENABLED = os.environ.get("PG_NOTIFY", "1") != "0"


def _run(cmd: list[str]) -> bool:
    try:
        subprocess.run(cmd, capture_output=True, timeout=12)
        return True
    except Exception:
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
        safe_t = title.replace('"', "'")
        safe_m = message.replace('"', "'").replace("\n", " ")
        return _run(["osascript", "-e",
                     f'display notification "{safe_m}" with title "{safe_t}" sound name "Basso"'])

    if system == "Windows":
        try:
            from win10toast import ToastNotifier  # type: ignore
            ToastNotifier().show_toast(title, message, duration=12, threaded=True)
            return True
        except Exception:
            pass
        ps = (
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications,"
            " ContentType = WindowsRuntime] > $null;"
            "$t = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent("
            "[Windows.UI.Notifications.ToastTemplateType]::ToastText02);"
            f"$t.GetElementsByTagName('text')[0].AppendChild($t.CreateTextNode('{title}')) > $null;"
            f"$t.GetElementsByTagName('text')[1].AppendChild($t.CreateTextNode('{message}')) > $null;"
            "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
            "'PhantomGuard').Show([Windows.UI.Notifications.ToastNotification]::new($t));"
        )
        return _run(["powershell", "-NoProfile", "-Command", ps])

    return False


def notify(title: str, message: str) -> None:
    """Fire and forget — a notification must never block a scan."""
    if not _ENABLED:
        return
    threading.Thread(target=_notify_sync, args=(title, message),
                     daemon=True, name="pg-notify").start()
