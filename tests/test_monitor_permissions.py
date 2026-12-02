from __future__ import annotations

import unittest
from unittest.mock import patch

from backend import app as api
from backend.monitor.watchers import BaseWatcher


class _FakeAgent:
    def __init__(self) -> None:
        self.config = None
        self.user_id = None

    def apply_config(self, config: dict, user_id: str) -> dict:
        self.config = config
        self.user_id = user_id
        active = sum(bool(config.get(key, {}).get("enabled"))
                     for key in ("clipboard", "folder", "email"))
        return {
            "watchers": [{"label": "Inbox Guard", "error": None}],
            "active_watchers": active,
            "protected": active > 0,
        }


class MonitorPermissionTests(unittest.IsolatedAsyncioTestCase):
    async def grant_inbox(self, email_config: dict, password: str | None):
        user = {"id": "test-user", "email": "user@example.test"}
        consent = {
            "monitoring": True,
            "clipboard": False,
            "folders": False,
            "inbox": True,
            "learning": True,
        }
        agent = _FakeAgent()

        async def immediate(fn, *args, **kwargs):
            if getattr(fn, "__name__", "") == "load_config":
                return {"email": email_config}
            return fn(*args, **kwargs)

        with (
            patch.object(api, "in_thread", new=immediate),
            patch.object(api.auth, "set_consent", return_value=consent),
            patch.object(api.auth, "get_user", return_value={**user, "consent": consent}),
            patch.object(api.auth, "public_user", side_effect=lambda value: value),
            patch.object(api.vault, "imap_password", return_value=password),
            patch.object(api, "get_agent", return_value=agent),
        ):
            result = await api.grant_consent(
                {"monitoring": True, "inbox": True}, user
            )
        return agent, result

    async def test_configured_inbox_permission_starts_only_inbox_guard(self) -> None:
        agent, result = await self.grant_inbox(
            {"host": "imap.example.test", "user": "user@example.test"}, "app-password"
        )

        self.assertTrue(agent.config["email"]["enabled"])
        self.assertFalse(agent.config["clipboard"]["enabled"])
        self.assertFalse(agent.config["folder"]["enabled"])
        self.assertEqual(agent.user_id, "test-user")
        self.assertTrue(result["agent"]["protected"])

    async def test_inbox_permission_waits_for_complete_mailbox_setup(self) -> None:
        for config, password in (
            ({"host": "imap.example.test", "user": "user@example.test"}, None),
            ({"host": "", "user": "user@example.test"}, "app-password"),
        ):
            with self.subTest(config=config, password=bool(password)):
                agent, result = await self.grant_inbox(config, password)

                self.assertFalse(agent.config["email"]["enabled"])
                self.assertFalse(result["agent"]["protected"])
                self.assertTrue(any("IMAP details" in note for note in result["notes"]))

    def test_watcher_stop_is_recorded_once_for_running_guard(self) -> None:
        watcher = BaseWatcher()
        watcher.name_key = "clipboard"

        with (
            patch.object(watcher, "is_alive", return_value=True),
            patch("backend.monitor.watchers.store.record_event") as record_event,
        ):
            watcher.stop()
            watcher.stop()

        record_event.assert_called_once_with(
            "watcher_stop", "Watcher stopped", watcher="clipboard"
        )


if __name__ == "__main__":
    unittest.main()
