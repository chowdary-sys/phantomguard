#!/usr/bin/env python3
"""Tests for the three-day history window."""
from __future__ import annotations

import os
import sqlite3
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from learning import store


class HistoryRetentionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(store.SCHEMA)
        self.addCleanup(self.conn.close)

    def test_cutoff_is_three_days_and_never_expands_requested_range(self) -> None:
        now = 1_800_000_000.0
        cutoff = now - 3 * 24 * 60 * 60

        self.assertEqual(store.history_cutoff(now), cutoff)
        self.assertEqual(store.retained_history_since(cutoff - 1, now), cutoff)
        self.assertEqual(store.retained_history_since(cutoff + 30, now), cutoff + 30)

    def test_scan_and_event_lists_exclude_records_before_cutoff(self) -> None:
        cutoff = 1_800_000_000.0
        scans = [
            ("old", "owner", cutoff - 1, "manual", "text", "{}"),
            ("boundary", "owner", cutoff, "manual", "text", "{}"),
            ("recent", "owner", cutoff + 1, "manual", "text", "{}"),
            ("other-owner", "other", cutoff + 2, "manual", "text", "{}"),
        ]
        self.conn.executemany(
            "INSERT INTO scans (id,user_id,created_at,source,modality,payload) "
            "VALUES (?,?,?,?,?,?)",
            scans,
        )
        self.conn.executemany(
            "INSERT INTO events (id,created_at,kind,severity,message,data) "
            "VALUES (?,?,?,?,?,?)",
            [
                ("old-event", cutoff - 1, "threat", "critical", "old", "{}"),
                ("boundary-event", cutoff, "threat", "critical", "boundary", "{}"),
                ("recent-event", cutoff + 1, "threat", "critical", "recent", "{}"),
            ],
        )

        with patch.object(store, "connect", return_value=self.conn):
            listed_scans = store.list_scans(
                limit=20, user_id="owner", since=cutoff,
            )
            listed_events = store.list_events(since=cutoff)

        self.assertEqual([row["id"] for row in listed_scans], ["recent", "boundary"])
        self.assertEqual([row["id"] for row in listed_events],
                         ["recent-event", "boundary-event"])


if __name__ == "__main__":
    unittest.main()
