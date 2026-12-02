from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from backend.monitor.watchers import FolderWatcher


class FolderWatcherTests(unittest.TestCase):
    def test_unchanged_file_content_is_not_rescanned_after_rewrite(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "message.txt")
            path.write_text("A sufficiently long message for the folder scanner.", encoding="utf-8")
            watcher = FolderWatcher({"paths": [folder], "interval_sec": 0})
            state = {"cycle": 0}

            def next_cycle(_seconds: float) -> bool:
                state["cycle"] += 1
                if state["cycle"] == 2:
                    path.write_text(
                        "A first changed message that should be scanned.",
                        encoding="utf-8",
                    )
                    os.utime(path, (path.stat().st_mtime + 2, path.stat().st_mtime + 2))
                elif state["cycle"] == 3:
                    path.write_text(
                        "A first changed message that should be scanned.",
                        encoding="utf-8",
                    )
                    os.utime(path, (path.stat().st_mtime + 2, path.stat().st_mtime + 2))
                elif state["cycle"] == 4:
                    path.write_text(
                        "A second changed message that should be scanned.",
                        encoding="utf-8",
                    )
                    os.utime(path, (path.stat().st_mtime + 2, path.stat().st_mtime + 2))
                return state["cycle"] == 5

            watcher.sleep = next_cycle
            with (
                patch("backend.monitor.watchers.time.sleep"),
                patch("backend.monitor.watchers.scan_file",
                      return_value={"fusion": {"level": "low"}}) as scan_file,
            ):
                watcher.loop()

            self.assertEqual(scan_file.call_count, 2)


if __name__ == "__main__":
    unittest.main()
