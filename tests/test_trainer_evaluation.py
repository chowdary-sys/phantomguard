#!/usr/bin/env python3
"""Regression tests for leakage-free text-model evaluation."""
from __future__ import annotations

import os
import sys
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

from learning import trainer  # noqa: E402
from learning.trainer import _split_text_training_data  # noqa: E402


class TextEvaluationSplitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.texts = [f"benign example message {i}" for i in range(50)]
        self.texts += [f"scam example message {i}" for i in range(50)]
        self.labels = [0] * 50 + [1] * 50

    def test_feedback_is_used_for_training_but_not_the_holdout(self) -> None:
        _, holdout, _, _, _ = _split_text_training_data(
            self.texts, self.labels, []
        )
        feedback_text = str(holdout[0])

        training, test, _, _, weight = _split_text_training_data(
            self.texts, self.labels, [(feedback_text, 0, "feedback-id")]
        )

        self.assertGreater(weight, 0)
        self.assertIn(feedback_text, training)
        self.assertNotIn(feedback_text, test)

    def test_feedback_overlap_is_excluded_after_text_normalization(self) -> None:
        _, holdout, _, _, _ = _split_text_training_data(
            self.texts, self.labels, []
        )
        original = str(holdout[0])
        feedback_text = f"  {original.upper()}  "

        _, test, _, _, _ = _split_text_training_data(
            self.texts, self.labels, [(feedback_text, 0, "feedback-id")]
        )

        self.assertFalse(any(text.strip().casefold() == original.casefold() for text in test))

    def test_feedback_deduplicates_repeated_text_and_drops_conflicting_labels(self) -> None:
        rows = [
            {"fid": "scam-1", "verdict": "scam",
             "payload": {"input_text": "A repeated sample message long enough to train."}},
            {"fid": "scam-2", "verdict": "scam",
             "payload": {"input_text": "  A REPEATED SAMPLE MESSAGE LONG ENOUGH TO TRAIN.  "}},
            {"fid": "safe-1", "verdict": "safe",
             "payload": {"input_text": "A different legitimate sample message for training."}},
            {"fid": "safe-2", "verdict": "safe",
             "payload": {"input_text": "a repeated sample message long enough to train."}},
        ]
        with patch.object(trainer.store, "feedback_training_set",
                          return_value=rows):
            samples = trainer._feedback_text_rows()

        self.assertEqual([(text, label) for text, label, _ in samples],
                         [("A different legitimate sample message for training.", 0)])

    def test_forced_retraining_skips_single_class_feedback(self) -> None:
        samples = [
            ("A confirmed phishing example, long enough to train.", 1, "scam-1"),
        ]
        with patch.object(trainer, "_feedback_text_rows",
                          return_value=samples):
            result = trainer.retrain_text(force=True)

        self.assertEqual(result["status"], "skipped")
        self.assertIn("unique confirmed scam and safe examples", result["reason"])


if __name__ == "__main__":
    unittest.main()
