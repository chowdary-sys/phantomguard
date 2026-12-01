#!/usr/bin/env python3
"""Regression tests for leakage-free text-model evaluation."""
from __future__ import annotations

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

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


if __name__ == "__main__":
    unittest.main()
