#!/usr/bin/env python3
"""Local website-guide corpus and API behavior."""
from __future__ import annotations

import asyncio
import json
import unittest

from backend.assistant import website_faq
from backend.app import assistant_chat, assistant_status


class WebsiteFAQTests(unittest.TestCase):
    def test_corpus_has_416_distinct_question_variants(self) -> None:
        questions = [entry.question for entry in website_faq.CORPUS]
        self.assertEqual(website_faq.FAQ_COUNT, 416)
        self.assertEqual(len(set(questions)), 416)

    def test_local_retrieval_covers_common_dashboard_questions(self) -> None:
        cases = (
            ("How do I turn on 24/7 monitoring?", "explicitly permitted"),
            ("Can I enable monitoring?", "monitoring switch"),
            ("Can I turn monitoring off?", "switch 24/7 monitoring off"),
            ("Where can I find my scan history?", "Open History"),
            ("How do I scan text?", "paste the message"),
            ("How can I scan voice audio?", "voice detector"),
            ("I can't log in", "email address or mobile number"),
            ("security question", "save a question and answer"),
            ("show monitoring history", "timestamps"),
            ("Do I need an API key for the website guide?", "does not require an API key"),
            ("Does the website assistant need an API key?", "does not require an API key"),
        )
        for question, expected in cases:
            with self.subTest(question=question):
                self.assertIn(expected.lower(), website_faq.answer(question).lower())

    def test_out_of_scope_question_gets_the_fixed_scope_response(self) -> None:
        self.assertEqual(
            website_faq.answer("What is the weather forecast for tomorrow?"),
            website_faq.OUT_OF_SCOPE,
        )

    def test_status_advertises_the_local_guide_without_provider_setup(self) -> None:
        status = asyncio.run(assistant_status(user={"id": "faq-test"}))
        self.assertTrue(status["ready"])
        self.assertEqual(status["provider"], "local")
        self.assertEqual(status["faq_count"], 416)

    def test_chat_streams_local_answer_and_ignores_provider_context(self) -> None:
        response = asyncio.run(assistant_chat(
            {
                "message": "What does SEPS mean?",
                "provider": "not-a-real-provider",
                "history": [{"role": "user", "content": "What is the weather?"}],
                "scan_id": "unrelated-scan",
            },
            user={"id": "faq-test"},
        ))

        async def read_stream() -> str:
            chunks = []
            async for chunk in response.body_iterator:
                chunks.append(chunk.decode() if isinstance(chunk, bytes) else chunk)
            return "".join(chunks)

        frames = asyncio.run(read_stream()).strip().split("\n\n")
        events = [json.loads(frame.removeprefix("data: ")) for frame in frames]
        self.assertEqual([event["type"] for event in events][-1], "done")
        answer = "".join(event.get("text", "") for event in events)
        self.assertIn("Social Engineering Probability Score", answer)
        self.assertNotIn("weather", answer.lower())


if __name__ == "__main__":
    unittest.main()
