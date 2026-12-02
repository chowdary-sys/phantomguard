#!/usr/bin/env python3
"""Provider selection and model discovery for user-supplied AI keys."""
from __future__ import annotations

import unittest
from unittest.mock import patch

from backend.assistant import providers


class AssistantProviderTests(unittest.TestCase):
    def test_bearer_copy_is_normalized_and_whitespace_is_rejected(self) -> None:
        self.assertEqual(providers.clean_api_key(" Bearer gsk_key-value "), "gsk_key-value")
        with self.assertRaises(providers.ProviderError):
            providers.clean_api_key("gsk_key\ninjected")

    def test_unknown_key_prefix_can_be_verified_with_selected_provider(self) -> None:
        providers.validate_key_format("groq", "new-groq-key-format")

    def test_distinctive_provider_mismatch_is_explained(self) -> None:
        with self.assertRaisesRegex(providers.ProviderError, "looks like OpenAI"):
            providers.validate_key_format("groq", "sk-proj-sample")

    def test_model_discovery_uses_provider_authorization_header(self) -> None:
        with patch.object(
            providers, "_get_json",
            return_value={"data": [{"id": "llama-3.3-70b-versatile"}]},
        ) as get_json:
            models = providers.discover_models("groq", "gsk-secret")

        self.assertEqual(models, ["llama-3.3-70b-versatile"])
        self.assertEqual(
            get_json.call_args.args,
            ("https://api.groq.com/openai/v1/models",
             {"Authorization": "Bearer gsk-secret"}),
        )

    def test_openrouter_prefers_a_listed_free_model(self) -> None:
        self.assertEqual(
            providers._preferred_model(
                "openrouter",
                ["meta-llama/llama-4:free", "some/model"],
            ),
            "meta-llama/llama-4:free",
        )

    def test_permission_or_quota_errors_do_not_mark_a_key_invalid(self) -> None:
        self.assertFalse(providers.is_invalid_key_error({
            "status_code": 403,
            "error": "The provider denied this request; check model permissions.",
        }))
        self.assertFalse(providers.is_invalid_key_error({
            "status_code": 429, "error": "Rate limit reached.",
        }))

    def test_explicit_invalid_key_errors_are_rejected(self) -> None:
        self.assertTrue(providers.is_invalid_key_error({
            "status_code": 401, "error": "Unauthorized",
        }))
        self.assertTrue(providers.is_invalid_key_error({
            "status_code": 400, "error": "API_KEY_INVALID",
        }))

    def test_key_check_uses_a_model_available_to_the_selected_provider(self) -> None:
        with patch.object(
            providers, "discover_models",
            return_value=["llama-4-scout", "whisper-large-v3"],
        ), patch.object(
            providers, "stream_chat", return_value=iter(["ok"]),
        ) as chat:
            result = providers.test_key("groq", "gsk-test")

        self.assertTrue(result["ok"])
        self.assertEqual(result["model"], "llama-4-scout")
        self.assertEqual(chat.call_args.args[2], "llama-4-scout")

    def test_gemini_model_list_keeps_the_key_out_of_the_url(self) -> None:
        with patch.object(
            providers, "_get_json",
            return_value={"models": [{
                "name": "models/gemini-2.5-flash",
                "supportedGenerationMethods": ["generateContent"],
            }]},
        ) as get_json:
            models = providers.discover_models("gemini", "AIza-secret")

        self.assertEqual(models, ["gemini-2.5-flash"])
        self.assertEqual(
            get_json.call_args.args,
            ("https://generativelanguage.googleapis.com/v1beta/models",
             {"x-goog-api-key": "AIza-secret"}),
        )


if __name__ == "__main__":
    unittest.main()
