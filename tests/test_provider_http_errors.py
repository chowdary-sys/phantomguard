#!/usr/bin/env python3
"""Provider API error messages should distinguish authentication from access."""
from __future__ import annotations

import io
import unittest
import urllib.error

from backend.assistant.providers import _explain_http


class ProviderHttpErrorTests(unittest.TestCase):
    def test_unauthorized_response_suggests_checking_the_key(self) -> None:
        error = urllib.error.HTTPError(
            "https://api.example.test", 401, "Unauthorized", {}, io.BytesIO(b"")
        )

        message = _explain_http(error)

        self.assertIn("rejected the API key (401)", message)
        self.assertIn("key is correct and still active", message)

    def test_forbidden_response_explains_access_restrictions(self) -> None:
        error = urllib.error.HTTPError(
            "https://api.example.test", 403, "Forbidden", {}, io.BytesIO(b"")
        )

        message = _explain_http(error)

        self.assertIn("denied this request (403)", message)
        self.assertIn("permissions", message)
        self.assertIn("model access", message)

    def test_forbidden_response_preserves_provider_detail(self) -> None:
        error = urllib.error.HTTPError(
            "https://api.example.test",
            403,
            "Forbidden",
            {},
            io.BytesIO(b'{"error":{"message":"model is not permitted"}}'),
        )

        self.assertIn("model is not permitted", _explain_http(error))


if __name__ == "__main__":
    unittest.main()
