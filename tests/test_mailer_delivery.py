#!/usr/bin/env python3
"""Email OTP delivery reports status without leaking codes outside local dev."""
from __future__ import annotations

import contextlib
import io
import os
import sys
import unittest
from unittest.mock import patch

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "backend"))

from backend.auth import mailer


class MailerDeliveryTests(unittest.TestCase):
    def test_unconfigured_mailer_does_not_log_code_by_default(self) -> None:
        with patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(
            io.StringIO()
        ) as output:
            result = mailer.send_code("person@example.com", "042681")

        self.assertFalse(result["delivered"])
        self.assertIn("not logged", result["note"])
        self.assertNotIn("042681", output.getvalue())
        self.assertNotIn("person@example.com", output.getvalue())

    def test_dev_echo_is_only_available_when_explicitly_enabled_locally(self) -> None:
        with patch.dict(os.environ, {"PG_DEV_SHOW_CODE": "1"}, clear=True), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            result = mailer.send_code("person@example.com", "042681")

        self.assertEqual(result["mode"], "dev-console")
        self.assertIn("042681", output.getvalue())

    def test_render_never_logs_a_code_even_if_echo_is_enabled(self) -> None:
        env = {"RENDER": "true", "PG_DEV_SHOW_CODE": "1"}
        with patch.dict(os.environ, env, clear=True), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            result = mailer.send_code("person@example.com", "042681")

        self.assertFalse(result["delivered"])
        self.assertNotIn("042681", output.getvalue())
        self.assertNotIn("person@example.com", output.getvalue())

    def test_smtp_failure_does_not_fall_back_to_logging_the_code(self) -> None:
        env = {
            "PG_SMTP_HOST": "smtp.gmail.com",
            "PG_SMTP_USER": "person@example.com",
            "PG_SMTP_PASS": "not-a-real-password",
            "PG_DEV_SHOW_CODE": "0",
        }
        with patch.dict(os.environ, env, clear=True), \
             patch.object(mailer, "send_mail", return_value={
                 "delivered": False, "mode": "smtp-failed", "error": "SMTP error"
             }), contextlib.redirect_stdout(io.StringIO()) as output:
            result = mailer.send_code("person@example.com", "042681")

        self.assertEqual(result["mode"], "smtp-failed")
        self.assertIn("not logged", result["note"])
        self.assertNotIn("042681", output.getvalue())

    def test_successful_smtp_delivery_is_reported(self) -> None:
        env = {
            "PG_SMTP_HOST": "smtp.gmail.com",
            "PG_SMTP_USER": "person@example.com",
            "PG_SMTP_PASS": "not-a-real-password",
        }
        with patch.dict(os.environ, env, clear=True), \
             patch.object(mailer, "send_mail", return_value={
                 "delivered": True, "mode": "smtp"
             }) as send_mail:
            result = mailer.send_code("person@example.com", "042681")

        self.assertTrue(result["delivered"])
        self.assertEqual(result["mode"], "smtp")
        self.assertIn("042681", send_mail.call_args.args[2])

    def test_invalid_smtp_port_is_reported_as_missing_configuration(self) -> None:
        env = {
            "PG_SMTP_HOST": "smtp.gmail.com",
            "PG_SMTP_USER": "person@example.com",
            "PG_SMTP_PASS": "not-a-real-password",
            "PG_SMTP_PORT": "not-a-port",
        }
        with patch.dict(os.environ, env, clear=True):
            config = mailer.config_summary()

        self.assertFalse(config["configured"])
        self.assertIsNone(config["port"])
        self.assertIn("PG_SMTP_PORT", config["missing"][0])


if __name__ == "__main__":
    unittest.main()
