import asyncio
import sqlite3

import pytest
from starlette.requests import Request

from backend import app as api
from backend.auth import service as auth


@pytest.fixture
def auth_db(tmp_path, monkeypatch):
    database = sqlite3.connect(tmp_path / "password-auth.db", isolation_level=None)
    database.row_factory = sqlite3.Row
    database.execute("PRAGMA foreign_keys=ON")
    database.executescript(auth.SCHEMA)
    monkeypatch.setattr(auth, "conn", lambda: database)
    monkeypatch.setattr(auth.store, "record_event", lambda *args, **kwargs: None)
    yield database
    database.close()


def test_registration_and_login_store_only_a_password_hash(auth_db):
    created = auth.register_password_account(
        "Person@Example.com", "a long enough test password", "pytest"
    )
    stored = auth.get_user(created["user"]["id"])

    assert created["user"]["email"] == "person@example.com"
    assert created["user"]["has_password"] is True
    assert "password_hash" not in created["user"]
    assert stored["password_hash"] != "a long enough test password"
    assert stored["password_salt"]
    assert auth.user_for_token(created["token"])["id"] == stored["id"]

    signed_in = auth.login_with_password(
        "PERSON@example.com", "a long enough test password",
        "192.0.2.10", "pytest",
    )
    assert signed_in["user"]["id"] == stored["id"]
    assert auth.user_for_token(signed_in["token"])["id"] == stored["id"]


def test_password_endpoints_work_without_delivery_provider_settings(
    auth_db, monkeypatch,
):
    for name in (
        "PG_SMTP_HOST", "PG_SMTP_USER", "PG_SMTP_PASS", "PG_SMS_PROVIDER",
        "PG_TWILIO_SID", "PG_TWILIO_TOKEN", "PG_FAST2SMS_KEY",
    ):
        monkeypatch.delenv(name, raising=False)

    async def direct(function, *args):
        return function(*args)

    monkeypatch.setattr(api, "in_thread", direct)
    request = Request({
        "type": "http",
        "method": "POST",
        "path": "/api/auth",
        "headers": [(b"user-agent", b"pytest")],
        "client": ("192.0.2.20", 1234),
        "server": ("testserver", 80),
        "scheme": "http",
        "query_string": b"",
        "http_version": "1.1",
    })
    registered = asyncio.run(api.register_password_account(
        request, {"email": "person@example.com",
                  "password": "a long enough test password"}
    ))
    signed_in = asyncio.run(api.password_login(
        request, {"email": "person@example.com",
                  "password": "a long enough test password"}
    ))

    assert registered["user"]["id"] == signed_in["user"]["id"]
    assert registered["token"] != signed_in["token"]


def test_registration_rejects_short_passwords_and_duplicate_email(auth_db):
    with pytest.raises(auth.AuthError) as short:
        auth.register_password_account("person@example.com", "short")
    assert short.value.status == 400

    auth.register_password_account("person@example.com", "a long enough password")
    with pytest.raises(auth.AuthError) as duplicate:
        auth.register_password_account("PERSON@example.com", "another long password")
    assert duplicate.value.status == 409


def test_registration_is_rate_limited_per_ip(auth_db, monkeypatch):
    monkeypatch.setattr(auth, "MAX_REGISTRATIONS_PER_HOUR_IP", 1)
    auth.register_password_account(
        "first@example.com", "a long enough password", ip="192.0.2.15"
    )
    with pytest.raises(auth.AuthError) as limited:
        auth.register_password_account(
            "second@example.com", "another long password", ip="192.0.2.15"
        )
    assert limited.value.status == 429


def test_wrong_and_unknown_account_errors_match_and_attempts_are_limited(
    auth_db, monkeypatch,
):
    auth.register_password_account("person@example.com", "a long enough password")
    errors = []
    for email, ip in (
        ("person@example.com", "192.0.2.10"),
        ("unknown@example.com", "192.0.2.11"),
    ):
        with pytest.raises(auth.AuthError) as error:
            auth.login_with_password(email, "incorrect password", ip)
        errors.append((error.value.status, error.value.message))
    assert errors[0] == errors[1] == (401, auth.PASSWORD_LOGIN_ERROR)

    monkeypatch.setattr(auth, "SECURITY_LOGIN_MAX_ATTEMPTS", 1)
    with pytest.raises(auth.AuthError) as first:
        auth.login_with_password(
            "person@example.com", "incorrect password", "192.0.2.12"
        )
    with pytest.raises(auth.AuthError) as second:
        auth.login_with_password(
            "person@example.com", "incorrect password", "192.0.2.12"
        )
    assert first.value.status == 401
    assert second.value.status == 429


def test_legacy_account_can_set_a_password_and_changes_require_current_password(
    auth_db,
):
    user = auth.ensure_user("person@example.com")
    auth.set_password(user["id"], "", "a long enough password")

    with pytest.raises(auth.AuthError) as wrong:
        auth.set_password(user["id"], "wrong current password", "another long password")
    assert wrong.value.status == 401

    auth.set_password(
        user["id"], "a long enough password", "another long password"
    )
    with pytest.raises(auth.AuthError) as old:
        auth.login_with_password("person@example.com", "a long enough password")
    assert old.value.status == 401
    assert auth.login_with_password(
        "person@example.com", "another long password"
    )["user"]["id"] == user["id"]


@pytest.mark.parametrize("phone_column", [False, True])
def test_existing_user_schema_gains_password_columns(tmp_path, phone_column):
    database = sqlite3.connect(tmp_path / f"legacy-password-{phone_column}.db",
                               isolation_level=None)
    database.row_factory = sqlite3.Row
    phone = "phone TEXT UNIQUE," if phone_column else ""
    database.executescript(f"""
        CREATE TABLE users (
            id TEXT PRIMARY KEY,
            email TEXT UNIQUE NOT NULL,
            {phone}
            display_name TEXT,
            created_at REAL NOT NULL,
            last_login_at REAL,
            is_owner INTEGER DEFAULT 0,
            consent TEXT
        );
        INSERT INTO users (id, email, display_name, created_at)
        VALUES ('existing', 'person@example.com', 'Person', 1);
    """)

    auth._migrate(database)
    columns = {row["name"] for row in database.execute("PRAGMA table_info(users)")}
    existing = database.execute(
        "SELECT id, email, password_salt, password_hash "
        "FROM users WHERE id='existing'"
    ).fetchone()
    database.close()

    assert {"password_salt", "password_hash"}.issubset(columns)
    assert tuple(existing) == ("existing", "person@example.com", None, None)
