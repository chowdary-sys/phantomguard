import sqlite3

import pytest

from backend.auth import service as auth


@pytest.fixture
def auth_db(tmp_path, monkeypatch):
    database = sqlite3.connect(tmp_path / "auth.db", isolation_level=None)
    database.row_factory = sqlite3.Row
    database.execute("PRAGMA foreign_keys=ON")
    database.executescript(auth.SCHEMA)
    monkeypatch.setattr(auth, "conn", lambda: database)
    monkeypatch.setattr(auth.store, "record_event", lambda *args, **kwargs: None)
    yield database
    database.close()


def test_security_answer_is_hashed_and_creates_a_session(auth_db):
    user = auth.ensure_user("person@example.com")
    saved = auth.set_security_question(
        user["id"], "private_phrase", "Silver river lantern"
    )
    stored = auth.get_user(user["id"])

    assert saved["security_question_id"] == "private_phrase"
    assert stored["security_answer_hash"] != "silver river lantern"
    assert "Silver river lantern" not in stored["security_answer_hash"]
    assert auth.public_user(stored)["has_security_question"] is True
    assert "security_answer_hash" not in auth.public_user(stored)

    result = auth.verify_security_answer(
        "PERSON@example.com", "email", "private_phrase",
        "  SILVER   RIVER LANTERN  ", "192.0.2.10", "pytest",
    )
    assert result["channel"] == "security_question"
    assert result["user"]["id"] == user["id"]
    assert auth.user_for_token(result["token"])["id"] == user["id"]


def test_unconfigured_and_unknown_accounts_get_the_same_error(auth_db):
    existing = auth.ensure_user("person@example.com")
    failures = []
    for destination, ip in (
        ("person@example.com", "192.0.2.10"),
        ("unknown@example.com", "192.0.2.11"),
    ):
        with pytest.raises(auth.AuthError) as error:
            auth.verify_security_answer(
                destination, "email", "private_phrase", "some secret answer", ip
            )
        failures.append((error.value.status, error.value.message))

    assert existing["security_answer_hash"] is None
    assert failures[0] == failures[1]
    assert failures[0][0] == 401


def test_security_question_attempts_are_rate_limited(auth_db, monkeypatch):
    user = auth.ensure_user("person@example.com")
    auth.set_security_question(user["id"], "first_school", "Made up answer")
    monkeypatch.setattr(auth, "SECURITY_LOGIN_MAX_ATTEMPTS", 1)

    with pytest.raises(auth.AuthError) as first:
        auth.verify_security_answer(
            "person@example.com", "email", "first_school", "wrong answer",
            "192.0.2.10",
        )
    with pytest.raises(auth.AuthError) as second:
        auth.verify_security_answer(
            "person@example.com", "email", "first_school", "wrong answer",
            "192.0.2.10",
        )

    assert first.value.status == 401
    assert second.value.status == 429


@pytest.mark.parametrize("phone_column", [False, True])
def test_existing_user_schema_gains_security_question_fields(tmp_path, phone_column):
    database = sqlite3.connect(tmp_path / f"legacy-{phone_column}.db",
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
        "SELECT id, email, display_name FROM users WHERE id='existing'"
    ).fetchone()
    database.close()

    assert {
        "security_question_id", "security_answer_salt", "security_answer_hash",
    }.issubset(columns)
    assert tuple(existing) == ("existing", "person@example.com", "Person")
