"""SurrealEngine 2.2 / SurrealDB 4 schema convergence tests (sync + async).

SurrealDB 4 (compatibility level 4) enforces explicit ``MIGRATE EXISTING ROWS``
clauses whenever ``DEFINE FIELD OVERWRITE`` tightens or adds a non-optional
field on a populated ``SCHEMAFULL`` table, and requires temporarily removing
any index that reads a migrated field. These tests verify both sync and async
paths against the real embedded ``mem://`` engine.
"""

import hashlib
import secrets

import pytest
import pytest_asyncio
from surrealengine import create_connection

from surrealengine_auth.models import SecurityEvent, User
from surrealengine_auth.service import SurrealEngineAuth

PASSWORD = "correct horse battery staple"

LEGACY_SCHEMA_STATEMENTS = [
    "DEFINE TABLE user SCHEMALESS",
    "DEFINE FIELD username ON user TYPE option<string>",
    "DEFINE FIELD email ON user TYPE option<string>",
    "DEFINE FIELD password_hash ON user TYPE option<string>",
    "DEFINE FIELD salt ON user TYPE option<string>",
    "DEFINE FIELD is_active ON user TYPE option<bool>",
    "DEFINE FIELD is_admin ON user TYPE option<bool>",
    "DEFINE FIELD metadata ON user TYPE option<object>",
    "DEFINE INDEX legacy_username ON user FIELDS username UNIQUE",
    "DEFINE INDEX legacy_email ON user FIELDS email UNIQUE",
    "DEFINE TABLE security_event SCHEMALESS",
    "DEFINE FIELD user_id ON security_event TYPE option<string>",
]


def _legacy_pbkdf2(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt.encode("utf-8"), 100_000
    ).hex()


@pytest_asyncio.fixture
async def async_legacy_db():
    conn = create_connection(
        "mem://", "auth_test", "async_legacy_v4", async_mode=True, make_default=True
    )
    await conn.connect()
    for stmt in LEGACY_SCHEMA_STATEMENTS:
        await conn.query(stmt)

    salt = secrets.token_hex(16)
    await conn.query(
        "CREATE user SET username = 'legacy_async', "
        "email = 'legacy_async@example.com', "
        f"password_hash = '{_legacy_pbkdf2(PASSWORD, salt)}', "
        f"salt = '{salt}', is_active = true, is_admin = false"
    )
    await conn.query(
        "CREATE security_event SET event_type = 'login_success', "
        "user_id = 'user:legacy_async'"
    )
    yield conn
    await conn.disconnect()


class TestSurrealDB4ConvergenceSync:
    def test_setup_database_is_idempotent_on_populated_tables(self, user):
        SurrealEngineAuth.create_api_key(user, name="existing")
        SurrealEngineAuth.setup_database()
        SurrealEngineAuth.setup_database()

        loaded = SurrealEngineAuth.get_user_by_username("alice")
        assert loaded is not None
        assert loaded.email == "alice@example.com"


class TestSurrealDB4ConvergenceAsync:
    @pytest.mark.asyncio
    async def test_setup_database_async_is_idempotent_on_populated_tables(
        self, async_user
    ):
        await SurrealEngineAuth.create_api_key_async(async_user, name="existing")
        await SurrealEngineAuth.setup_database_async()
        await SurrealEngineAuth.setup_database_async()

        loaded = await SurrealEngineAuth.get_user_by_username_async("alice")
        assert loaded is not None
        assert loaded.email == "alice@example.com"

    @pytest.mark.asyncio
    async def test_converges_populated_legacy_tables_async(self, async_legacy_db):
        await SurrealEngineAuth.setup_database_async()
        # Second call must also remain a clean no-op.
        await SurrealEngineAuth.setup_database_async()

        # Legacy PBKDF2 user survives migration, logs in, and upgrades to Argon2id.
        authenticated = await SurrealEngineAuth.authenticate_async(
            "legacy_async", PASSWORD
        )
        assert authenticated.password_hash.startswith("$argon2id$")

        # Existing unique indexes were restored after field migration.
        info = await async_legacy_db.query("INFO FOR TABLE user")
        indexes = info[0]["indexes"]
        assert "legacy_username" in indexes
        assert "legacy_email" in indexes

        # Legacy audit row with string user_id was migrated cleanly, and new
        # events remain writable and queryable by RecordID and str.
        await SecurityEvent.log_event_async(
            event_type="user_updated", user_id=authenticated.id
        )
        events = await SecurityEvent.objects.filter(
            event_type="user_updated", user_id=authenticated.id
        ).all()
        assert len(events) == 1
        assert len(await SecurityEvent.objects.all()) >= 2
