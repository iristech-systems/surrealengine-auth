"""Milestone 2 tests: Decoupled identities, DB-backed sessions & lockouts.

Covers sync and async parity against real embedded SurrealDB 4 (``mem://``),
including relaxed ``password_hash`` for federated users, timing-safe
``dummy_verify()``, sliding & absolute session TTLs, token rotation replay
protection, automatic revocation on password change & user deactivation,
custom ``UserBuiltin`` subclass support, and multi-worker DB lockouts.
"""

from datetime import datetime, timedelta, timezone

import pytest
from surrealengine.fields import RecordIDField

from surrealengine_auth import (
    AuthenticationError,
    LockoutError,
    LockoutRecord,
    PermissionDenied,
    SecurityEvent,
    SurrealEngineAuth,
    User,
    UserBuiltin,
    UserIdentity,
    UserSession,
    security,
)
from surrealengine_auth.service import _MEMORY_ATTEMPTS

PASSWORD = "correct horse battery staple"


# --------------------------------------------------------------------------- #
# Pure crypto & redaction helpers
# --------------------------------------------------------------------------- #


class TestSessionCryptoHelpers:
    def test_session_token_generation_and_hashing(self):
        tokens = {security.generate_session_token() for _ in range(100)}
        assert len(tokens) == 100
        tok = next(iter(tokens))
        assert len(tok) >= 40
        digest = security.hash_session_token(tok)
        assert digest == security.hash_session_token(tok)
        assert tok not in digest
        # Domain-separated from API key digests.
        assert digest != security.hash_api_key(tok)

    @pytest.mark.parametrize(
        "key",
        [
            "session_token",
            "token_hash",
            "refresh_token",
            "access_token",
            "id_token",
            "client_secret",
            "private_key",
        ],
    )
    def test_new_sensitive_keys_redacted(self, key):
        assert security.redact({key: "top-secret"}) == {key: "[REDACTED]"}


# --------------------------------------------------------------------------- #
# Relaxed password_hash & Decoupled UserIdentity (Sync + Async)
# --------------------------------------------------------------------------- #


class TestFederatedUsersAndIdentitiesSync:
    def test_federated_user_has_null_password_hash_and_runs_dummy_verify(
        self, sync_connection, monkeypatch
    ):
        fed = User.create_federated_user("fed_alice", "fed@example.com")
        assert fed.password_hash is None
        assert fed.confirmed_at is not None
        assert fed.password_needs_rehash() is False

        called = []
        real_dummy = security.dummy_verify

        def spy_dummy():
            called.append(True)
            real_dummy()

        monkeypatch.setattr(security, "dummy_verify", spy_dummy)
        assert fed.verify_password("anything") is False
        assert len(called) == 1

        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate("fed_alice", "anything")
        assert len(called) == 2

        # Setting a local password later enables password login + local identity.
        SurrealEngineAuth.change_password(fed, "brand-new-password")
        assert SurrealEngineAuth.authenticate("fed_alice", "brand-new-password").id == fed.id
        idents = SurrealEngineAuth.list_user_identities(fed)
        assert any(i.provider == "local" for i in idents)

    def test_register_and_lazy_login_backfill_local_identity(self, sync_connection):
        user, created = SurrealEngineAuth.register_user(
            "local_u", "local_u@example.com", PASSWORD
        )
        assert created
        idents = SurrealEngineAuth.list_user_identities(user)
        assert len(idents) == 1
        assert idents[0].provider == "local"

        # Simulate a legacy v0.2.x user that has no UserIdentity row yet.
        idents[0].delete_sync()
        assert SurrealEngineAuth.list_user_identities(user) == []

        # Signing in lazily recreates and touches the "local" identity.
        SurrealEngineAuth.authenticate("local_u", PASSWORD)
        restored = SurrealEngineAuth.list_user_identities(user)
        assert len(restored) == 1
        assert restored[0].provider == "local"
        assert restored[0].last_used_at is not None

    def test_link_lookup_unlink_and_redaction(self, sync_connection, user):
        assert isinstance(UserIdentity._fields["user_id"], RecordIDField)

        ident = SurrealEngineAuth.link_identity(
            user,
            "oidc:zitadel",
            "sub-12345",
            email="ALICE@Example.com",
            email_verified=True,
            provider_data={"name": "Alice", "access_token": "secret-tok"},
        )
        assert ident.email == "alice@example.com"
        assert ident.provider_data["access_token"] == "[REDACTED]"

        # Duplicate provider+subject rejected.
        with pytest.raises(ValueError, match="already linked"):
            SurrealEngineAuth.link_identity(user, "oidc:zitadel", "sub-12345")

        found_user = SurrealEngineAuth.get_user_by_identity("oidc:zitadel", "sub-12345")
        assert found_user is not None and found_user.id == user.id

        assert SurrealEngineAuth.unlink_identity(user, "oidc:zitadel", "sub-12345") is True
        assert SurrealEngineAuth.get_identity("oidc:zitadel", "sub-12345") is None
        assert SurrealEngineAuth.unlink_identity(user, "oidc:zitadel", "sub-12345") is False


class TestFederatedUsersAndIdentitiesAsync:
    @pytest.mark.asyncio
    async def test_federated_and_identities_async(self, async_connection, async_user):
        fed = await User.create_federated_user_async("fed_async", "fed_a@example.com")
        assert fed.password_hash is None
        with pytest.raises(AuthenticationError):
            await SurrealEngineAuth.authenticate_async("fed_async", "nope")

        ident = await SurrealEngineAuth.link_identity_async(
            fed, "oidc:google", "g-999", email="fed_a@example.com", email_verified=True
        )
        assert ident.provider == "oidc:google"
        resolved = await SurrealEngineAuth.get_user_by_identity_async("oidc:google", "g-999")
        assert resolved is not None and resolved.id == fed.id

        # Lazy local identity creation on async login.
        for item in await SurrealEngineAuth.list_user_identities_async(async_user):
            await item.delete()
        await SurrealEngineAuth.authenticate_async("alice", PASSWORD)
        idents = await SurrealEngineAuth.list_user_identities_async(async_user)
        assert any(i.provider == "local" and i.last_used_at is not None for i in idents)

        assert await SurrealEngineAuth.unlink_identity_async(fed, "oidc:google") is True
        assert await SurrealEngineAuth.get_identity_async("oidc:google", "g-999") is None


# --------------------------------------------------------------------------- #
# DB-backed UserSession lifecycle (Sync + Async)
# --------------------------------------------------------------------------- #


class TestUserSessionsSync:
    def test_create_validate_slide_cap_and_no_secret_leak(self, sync_connection, user):
        assert isinstance(UserSession._fields["user_id"], RecordIDField)

        created = SurrealEngineAuth.create_session(
            user,
            auth_method="local",
            mfa_verified=True,
            idle_ttl=60,
            absolute_ttl=120,
            ip_address="203.0.113.10",
            user_agent="pytest-agent",
        )
        raw_token = created["session_token"]
        assert raw_token
        assert "token_hash" not in created["session"]
        assert raw_token not in str(created["session"])

        authed_user, session = SurrealEngineAuth.authenticate_with_session(raw_token)
        assert authed_user.id == user.id
        assert session.mfa_verified is True
        assert "token_hash" not in session.to_dict()

        # Sliding TTL must never exceed absolute_expires_at.
        abs_exp = session.absolute_expires_at
        session.expires_at = datetime.now(timezone.utc) + timedelta(seconds=10)
        session.absolute_expires_at = datetime.now(timezone.utc) + timedelta(seconds=20)
        session.save_sync()
        _, touched = SurrealEngineAuth.authenticate_with_session(raw_token, touch=True)
        assert touched.expires_at <= touched.absolute_expires_at
        assert abs_exp is not None

        # Idle expiration rejects session.
        touched.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        touched.save_sync()
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate_with_session(raw_token)

        # Absolute expiration rejects session even if expires_at is in the future.
        touched.expires_at = datetime.now(timezone.utc) + timedelta(seconds=300)
        touched.absolute_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        touched.save_sync()
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate_with_session(raw_token)

    def test_rotate_invalidates_old_token_and_preserves_absolute_cap(
        self, sync_connection, user
    ):
        created = SurrealEngineAuth.create_session(user, idle_ttl=600, absolute_ttl=3600)
        old_token = created["session_token"]
        _, before = SurrealEngineAuth.authenticate_with_session(old_token, touch=False)

        rotated = SurrealEngineAuth.rotate_session(old_token)
        new_token = rotated["session_token"]
        assert new_token != old_token
        assert "token_hash" not in rotated["session"]

        # Old token is immediately invalid (replay protection).
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate_with_session(old_token)

        # New token works and keeps the original absolute_expires_at cap.
        _, after = SurrealEngineAuth.authenticate_with_session(new_token, touch=False)
        assert after.session_id == before.session_id
        assert after.absolute_expires_at == before.absolute_expires_at

    def test_org_policy_ttls_and_tenant_isolation(self, sync_connection, user):
        org_a = SurrealEngineAuth.create_organization(
            "sess-a", "Session A", session_idle_ttl=300, session_absolute_ttl=900
        )
        org_b = SurrealEngineAuth.create_organization("sess-b", "Session B")
        SurrealEngineAuth.add_org_member(org_a, user)
        SurrealEngineAuth.add_org_member(org_b, user)

        created = SurrealEngineAuth.create_session(user, org_id=org_a)
        tok = created["session_token"]
        _, session = SurrealEngineAuth.authenticate_with_session(tok, org_id=org_a)
        assert session.idle_ttl_seconds == 300

        # Session scoped to Org A cannot authenticate against Org B.
        with pytest.raises(PermissionDenied):
            SurrealEngineAuth.authenticate_with_session(tok, org_id=org_b)

        # Deactivating Org A blocks its sessions.
        SurrealEngineAuth.deactivate_organization(org_a)
        with pytest.raises(PermissionDenied):
            SurrealEngineAuth.authenticate_with_session(tok)

    def test_revoke_ownership_and_revoke_all_except_current(
        self, sync_connection, user
    ):
        bob, _ = SurrealEngineAuth.register_user("bob", "bob@example.com", PASSWORD)
        s1 = SurrealEngineAuth.create_session(user)
        s2 = SurrealEngineAuth.create_session(user)

        # Bob cannot revoke Alice's session when ownership check is passed.
        assert (
            SurrealEngineAuth.revoke_session(s1["session"]["session_id"], user=bob)
            is False
        )
        assert SurrealEngineAuth.authenticate_with_session(s1["session_token"])[0].id == user.id

        # Revoke all except s1 keeps s1 alive and kills s2.
        revoked_count = SurrealEngineAuth.revoke_all_sessions(
            user, except_session_id=s1["session"]["session_id"], reason="Logout others"
        )
        assert revoked_count == 1
        assert SurrealEngineAuth.authenticate_with_session(s1["session_token"])[0].id == user.id
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate_with_session(s2["session_token"])

        # Revoking by raw token works too.
        assert SurrealEngineAuth.revoke_session(s1["session_token"], user=user) is True
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate_with_session(s1["session_token"])

    def test_change_password_and_deactivate_revoke_sessions(
        self, sync_connection, user
    ):
        s1 = SurrealEngineAuth.create_session(user)
        s2 = SurrealEngineAuth.create_session(user)

        # Password change revokes all sessions except optional current session.
        SurrealEngineAuth.change_password(
            user,
            "new-strong-password",
            current_password=PASSWORD,
            except_session_id=s1["session"]["session_id"],
        )
        assert SurrealEngineAuth.authenticate_with_session(s1["session_token"])[0].id == user.id
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate_with_session(s2["session_token"])

        # Password change without except_session_id revokes ALL sessions.
        SurrealEngineAuth.change_password(user, "another-strong-password")
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate_with_session(s1["session_token"])

        # Deactivation revokes all active sessions.
        s3 = SurrealEngineAuth.create_session(user)
        SurrealEngineAuth.deactivate_user(user)
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate_with_session(s3["session_token"])
        assert SurrealEngineAuth.list_sessions(user, active_only=True) == []

    def test_custom_user_builtin_works_with_sessions_and_identities(
        self, sync_connection
    ):
        class CustomSessionUser(UserBuiltin):
            class Meta:
                collection = "custom_session_users"

        SurrealEngineAuth.configure_user_class(CustomSessionUser)
        SurrealEngineAuth.setup_database()

        cu, ok = SurrealEngineAuth.register_user(
            "custom_sess", "custom_sess@example.com", PASSWORD
        )
        assert ok
        s = SurrealEngineAuth.create_session(cu)
        authed, _ = SurrealEngineAuth.authenticate_with_session(s["session_token"])
        assert authed.id == cu.id
        assert len(SurrealEngineAuth.list_user_identities(cu)) == 1


class TestUserSessionsAsync:
    @pytest.mark.asyncio
    async def test_session_lifecycle_and_revocation_async(
        self, async_connection, async_user
    ):
        s1 = await SurrealEngineAuth.create_session_async(async_user)
        s2 = await SurrealEngineAuth.create_session_async(async_user)

        u, sess = await SurrealEngineAuth.authenticate_with_session_async(
            s1["session_token"]
        )
        assert u.id == async_user.id
        assert sess.session_id == s1["session"]["session_id"]

        rotated = await SurrealEngineAuth.rotate_session_async(s1["session_token"])
        with pytest.raises(AuthenticationError):
            await SurrealEngineAuth.authenticate_with_session_async(s1["session_token"])
        assert (
            await SurrealEngineAuth.authenticate_with_session_async(
                rotated["session_token"]
            )
        )[0].id == async_user.id

        # Async password change revokes all sessions.
        await SurrealEngineAuth.change_password_async(
            async_user, "async-new-password", current_password=PASSWORD
        )
        with pytest.raises(AuthenticationError):
            await SurrealEngineAuth.authenticate_with_session_async(
                rotated["session_token"]
            )
        with pytest.raises(AuthenticationError):
            await SurrealEngineAuth.authenticate_with_session_async(s2["session_token"])

        # Async deactivate_user_async revokes sessions and API keys.
        s3 = await SurrealEngineAuth.create_session_async(async_user)
        key = await SurrealEngineAuth.create_api_key_async(async_user, name="k")
        await SurrealEngineAuth.deactivate_user_async(async_user)
        with pytest.raises(AuthenticationError):
            await SurrealEngineAuth.authenticate_with_session_async(s3["session_token"])
        with pytest.raises(AuthenticationError):
            await SurrealEngineAuth.authenticate_with_api_key_async(key["api_key"])

        await SurrealEngineAuth.activate_user_async(async_user)
        assert (
            await SurrealEngineAuth.authenticate_async(
                "alice", "async-new-password"
            )
        ).id == async_user.id


# --------------------------------------------------------------------------- #
# Shared DB-backed LockoutRecord (Sync + Async)
# --------------------------------------------------------------------------- #


class TestDBBackedLockouts:
    def test_unknown_identifier_lockout_persists_across_workers_sync(
        self, sync_connection
    ):
        SurrealEngineAuth.max_attempts = 2
        for _ in range(2):
            with pytest.raises(AuthenticationError):
                SurrealEngineAuth.authenticate("ghost_worker_user", "wrong")

        # Clearing process-local memory simulates hitting a different worker!
        _MEMORY_ATTEMPTS.clear()

        # Lockout is still enforced from SurrealDB's auth_lockouts table.
        with pytest.raises(LockoutError):
            SurrealEngineAuth.authenticate("ghost_worker_user", "wrong")

        # Raw identifier is never stored in LockoutRecord.
        records = LockoutRecord.objects.all_sync()
        assert len(records) == 1
        assert "ghost_worker_user" not in str(records[0].to_dict())

        # Manual unlock clears the DB lockout.
        SurrealEngineAuth.unlock_identifier("ghost_worker_user")
        assert LockoutRecord.objects.all_sync() == []
        with pytest.raises(AuthenticationError) as exc_info:
            SurrealEngineAuth.authenticate("ghost_worker_user", "wrong")
        assert not isinstance(exc_info.value, LockoutError)

    @pytest.mark.asyncio
    async def test_unknown_identifier_lockout_persists_across_workers_async(
        self, async_connection
    ):
        SurrealEngineAuth.max_attempts = 2
        for _ in range(2):
            with pytest.raises(AuthenticationError):
                await SurrealEngineAuth.authenticate_async("ghost_async", "wrong")

        _MEMORY_ATTEMPTS.clear()

        with pytest.raises(LockoutError):
            await SurrealEngineAuth.authenticate_async("ghost_async", "wrong")

        await SurrealEngineAuth.unlock_identifier_async("ghost_async")
        assert await LockoutRecord.objects.all() == []

    def test_expired_attempt_window_resets_db_counter(self, sync_connection):
        SurrealEngineAuth.max_attempts = 2
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate("window_user", "wrong")

        rec = LockoutRecord.objects.all_sync()[0]
        rec.last_failed_at = datetime.now(timezone.utc) - timedelta(seconds=3600)
        rec.save_sync()

        # Next failure resets the stale window to 1 rather than locking at 2.
        with pytest.raises(AuthenticationError) as exc_info:
            SurrealEngineAuth.authenticate("window_user", "wrong")
        assert not isinstance(exc_info.value, LockoutError)
        refreshed = LockoutRecord.objects.all_sync()[0]
        assert refreshed.attempts == 1
