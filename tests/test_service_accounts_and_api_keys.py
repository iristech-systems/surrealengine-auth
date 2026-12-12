"""Milestone 3 tests: Upgraded API keys, IP allowlists, dual-secret rotation & ServiceAccounts.

Exercises sync and async parity against real embedded SurrealDB 4 (``mem://``),
including seamless dual-format verification of legacy v0.2.x bare UUID4 keys
alongside v0.3.0 prefixed keys, zero-downtime secret rotation, CIDR IP
allowlists, tenant binding, and non-human ServiceAccount machine identities.
"""

import pytest
from surrealengine.fields import RecordIDField

from surrealengine_auth import (
    APIKey,
    AuthenticationError,
    PermissionDenied,
    SecurityEvent,
    ServiceAccount,
    SurrealEngineAuth,
    UserBuiltin,
    security,
)

PASSWORD = "correct horse battery staple"


# --------------------------------------------------------------------------- #
# Pure security.py helpers
# --------------------------------------------------------------------------- #


class TestPrefixedKeysCIDRAndDualSecrets:
    def test_prefixed_api_key_format_and_validation(self):
        prefix, raw = security.generate_prefixed_api_key("sea_live")
        assert prefix.startswith("sea_live_")
        assert raw.startswith(prefix + "_")
        secret_part = raw[len(prefix) + 1 :]
        assert len(secret_part) == 64  # 256 bits hex

        # generate_api_key(prefix=...) delegates cleanly; no-arg stays UUID4.
        prefixed = security.generate_api_key(prefix="sea_test")
        assert prefixed.startswith("sea_test_")
        bare = security.generate_api_key()
        assert len(bare) == 36 and bare.count("-") == 4

        for bad in ("", "1bad", "BadPrefix", "a-b", "a" * 30, None):
            with pytest.raises(ValueError):
                security.generate_prefixed_api_key(bad)

    def test_ip_allowlist_normalisation_and_matching(self):
        norm = security.normalise_ip_allowlist(
            ["203.0.113.7", "10.0.0.5/8", "2001:db8::/32", "203.0.113.7/32"]
        )
        assert norm == ["203.0.113.7/32", "10.0.0.0/8", "2001:db8::/32"]

        assert security.ip_in_allowlist("203.0.113.7", norm) is True
        assert security.ip_in_allowlist("10.42.1.9", norm) is True
        assert security.ip_in_allowlist("10.42.1.9, 198.51.100.1", norm) is True
        assert security.ip_in_allowlist("2001:db8::abcd", norm) is True
        assert security.ip_in_allowlist("198.51.100.99", norm) is False
        assert security.ip_in_allowlist(None, norm) is False
        assert security.ip_in_allowlist("not-an-ip", norm) is False
        # Empty allowlist permits all callers.
        assert security.ip_in_allowlist(None, []) is True
        assert security.ip_in_allowlist("198.51.100.99", None) is True

        for bad in ("", "not-a-cidr", "999.0.0.1/24", None):
            with pytest.raises(ValueError):
                security.normalise_ip_allowlist([bad])

    def test_api_key_digests_primary_and_secondary(self):
        digests = security.api_key_digests(
            "raw-key", app_secret="sec-new", secondary_secrets=["sec-old", "sec-new"]
        )
        assert len(digests) == 2
        assert digests[0] == security.hash_api_key("raw-key", app_secret="sec-new")
        assert digests[1] == security.hash_api_key("raw-key", app_secret="sec-old")


# --------------------------------------------------------------------------- #
# Upgraded API keys, v0.2.x dual-format, secret rotation & IP allowlists
# --------------------------------------------------------------------------- #


class TestUpgradedAPIKeysSync:
    def test_prefixed_and_legacy_uuid4_keys_verify_side_by_side(
        self, sync_connection, user
    ):
        # New v0.3.0 prefixed key.
        modern = SurrealEngineAuth.create_api_key(user, name="modern", scopes=["cms:*"])
        assert modern["api_key"].startswith("sea_live_")
        assert modern["key"]["key_prefix"].startswith("sea_live_")
        assert "key_hash" not in modern["key"]

        # Legacy v0.2.x bare UUID4 key (key_prefix=None).
        legacy = SurrealEngineAuth.create_api_key(
            user, name="legacy-v02", scopes=["read"], key_prefix=None
        )
        assert len(legacy["api_key"]) == 36 and legacy["api_key"].count("-") == 4
        assert legacy["key"].get("key_prefix") is None

        # Both verify seamlessly through one lookup path.
        assert SurrealEngineAuth.authenticate_with_api_key(modern["api_key"]).id == user.id
        assert SurrealEngineAuth.authenticate_with_api_key(legacy["api_key"]).id == user.id

    def test_zero_downtime_dual_secret_rotation(self, sync_connection, user):
        SurrealEngineAuth.configure_app_secret("secret-v1", secondary_secrets=())
        k1 = SurrealEngineAuth.create_api_key(user, name="before-rotation")["api_key"]

        # Rotate to secret-v2 while keeping secret-v1 as secondary.
        SurrealEngineAuth.configure_app_secret(
            "secret-v2", secondary_secrets=["secret-v1"]
        )
        k2 = SurrealEngineAuth.create_api_key(user, name="after-rotation")["api_key"]

        # Both old and new keys verify cleanly!
        assert SurrealEngineAuth.authenticate_with_api_key(k1).id == user.id
        assert SurrealEngineAuth.authenticate_with_api_key(k2).id == user.id

        # Dropping secret-v1 retires keys signed under it while secret-v2 keeps working.
        SurrealEngineAuth.configure_app_secret("secret-v2", secondary_secrets=())
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate_with_api_key(k1)
        assert SurrealEngineAuth.authenticate_with_api_key(k2).id == user.id

    def test_ip_allowlist_and_org_binding_enforcement(self, sync_connection, user):
        org_a = SurrealEngineAuth.create_organization("key-org-a", "Key Org A")
        org_b = SurrealEngineAuth.create_organization("key-org-b", "Key Org B")
        SurrealEngineAuth.add_org_member(org_a, user)
        SurrealEngineAuth.add_org_member(org_b, user)

        created = SurrealEngineAuth.create_api_key(
            user,
            name="restricted",
            scopes=["cms:posts:*"],
            org_id=org_a,
            allowed_ips=["10.0.0.0/8", "203.0.113.5"],
        )
        raw = created["api_key"]

        # Allowed IP + bound org succeeds.
        principal, key = SurrealEngineAuth.authenticate_api_key_context(
            raw,
            ip_address="10.20.30.40",
            org_id=org_a,
            required_scopes=["cms:posts:write"],
        )
        assert principal.id == user.id
        assert key.key_prefix == created["key"]["key_prefix"]

        # Disallowed IP raises PermissionDenied and audits api_key_ip_denied.
        with pytest.raises(PermissionDenied, match="IP address"):
            SurrealEngineAuth.authenticate_with_api_key(
                raw, ip_address="198.51.100.7"
            )
        with pytest.raises(PermissionDenied, match="IP address"):
            SurrealEngineAuth.authenticate_with_api_key(raw, ip_address=None)

        ip_events = SecurityEvent.objects.filter_sync(
            event_type="api_key_ip_denied", org_id=org_a.id
        ).all_sync()
        assert len(ip_events) == 2

        # Cross-tenant org_id mismatch rejected even though user belongs to org_b!
        with pytest.raises(PermissionDenied, match="different organization"):
            SurrealEngineAuth.authenticate_with_api_key(
                raw, ip_address="203.0.113.5", org_id=org_b
            )

        # Deactivating bound org_a rejects the key even when org_id is omitted.
        SurrealEngineAuth.deactivate_organization(org_a)
        with pytest.raises(PermissionDenied, match="not active"):
            SurrealEngineAuth.authenticate_with_api_key(
                raw, ip_address="203.0.113.5"
            )


# --------------------------------------------------------------------------- #
# Service Accounts (Sync + Async)
# --------------------------------------------------------------------------- #


class TestServiceAccountsSync:
    def test_service_account_lifecycle_keys_and_tenant_isolation(
        self, sync_connection, user
    ):
        assert isinstance(ServiceAccount._fields["created_by"], RecordIDField)

        org_a = SurrealEngineAuth.create_organization("sa-a", "SA A")
        org_b = SurrealEngineAuth.create_organization("sa-b", "SA B")

        sa_a = SurrealEngineAuth.create_service_account(
            "ci-deployer",
            org_id=org_a,
            description="Org A CI bot",
            scopes=["cms:posts:*", "media:read"],
            roles=["deployer"],
            created_by=user,
        )
        # Same name in Org B and global is allowed without collision.
        sa_b = SurrealEngineAuth.create_service_account(
            "ci-deployer", org_id=org_b, scopes=["billing:read"]
        )
        sa_global = SurrealEngineAuth.create_service_account(
            "global-metrics", scopes=["metrics:read"]
        )
        assert sa_a.id != sa_b.id
        assert sa_global.org_id is None

        # Duplicate in same org scope rejected.
        with pytest.raises(ValueError, match="already exists"):
            SurrealEngineAuth.create_service_account("ci-deployer", org_id=org_a)

        # Requesting scopes exceeding the service account's grant is refused.
        with pytest.raises(PermissionDenied, match="exceed service account grant"):
            SurrealEngineAuth.create_service_account_api_key(
                sa_a, "escalated", scopes=["cms:posts:read", "billing:write"]
            )

        # Valid service account key with IP restriction.
        issued = SurrealEngineAuth.create_service_account_api_key(
            sa_a,
            "deploy-key",
            scopes=["cms:posts:write"],
            allowed_ips=["192.0.2.0/24"],
            actor_user_id=user.id,
        )
        raw = issued["api_key"]
        assert raw.startswith("sea_sa_")
        assert "key_hash" not in issued["key"]
        assert issued["service_account"]["name"] == "ci-deployer"

        # Authenticates and returns ServiceAccount with service_account audit actor_type.
        principal = SurrealEngineAuth.authenticate_with_api_key(
            raw,
            ip_address="192.0.2.55",
            required_scopes=["cms:posts:write"],
            org_id=org_a,
        )
        assert isinstance(principal, ServiceAccount)
        assert principal.id == sa_a.id

        events = SecurityEvent.objects.filter_sync(
            event_type="api_key_authentication_succeeded", org_id=org_a.id
        ).all_sync()
        assert len(events) == 1
        assert events[0].actor_type == "service_account"

        # Cross-tenant mismatch rejected.
        with pytest.raises(PermissionDenied):
            SurrealEngineAuth.authenticate_with_api_key(
                raw, ip_address="192.0.2.55", org_id=org_b
            )

        # Missing scope rejected.
        with pytest.raises(PermissionDenied, match="cms:posts:delete"):
            SurrealEngineAuth.authenticate_with_api_key(
                raw, ip_address="192.0.2.55", required_scopes=["cms:posts:delete"]
            )

        # Listing service accounts respects org scope.
        assert [s.id for s in SurrealEngineAuth.list_service_accounts(org_id=org_a)] == [
            sa_a.id
        ]
        assert [s.id for s in SurrealEngineAuth.list_service_accounts(org_id=None)] == [
            sa_global.id
        ]

        # Deactivating the service account immediately revokes its active keys!
        SurrealEngineAuth.deactivate_service_account(sa_a, actor_user_id=user.id)
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate_with_api_key(raw, ip_address="192.0.2.55")
        assert sa_a.get_active_api_keys() == []

        # Cannot issue keys while inactive.
        with pytest.raises(PermissionDenied):
            SurrealEngineAuth.create_service_account_api_key(sa_a, "blocked")

        # Reactivating allows issuing fresh keys (old revoked key stays dead).
        SurrealEngineAuth.activate_service_account(sa_a)
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate_with_api_key(raw, ip_address="192.0.2.55")
        fresh = SurrealEngineAuth.create_service_account_api_key(sa_a, "fresh-key")
        assert (
            SurrealEngineAuth.authenticate_with_api_key(fresh["api_key"]).id == sa_a.id
        )
        assert (
            SurrealEngineAuth.revoke_service_account_api_key(
                sa_a, fresh["key"]["key_id"]
            )
            is True
        )
        with pytest.raises(AuthenticationError):
            SurrealEngineAuth.authenticate_with_api_key(fresh["api_key"])

    def test_custom_user_builtin_as_service_account_creator(self, sync_connection):
        class CustomOwner(UserBuiltin):
            class Meta:
                collection = "custom_sa_owners"

        SurrealEngineAuth.configure_user_class(CustomOwner)
        SurrealEngineAuth.setup_database()
        owner, ok = SurrealEngineAuth.register_user(
            "sa_owner", "sa_owner@example.com", PASSWORD
        )
        assert ok
        sa = SurrealEngineAuth.create_service_account("custom-bot", created_by=owner)
        assert sa.created_by == owner.id


class TestUpgradedAPIKeysAndServiceAccountsAsync:
    @pytest.mark.asyncio
    async def test_dual_secret_ip_allowlist_and_service_account_async(
        self, async_connection, async_user
    ):
        org_a = await SurrealEngineAuth.create_organization_async("asa-a", "ASA A")
        org_b = await SurrealEngineAuth.create_organization_async("asa-b", "ASA B")
        await SurrealEngineAuth.add_org_member_async(org_a, async_user)

        # Dual-secret rotation + legacy UUID4 key async.
        SurrealEngineAuth.configure_app_secret("async-v1", secondary_secrets=())
        legacy_key = (
            await SurrealEngineAuth.create_api_key_async(
                async_user, name="legacy-async", key_prefix=None
            )
        )["api_key"]
        SurrealEngineAuth.configure_app_secret(
            "async-v2", secondary_secrets=["async-v1"]
        )
        modern_key = (
            await SurrealEngineAuth.create_api_key_async(
                async_user,
                name="modern-async",
                org_id=org_a,
                allowed_ips=["10.0.0.0/8"],
                scopes=["cms:*"],
            )
        )["api_key"]

        assert (
            await SurrealEngineAuth.authenticate_with_api_key_async(legacy_key)
        ).id == async_user.id
        assert (
            await SurrealEngineAuth.authenticate_with_api_key_async(
                modern_key,
                ip_address="10.1.1.1",
                org_id=org_a,
                required_scopes=["cms:posts:edit"],
            )
        ).id == async_user.id
        with pytest.raises(PermissionDenied):
            await SurrealEngineAuth.authenticate_with_api_key_async(
                modern_key, ip_address="198.51.100.1", org_id=org_a
            )

        # ServiceAccount async CRUD + key auth + deactivation.
        sa = await SurrealEngineAuth.create_service_account_async(
            "async-worker",
            org_id=org_a,
            scopes=["jobs:*"],
            created_by=async_user,
        )
        await SurrealEngineAuth.update_service_account_async(
            sa, description="Updated async worker"
        )
        loaded = await SurrealEngineAuth.get_service_account_async(
            "async-worker", org_id=org_a
        )
        assert loaded is not None and loaded.description == "Updated async worker"

        sa_key = await SurrealEngineAuth.create_service_account_api_key_async(
            sa, "worker-key", scopes=["jobs:run"], allowed_ips=["10.0.0.0/8"]
        )
        principal, key_obj = await SurrealEngineAuth.authenticate_api_key_context_async(
            sa_key["api_key"],
            ip_address="10.9.9.9",
            org_id=org_a,
            required_scopes=["jobs:run"],
        )
        assert isinstance(principal, ServiceAccount)
        assert principal.id == sa.id
        assert key_obj.key_prefix.startswith("sea_sa_")

        with pytest.raises(PermissionDenied):
            await SurrealEngineAuth.authenticate_with_api_key_async(
                sa_key["api_key"], ip_address="10.9.9.9", org_id=org_b
            )

        await SurrealEngineAuth.deactivate_service_account_async(sa)
        with pytest.raises(AuthenticationError):
            await SurrealEngineAuth.authenticate_with_api_key_async(
                sa_key["api_key"], ip_address="10.9.9.9"
            )
