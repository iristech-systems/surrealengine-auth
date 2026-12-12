"""Milestone 1 tests: Multi-tenancy, RBAC, wildcard scopes, and audit fields.

Exercises both sync and async paths against real embedded SurrealDB 4 (``mem://``),
including strict tenant isolation, custom ``UserBuiltin`` subclass support, and
backwards compatibility with v0.2.x single-tenant usage.
"""

import pytest
from surrealengine.fields import RecordIDField

from surrealengine_auth import (
    APIKey,
    Organization,
    OrgMembership,
    PermissionDenied,
    Role,
    SecurityEvent,
    SurrealEngineAuth,
    UserBuiltin,
    security,
)

PASSWORD = "correct horse battery staple"


# --------------------------------------------------------------------------- #
# Pure security.py permission, scope, slug, and domain helpers
# --------------------------------------------------------------------------- #


class TestWildcardPermissionsAndScopes:
    @pytest.mark.parametrize(
        "granted,required,expected",
        [
            ("*", "read", True),
            ("*", "cms:posts:delete", True),
            ("read", "read", True),
            ("read", "write", False),
            ("cms:*", "cms:read", True),
            ("cms:*", "cms:posts:write", True),
            ("cms:*", "cms:posts:comments:delete", True),
            # Segment-boundary safety: must not match prefixes or bare parent.
            ("cms:*", "cms_admin:read", False),
            ("cms:*", "cms", False),
            ("cms:posts:*", "cms:posts:read", True),
            ("cms:posts:*", "cms:pages:read", False),
            # Interior single-segment wildcard.
            ("cms:*:read", "cms:posts:read", True),
            ("cms:*:read", "cms:pages:read", True),
            ("cms:*:read", "cms:posts:write", False),
            ("cms:*:read", "cms:posts:comments:read", False),
            # Invalid inputs fail closed.
            ("", "read", False),
            ("*", "", False),
            ("cms:", "cms:read", False),
            (":read", ":read", False),
            ("cms::read", "cms::read", False),
            ("cms: read", "cms: read", False),
            (None, "read", False),
            ("read", None, False),
        ],
    )
    def test_permission_matches(self, granted, required, expected):
        assert security.permission_matches(granted, required) is expected
        assert security.scope_matches(granted, required) is expected

    def test_collection_helpers(self):
        granted = ["cms:posts:*", "media:read"]
        assert security.has_permission(granted, "cms:posts:publish") is True
        assert security.has_permission(granted, "cms:pages:read") is False
        assert security.has_all_permissions(
            granted, ["cms:posts:read", "media:read"]
        ) is True
        assert security.has_all_permissions(granted, []) is True
        assert security.has_all_permissions(
            granted, ["cms:posts:read", "media:write"]
        ) is False
        assert security.has_any_permission(
            granted, ["media:write", "media:read"]
        ) is True
        assert security.has_any_permission(granted, []) is False
        assert security.missing_scopes(
            granted, ["cms:posts:edit", "media:write", "billing:read"]
        ) == ["media:write", "billing:read"]

    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("acme", "acme"),
            ("  Acme-Corp-01  ", "acme-corp-01"),
            ("a", "a"),
        ],
    )
    def test_normalise_slug_valid(self, raw, expected):
        assert security.normalise_slug(raw) == expected

    @pytest.mark.parametrize(
        "bad",
        ["", "   ", "-acme", "acme-", "acme corp", "acme_corp", "a" * 64, None],
    )
    def test_normalise_slug_invalid(self, bad):
        with pytest.raises(ValueError):
            security.normalise_slug(bad)

    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("Acme.COM", "acme.com"),
            (" sub.acme.example.com. ", "sub.acme.example.com"),
        ],
    )
    def test_normalise_domain_valid(self, raw, expected):
        assert security.normalise_domain(raw) == expected

    @pytest.mark.parametrize(
        "bad",
        ["", "localhost", "https://acme.com", "acme.com/path", "-bad.com", None],
    )
    def test_normalise_domain_invalid(self, bad):
        with pytest.raises(ValueError):
            security.normalise_domain(bad)


# --------------------------------------------------------------------------- #
# Organizations, Roles, Memberships, and Permission Enforcement (Sync)
# --------------------------------------------------------------------------- #


class TestOrganizationsSync:
    def test_create_lookup_update_and_lifecycle(self, sync_connection, user):
        org = SurrealEngineAuth.create_organization(
            "Acme-Corp",
            "Acme Corporation",
            verified_domains=["Acme.COM", "acme.com", "sub.acme.com."],
            require_mfa=True,
            session_idle_ttl=1800,
            session_absolute_ttl=86400,
            allowed_auth_methods=["local", "oidc:zitadel"],
            actor_user_id=user.id,
        )
        assert org.slug == "acme-corp"
        assert org.verified_domains == ["acme.com", "sub.acme.com"]
        assert org.require_mfa is True
        assert org.session_idle_ttl == 1800
        assert org.session_absolute_ttl == 86400
        assert org.allowed_auth_methods == ["local", "oidc:zitadel"]

        # Lookup by ID, slug, domain, and email discovery.
        assert SurrealEngineAuth.get_organization(org.id).slug == "acme-corp"
        assert SurrealEngineAuth.get_organization("acme-corp").id == org.id
        assert SurrealEngineAuth.get_organization_by_slug("ACME-CORP").id == org.id
        assert SurrealEngineAuth.get_organization_by_domain("ACME.COM").id == org.id
        assert (
            SurrealEngineAuth.discover_organization_for_email("bob@sub.acme.com").id
            == org.id
        )
        assert (
            SurrealEngineAuth.discover_organization_for_email("bob@other.com") is None
        )

        # Duplicate slug rejected.
        with pytest.raises(ValueError, match="already exists"):
            SurrealEngineAuth.create_organization("acme-corp", "Duplicate")

        # Update allowed settings and reject protected fields.
        SurrealEngineAuth.update_organization(
            org, name="Acme Inc", require_mfa=False, actor_user_id=user.id
        )
        assert SurrealEngineAuth.get_organization("acme-corp").name == "Acme Inc"
        assert SurrealEngineAuth.get_organization("acme-corp").require_mfa is False

        with pytest.raises(PermissionDenied):
            SurrealEngineAuth.update_organization(org, is_active=False)

        # Deactivation hides org from domain discovery and active_only lists.
        SurrealEngineAuth.deactivate_organization(org, actor_user_id=user.id)
        assert SurrealEngineAuth.get_organization_by_domain("acme.com") is None
        assert SurrealEngineAuth.list_organizations(active_only=True) == []
        assert len(SurrealEngineAuth.list_organizations(active_only=False)) == 1

        SurrealEngineAuth.activate_organization(org, actor_user_id=user.id)
        assert SurrealEngineAuth.get_organization_by_domain("acme.com").id == org.id

        # Audit events recorded with org_id and actor_type.
        events = SecurityEvent.objects.filter_sync(org_id=org.id).all_sync()
        types = {e.event_type for e in events}
        assert {
            "org_created",
            "org_updated",
            "org_deactivated",
            "org_activated",
        }.issubset(types)
        assert all(e.actor_type == "user" for e in events)


class TestRolesAndTenancyIsolationSync:
    def test_global_and_org_scoped_roles_coexist_without_collision(
        self, sync_connection
    ):
        org_a = SurrealEngineAuth.create_organization("org-a", "Org A")
        org_b = SurrealEngineAuth.create_organization("org-b", "Org B")

        global_editor = SurrealEngineAuth.create_role(
            "editor", ["cms:posts:read"], is_system=True
        )
        a_editor = SurrealEngineAuth.create_role(
            "editor", ["cms:posts:*"], org_id=org_a.id
        )
        b_editor = SurrealEngineAuth.create_role(
            "editor", ["billing:read"], org_id=org_b.id
        )

        assert global_editor.org_id is None
        assert SurrealEngineAuth.get_role("editor", org_id=None).permissions == [
            "cms:posts:read"
        ]
        assert SurrealEngineAuth.get_role("editor", org_id=org_a).permissions == [
            "cms:posts:*"
        ]
        assert SurrealEngineAuth.get_role("editor", org_id=org_b).permissions == [
            "billing:read"
        ]

        # Duplicate in same scope fails.
        with pytest.raises(ValueError, match="already exists"):
            SurrealEngineAuth.create_role("editor", ["x"], org_id=org_a.id)

        # System role cannot be deleted; custom role can.
        with pytest.raises(PermissionDenied):
            SurrealEngineAuth.delete_role(global_editor)
        assert SurrealEngineAuth.delete_role(b_editor) is True
        assert SurrealEngineAuth.get_role("editor", org_id=org_b) is None

        # Role listing respects org boundary and include_global.
        a_only = SurrealEngineAuth.list_roles(org_id=org_a, include_global=False)
        assert [r.id for r in a_only] == [a_editor.id]
        a_with_global = SurrealEngineAuth.list_roles(org_id=org_a, include_global=True)
        assert {r.id for r in a_with_global} == {a_editor.id, global_editor.id}

    def test_strict_tenant_isolation_and_permission_enforcement(
        self, sync_connection, user
    ):
        org_a = SurrealEngineAuth.create_organization("tenant-a", "Tenant A")
        org_b = SurrealEngineAuth.create_organization("tenant-b", "Tenant B")

        SurrealEngineAuth.create_role("viewer", ["cms:posts:read"])  # global
        SurrealEngineAuth.create_role(
            "cms-admin", ["cms:*"], org_id=org_a.id
        )  # org A only
        # Override global "viewer" inside org A only.
        SurrealEngineAuth.create_role(
            "viewer", ["cms:posts:read", "cms:drafts:read"], org_id=org_a.id
        )

        # Alice is cms-admin + viewer in Org A, and only has viewer in Org B
        # (plus we even list "cms-admin" on Org B to prove Org A's role never leaks!).
        SurrealEngineAuth.add_org_member(
            org_a, user, roles=["cms-admin", "viewer"], permissions=["media:upload"]
        )
        SurrealEngineAuth.add_org_member(org_b, user, roles=["cms-admin", "viewer"])

        # Org A: wildcard cms:* + org-A viewer override + direct grant.
        assert SurrealEngineAuth.has_permission(
            user, "cms:posts:delete", org_id=org_a
        ) is True
        assert SurrealEngineAuth.has_permission(
            user, "cms:drafts:read", org_id=org_a
        ) is True
        assert SurrealEngineAuth.has_permission(
            user, "media:upload", org_id=org_a
        ) is True
        assert SurrealEngineAuth.has_permission(
            user, "billing:charge", org_id=org_a
        ) is False

        # Org B: global viewer applies, but Org A's cms-admin and viewer override DO NOT leak!
        assert SurrealEngineAuth.has_permission(
            user, "cms:posts:read", org_id=org_b
        ) is True
        assert SurrealEngineAuth.has_permission(
            user, "cms:posts:delete", org_id=org_b
        ) is False
        assert SurrealEngineAuth.has_permission(
            user, "cms:drafts:read", org_id=org_b
        ) is False
        assert SurrealEngineAuth.has_permission(
            user, "media:upload", org_id=org_b
        ) is False

        # require_permission raises PermissionDenied and audits with org_id + actor_type.
        with pytest.raises(PermissionDenied):
            SurrealEngineAuth.require_permission(
                user, "cms:posts:delete", org_id=org_b, ip_address="198.51.100.5"
            )
        denied = SecurityEvent.objects.filter_sync(
            event_type="permission_denied", org_id=org_b.id
        ).all_sync()
        assert len(denied) == 1
        assert denied[0].actor_type == "user"
        assert denied[0].details["permission"] == "cms:posts:delete"

        # Deactivating org or membership immediately denies permissions.
        SurrealEngineAuth.deactivate_organization(org_a)
        assert SurrealEngineAuth.has_permission(
            user, "cms:posts:delete", org_id=org_a
        ) is False
        SurrealEngineAuth.activate_organization(org_a)
        assert SurrealEngineAuth.has_permission(
            user, "cms:posts:delete", org_id=org_a
        ) is True

        SurrealEngineAuth.update_org_member(org_a, user, is_active=False)
        assert SurrealEngineAuth.has_permission(
            user, "cms:posts:delete", org_id=org_a
        ) is False

    def test_global_admin_isolation_default_and_opt_in(self, sync_connection):
        admin, ok = SurrealEngineAuth.register_user(
            "superadmin", "super@example.com", PASSWORD, is_admin=True
        )
        assert ok
        org = SurrealEngineAuth.create_organization("isolated", "Isolated Org")

        # Without org_id, global admin has wildcard access.
        assert SurrealEngineAuth.has_permission(admin, "anything:here") is True
        # With org_id, strict tenant isolation applies by default.
        assert SurrealEngineAuth.has_permission(
            admin, "cms:posts:read", org_id=org
        ) is False
        # Explicit opt-in allows platform superadmin override.
        assert SurrealEngineAuth.has_permission(
            admin, "cms:posts:read", org_id=org, allow_global_admin=True
        ) is True

    def test_membership_role_assignment_revocation_and_removal(
        self, sync_connection, user
    ):
        org = SurrealEngineAuth.create_organization("team", "Team")
        SurrealEngineAuth.create_role("writer", ["cms:posts:write"], org_id=org.id)
        SurrealEngineAuth.add_org_member(org, user)

        # Duplicate membership rejected.
        with pytest.raises(ValueError, match="already a member"):
            SurrealEngineAuth.add_org_member(org, user)

        assert SurrealEngineAuth.has_permission(
            user, "cms:posts:write", org_id=org
        ) is False

        SurrealEngineAuth.assign_role(org, user, "writer")
        assert SurrealEngineAuth.has_permission(
            user, "cms:posts:write", org_id=org
        ) is True

        orgs = SurrealEngineAuth.list_user_organizations(user)
        assert [o.id for o in orgs] == [org.id]
        assert len(SurrealEngineAuth.list_org_members(org)) == 1

        SurrealEngineAuth.revoke_role(org, user, "writer")
        assert SurrealEngineAuth.has_permission(
            user, "cms:posts:write", org_id=org
        ) is False

        assert SurrealEngineAuth.remove_org_member(org, user) is True
        assert SurrealEngineAuth.remove_org_member(org, user) is False
        assert SurrealEngineAuth.list_user_organizations(user) == []

    def test_custom_user_builtin_subclass_works_with_org_memberships(
        self, sync_connection
    ):
        assert isinstance(OrgMembership._fields["user_id"], RecordIDField)

        class TenantUser(UserBuiltin):
            class Meta:
                collection = "custom_tenant_users"

        SurrealEngineAuth.configure_user_class(TenantUser)
        SurrealEngineAuth.setup_database()

        custom_user, created = SurrealEngineAuth.register_user(
            "custom_alice", "custom_alice@example.com", PASSWORD
        )
        assert created
        org = SurrealEngineAuth.create_organization("custom-org", "Custom Org")
        SurrealEngineAuth.create_role("owner", ["*"], org_id=org.id)
        SurrealEngineAuth.add_org_member(org, custom_user, roles=["owner"])

        assert SurrealEngineAuth.has_permission(
            custom_user, "cms:settings:edit", org_id=org
        ) is True
        assert SurrealEngineAuth.authenticate(
            "custom_alice", PASSWORD, org_id=org
        ).id == custom_user.id


class TestOptInTenantAndScopeEnforcementSync:
    def test_authenticate_enforces_optional_org_membership(
        self, sync_connection, user
    ):
        org_a = SurrealEngineAuth.create_organization("alpha", "Alpha")
        org_b = SurrealEngineAuth.create_organization("beta", "Beta")
        SurrealEngineAuth.add_org_member(org_a, user)

        # Single-tenant default (org_id=None) keeps working unchanged.
        assert SurrealEngineAuth.authenticate("alice", PASSWORD).id == user.id

        # Member of org A succeeds and stamps org_id on SecurityEvent.
        authed = SurrealEngineAuth.authenticate("alice", PASSWORD, org_id=org_a.slug)
        assert authed.id == user.id
        events = SecurityEvent.objects.filter_sync(
            event_type="user_authenticated", org_id=org_a.id
        ).all_sync()
        assert len(events) == 1

        # Non-member of org B is denied with PermissionDenied.
        with pytest.raises(PermissionDenied):
            SurrealEngineAuth.authenticate("alice", PASSWORD, org_id=org_b)

        # Deactivated org A is denied.
        SurrealEngineAuth.deactivate_organization(org_a)
        with pytest.raises(PermissionDenied):
            SurrealEngineAuth.authenticate("alice", PASSWORD, org_id=org_a)

    def test_api_key_enforces_wildcard_scopes_and_optional_org(
        self, sync_connection, user
    ):
        org = SurrealEngineAuth.create_organization("acme", "Acme")
        other = SurrealEngineAuth.create_organization("other", "Other")
        SurrealEngineAuth.add_org_member(org, user)

        created = SurrealEngineAuth.create_api_key(
            user, name="cms-bot", scopes=["cms:posts:*", "media:read"]
        )
        raw_key = created["api_key"]
        key_obj = SurrealEngineAuth.get_api_key(created["key"]["key_id"])
        assert key_obj.has_scope("cms:posts:publish") is True
        assert key_obj.has_scope("cms:pages:read") is False
        assert key_obj.has_scopes(["cms:posts:read", "media:read"]) is True
        assert key_obj.has_scopes(["cms:posts:read", "media:write"]) is False

        # Without required_scopes (v0.2.x default) succeeds.
        assert SurrealEngineAuth.authenticate_with_api_key(raw_key).id == user.id

        # Matching wildcard scopes + active org membership succeeds.
        assert (
            SurrealEngineAuth.authenticate_with_api_key(
                raw_key,
                required_scopes=["cms:posts:delete", "media:read"],
                org_id=org,
            ).id
            == user.id
        )

        # Missing scope raises PermissionDenied and audits scope_denied.
        with pytest.raises(PermissionDenied, match="media:write"):
            SurrealEngineAuth.authenticate_with_api_key(
                raw_key, required_scopes=["cms:posts:read", "media:write"]
            )
        denied = SecurityEvent.objects.filter_sync(
            event_type="scope_denied", user_id=user.id
        ).all_sync()
        assert len(denied) == 1
        assert denied[0].details["missing_scopes"] == ["media:write"]

        # Non-member org raises PermissionDenied.
        with pytest.raises(PermissionDenied):
            SurrealEngineAuth.authenticate_with_api_key(raw_key, org_id=other)


# --------------------------------------------------------------------------- #
# Full Async Parity Tests
# --------------------------------------------------------------------------- #


class TestTenancyAndRBACAsync:
    @pytest.mark.asyncio
    async def test_org_role_membership_and_isolation_async(
        self, async_connection, async_user
    ):
        org_a = await SurrealEngineAuth.create_organization_async(
            "async-a",
            "Async A",
            verified_domains=["async-a.example.com"],
            require_mfa=True,
            actor_user_id=async_user.id,
        )
        org_b = await SurrealEngineAuth.create_organization_async(
            "async-b", "Async B"
        )

        assert (
            await SurrealEngineAuth.discover_organization_for_email_async(
                "alice@async-a.example.com"
            )
        ).id == org_a.id

        await SurrealEngineAuth.create_role_async("viewer", ["cms:posts:read"])
        await SurrealEngineAuth.create_role_async(
            "editor", ["cms:*"], org_id=org_a.id
        )

        await SurrealEngineAuth.add_org_member_async(
            org_a, async_user, roles=["editor"]
        )
        await SurrealEngineAuth.add_org_member_async(
            org_b, async_user, roles=["editor", "viewer"]
        )

        # Org A has cms:*, Org B only gets global viewer (not Org A's editor).
        assert (
            await SurrealEngineAuth.has_permission_async(
                async_user, "cms:posts:delete", org_id=org_a
            )
            is True
        )
        assert (
            await SurrealEngineAuth.has_permission_async(
                async_user, "cms:posts:read", org_id=org_b
            )
            is True
        )
        assert (
            await SurrealEngineAuth.has_permission_async(
                async_user, "cms:posts:delete", org_id=org_b
            )
            is False
        )

        with pytest.raises(PermissionDenied):
            await SurrealEngineAuth.require_permission_async(
                async_user, "cms:posts:delete", org_id=org_b
            )

        # Role assignment / revocation / removal async.
        await SurrealEngineAuth.create_role_async(
            "publisher", ["cms:posts:publish"], org_id=org_b.id
        )
        await SurrealEngineAuth.assign_role_async(org_b, async_user, "publisher")
        assert (
            await SurrealEngineAuth.has_permission_async(
                async_user, "cms:posts:publish", org_id=org_b
            )
            is True
        )
        await SurrealEngineAuth.revoke_role_async(org_b, async_user, "publisher")
        assert (
            await SurrealEngineAuth.has_permission_async(
                async_user, "cms:posts:publish", org_id=org_b
            )
            is False
        )

        orgs = await SurrealEngineAuth.list_user_organizations_async(async_user)
        assert {o.id for o in orgs} == {org_a.id, org_b.id}

        assert await SurrealEngineAuth.remove_org_member_async(org_b, async_user)
        assert [
            o.id
            for o in await SurrealEngineAuth.list_user_organizations_async(async_user)
        ] == [org_a.id]

    @pytest.mark.asyncio
    async def test_opt_in_tenant_auth_and_api_key_scopes_async(
        self, async_connection, async_user
    ):
        org_a = await SurrealEngineAuth.create_organization_async("api-a", "API A")
        org_b = await SurrealEngineAuth.create_organization_async("api-b", "API B")
        await SurrealEngineAuth.add_org_member_async(org_a, async_user)

        # Password auth with opt-in org_id.
        assert (
            await SurrealEngineAuth.authenticate_async(
                "alice", PASSWORD, org_id=org_a
            )
        ).id == async_user.id
        with pytest.raises(PermissionDenied):
            await SurrealEngineAuth.authenticate_async(
                "alice", PASSWORD, org_id=org_b
            )

        # API key auth with required_scopes + org_id.
        created = await SurrealEngineAuth.create_api_key_async(
            async_user, name="async-key", scopes=["cms:*"]
        )
        raw_key = created["api_key"]
        assert (
            await SurrealEngineAuth.authenticate_with_api_key_async(
                raw_key, required_scopes=["cms:posts:write"], org_id=org_a
            )
        ).id == async_user.id

        with pytest.raises(PermissionDenied, match="billing:read"):
            await SurrealEngineAuth.authenticate_with_api_key_async(
                raw_key, required_scopes=["billing:read"], org_id=org_a
            )

        with pytest.raises(PermissionDenied):
            await SurrealEngineAuth.authenticate_with_api_key_async(
                raw_key, org_id=org_b
            )
