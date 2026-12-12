# surrealengine-auth v0.3.0 Enhancement Plan

## 1. Baseline & Gaps (v0.2.0 -> v0.3.0)

`surrealengine-auth` v0.2.0 already nails the core crypto discipline: pure-function helpers in `security.py`, Argon2id with transparent PBKDF2-SHA256 upgrades, keyed HMAC-SHA256 API key digests, TOTP/email 2FA, `SecurityEvent` audit redaction, idempotent `DEFINE TABLE OVERWRITE ... SCHEMAFULL` convergence, pluggable `UserBuiltin` via `RecordIDField`, and real embedded `mem://` tests with sync/async parity.

To reach Zitadel-grade capability for standalone CMS installs and multi-tenant apps—without losing embedded simplicity—v0.3.0 closes six specific gaps:

1. **SurrealEngine 2.2 / SurrealDB 4 Alignment**: Align `pyproject.toml` (`surrealengine>=2.2.0,<3`, keeping `surrealdb>=3.0.0,<4` where `surrealdb-embedded==3.0.0` runs embedded `surrealdb-4.0.0`), adapt schema convergence (`_converge_table_*`) to SurrealDB 4 compatibility level 4 (`MIGRATE EXISTING ROWS`), and verify all `mem://` test fixtures cleanly against SurrealEngine 2.2 + SurrealDB 4.
2. **No Tenancy or RBAC**: Users, keys, and audit events are flat and global; API key scopes are stored but never enforced.
3. **Coupled Credentials**: Local passwords and 2FA fields live directly on `UserBuiltin` (`password_hash` is required), preventing clean federated/OIDC or multi-provider identities.
4. **No Session Lifecycle & Process-Local Lockouts**: Sessions are unmodeled, and `_MEMORY_ATTEMPTS` splits lockout counters across multi-worker deployments.
5. **No Machine Identities**: API keys belong only to human `User` records and lack prefixes, IP restrictions, or tenant scoping.
6. **No OAuth 2.1 / OIDC Layer**: No way for third-party plugins/integrations to authenticate via OAuth 2.1 (Auth Code + PKCE, Client Credentials, Refresh Rotation, JWKS) or for standalone installs to federate login to an upstream IdP (Zitadel, Keycloak, Entra ID, Google).

## 2. Target Architecture

Keep the package 100% framework-agnostic (zero web framework runtime deps). `surrealengine-auth` owns models, SurrealDB state, crypto, protocol state machines, and standard JSON payload builders (JWKS, OpenID discovery, introspection); host apps (Gobstopper, Flask, etc.) remain thin HTTP wrappers.

### Domain Model Map

| Domain | Collections | Purpose |
| --- | --- | --- |
| Tenancy & AuthZ | `organizations`, `roles`, `org_memberships` | Tenant isolation (slug, verified domains for login discovery, per-org MFA/session policy), global & org-scoped roles with wildcard permission matching (`cms:*`), and user-to-org grants. |
| Identity & Sessions | `user` (existing), `user_identities`, `user_sessions`, `auth_lockouts` | Separates login providers (`local`, `oidc:<slug>`, `webauthn`) from core `User`; adds revocable DB-backed sessions (hashed token, idle + absolute TTL, rotation, revoke-all on password change/deactivation) and shared DB-backed brute-force lockouts. |
| Machine Auth | `service_accounts`, `api_keys` (extended) | Dedicated machine identities separate from human users; prefixed high-entropy API keys (`sea_live_<id>_<secret>`), optional `org_id` + `service_account_id`, IP allowlists, enforced scopes, and dual-secret rotation. |
| OAuth 2.1 Provider | `signing_keys`, `oauth_clients`, `oauth_auth_codes`, `oauth_refresh_tokens` | Asymmetric JWT signing (EdDSA/Ed25519 default, RS256 option) with encrypted-at-rest private keys and multi-key JWKS rotation; mandatory S256 PKCE Auth Code flow, M2M Client Credentials, and Refresh Token Rotation with family-wide replay revocation. |
| OIDC Client (Federation) | `identity_providers` | Global or per-org upstream OIDC provider configs (Zitadel, Keycloak, Entra, etc.), PKCE/state/nonce builders, JWKS ID-token verification, email-domain routing, and JIT user/membership provisioning. |
| Audit | `security_event` (extended) | Adds optional `org_id` and `actor_type` (`user`, `service_account`, `oauth_client`, `system`) plus new event types (`session_*`, `oauth_*`, `token_reuse_detected`, `org_*`, `oidc_*`). |

### Hard Architectural Invariants

- **Keep `security.py` pure**: All hashing, key derivation, PKCE, JWT/JWK signing, and scope matching stay pure functions with zero DB/event-loop coupling.
- **Never use `ReferenceField` for users**: Every new collection referencing a user uses `RecordIDField` so custom `UserBuiltin` subclasses (`configure_user_class`) keep working.
- **Sync + Async parity**: Every new service and model operation ships both sync (`foo`) and async (`foo_async`) paths backed by shared pure logic.
- **Secret hygiene**: Raw session tokens, API keys, refresh tokens, client secrets, and private keys are never stored in plaintext, never returned by `to_dict()`, and always redacted in `SecurityEvent`.
- **Lean core dependencies**: Keep core installs minimal (`cryptography` for Ed25519/RS256/AES-GCM); isolate outbound HTTP for OIDC discovery/token exchange behind an optional `[oidc]` extra (`httpx`) with injectable transport so all tests run offline.

## 3. Zero-Breakage Migration Path (v0.2.x -> v0.3.0)

Existing v0.2.x installs must be able to upgrade, run `SurrealEngineAuth.setup_database()`, and keep serving live traffic with zero forced password resets and zero invalidated API keys.

| Surface | Compatibility Strategy |
| --- | --- |
| Tables & Schema | Preserve `user`, `api_keys`, and `security_event` collection names. Every new column added to an existing table is nullable (`option<...>`) so `DEFINE TABLE OVERWRITE ... SCHEMAFULL` never fails coercion on existing rows. |
| Method Signatures | All existing `SurrealEngineAuth` methods retain their v0.2.x positional/keyword signatures and return shapes. New parameters (`org_id`, `required_scopes`, `service_account`) are keyword-only with `None` defaults. |
| Passwords | Relax `UserBuiltin.password_hash` to optional for federated users, while keeping Argon2id verification and PBKDF2-SHA256 auto-upgrade untouched. `verify_password()` runs `dummy_verify()` when `password_hash` is `None`. |
| API Keys (Zero Invalidation) | Keep verifying v0.2.x bare UUID4 keys via `HMAC-SHA256(app_secret, raw_key)` against `key_hash`. Newly issued keys use the prefixed format (`<prefix>_<short_id>_<secret>`) hashed the exact same way—so both formats verify seamlessly through one lookup path. Support `secondary_app_secrets` for zero-downtime secret rotation. |
| Single-Tenant Default | Multi-tenancy is opt-in. `org_id=None` remains valid everywhere so single-tenant CMS installs never need to create an `Organization` to boot. |
| Data Backfill | Provide an idempotent `SurrealEngineAuth.migrate_v02_to_v03(default_org_slug=None, default_org_name=None)` (sync + async) that backfills `UserIdentity(provider="local")` for legacy users and optionally promotes existing users/keys into a default `Organization`. Also lazily create the `"local"` `UserIdentity` on login if a legacy user signs in before migration runs. |

## 4. Phased Delivery Milestones

- **Milestone 0 — SurrealEngine 2.2 / SurrealDB 4 Alignment & Baseline Green**: Update `pyproject.toml` for SurrealEngine 2.2 / SurrealDB 4, verify schema convergence and SurrealQL behavior on SurrealDB 4 (including `MIGRATE EXISTING ROWS` on populated `SCHEMAFULL` tables), and confirm the full existing v0.2.0 test suite passes.
- **Milestone 1 — Multi-Tenancy, Roles & Scope Enforcement**: Add `Organization`, `Role`, `OrgMembership`, wildcard scope/permission helpers, `SecurityEvent` tenant/actor fields, and opt-in tenant + scope checks.
- **Milestone 2 — Decoupled Identities, Sessions & DB Lockouts**: Relax `password_hash`, add `UserIdentity`, `UserSession` (creation, sliding/absolute TTL, rotation, revocation wired into password change & deactivation), and DB-backed `LockoutRecord`.
- **Milestone 3 — Upgraded API Keys & Service Accounts**: Add `ServiceAccount`, prefixed high-entropy API keys with dual-format v0.2.x UUID4 verification, IP allowlists, scope/tenant enforcement on `authenticate_with_api_key`, and dual-secret rotation.
- **Milestone 4 — OAuth 2.1 Provider & OIDC Client**: Add encrypted `SigningKey` + JWKS rotation, OAuth 2.1 Auth Code (S256 PKCE) + Client Credentials + Refresh Token Rotation (with reuse family revocation) + discovery/introspection/revocation builders, and `IdentityProviderConfig` OIDC Client federation + JIT provisioning.
- **Milestone 5 — Migration Tooling, Upgrade Tests & Docs**: Ship idempotent `migrate_v02_to_v03()`, full v0.2.0-seed -> v0.3.0-upgrade integration test suite, `docs/MIGRATION_0.3.md`, updated `SECURITY.md`, `README.md`, and `CHANGELOG.md`.
