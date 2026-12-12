# SurrealEngine Auth

Framework-agnostic authentication and authorization for SurrealDB applications,
built on the SurrealEngine ORM. Includes users, password login, multi-tenant
organizations & RBAC, decoupled identities, DB-backed sessions & lockouts,
service accounts, prefixed & scoped API keys, two-factor authentication, email
confirmation, passwordless login, pluggable transactional emails, and an audit
log.

Requires **Python 3.11+** and **surrealengine>=2.2.1,<3**.

## Install

```bash
pip install surrealengine-auth
```

The package targets `surrealengine` 2.2.x (`surrealdb>=3.0.0,<4`, including the
embedded SurrealDB 4.0 engine). If your resolver needs help, install the
matching SurrealDB SDK explicitly:

```bash
pip install "surrealdb>=3.0.0,<4" surrealengine-auth
```

Python 3.11–3.13 has prebuilt wheels. On 3.14 `surrealengine` has none, so pip
falls back to a Rust toolchain build and needs `maturin`.

For local or in-process SurrealDB (`mem://`, `file://`, `surrealkv://`):

```bash
pip install "surrealengine-auth[embedded]"
```

## Quick start

```python
from surrealengine import create_connection
from surrealengine_auth import SurrealEngineAuth

connection = create_connection("ws://localhost:8000/rpc", "myapp", "auth")
connection.connect()

# Idempotent: creates or converges all tables. Safe to call on every startup.
SurrealEngineAuth.setup_database()

# Set a secret so tokens and key digests stay valid across restarts.
SurrealEngineAuth.configure_token_secret()  # reads SURREALENGINE_AUTH_SECRET

user, created = SurrealEngineAuth.register_user(
    username="johndoe",
    email="john@example.com",
    password="correct horse battery staple",
)

user = SurrealEngineAuth.authenticate("johndoe", "correct horse battery staple")
```

`register_user` returns `(user, created)`. `created` is `False` when the
username or email is already taken, in which case `user` is `None` — see
[Return values](#return-values).

## Upgrading

- **From `0.2.x` to `0.3.0`:** Zero manual data migration is required. Upgrade
  the package and run `SurrealEngineAuth.setup_database()` (or
  `await SurrealEngineAuth.setup_database_async()`) once on startup. Existing
  Argon2id/PBKDF2 passwords, v0.2.0 bare UUID4 API keys, `security_event` rows,
  and custom `UserBuiltin` subclasses continue working without interruption.
- **From `0.1.x`:** See [docs/MIGRATION.md](docs/MIGRATION.md) (v0.1.x API keys
  must be re-issued and `authenticate` raises instead of returning `None`).

## Configuration

### Secrets & zero-downtime key rotation

```python
SurrealEngineAuth.configure_token_secret()   # SURREALENGINE_AUTH_SECRET
SurrealEngineAuth.configure_app_secret()     # defaults to the token secret

# Rotate the HMAC app secret without invalidating existing API keys:
SurrealEngineAuth.configure_app_secret(
    "new-primary-secret",
    secondary_secrets=["previous-secret"],
)
```

`configure_token_secret()` generates a random secret and warns if none is
supplied, which means **tokens and API keys stop working when the process
restarts**. Set `SURREALENGINE_AUTH_SECRET` in production.

The app secret keys API key digests (HMAC-SHA256) and session token hashes. An
attacker who reads the database cannot verify guessed keys or tokens offline
without it.

### Email & pluggable transports

```python
SurrealEngineAuth.configure_email_service(
    smtp_host="smtp.example.com",
    smtp_port=587,
    smtp_username="...",
    smtp_password="...",
    use_tls=True,
    default_sender="noreply@example.com",
    reply_to="support@example.com",
    app_name="Acme Portal",
    default_context={
        "brand_color": "#0f766e",
        "support_email": "support@example.com",
    },
)
```

Or configure via environment variables: `SMTP_HOST`, `SMTP_PORT`,
`SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_USE_TLS`, `SMTP_USE_SSL`,
`SMTP_SENDER`, `SMTP_REPLY_TO`, `SMTP_APP_NAME`, `SMTP_TIMEOUT`,
`SMTP_TEMPLATES_DIR`.

**Pluggable transport:** Pass a sync or async `transport(message, *, sender, recipients) -> bool`
callable to `EmailService` / `configure_email_service()` to route rendered MIME
messages through SES, Postmark, Resend, SendGrid, or a background job queue
without losing template rendering, header sanitization, or audit logging.

**Templates:** Six responsive HTML + plain-text templates are bundled
(`confirmation`, `two_factor`, `passwordless_login`, `password_reset`,
`org_invitation`, `security_alert`), all extending `base.html`. When you supply
a custom `templates_dir`, Jinja2's `ChoiceLoader` lets you override just
`base.html` to rebrand every email at once, or override a single template while
still inheriting the bundled `base.html`.

### Your own user model

```python
from surrealengine import StringField
from surrealengine_auth import SurrealEngineAuth, UserBuiltin

class Account(UserBuiltin):
    organisation = StringField(required=True)

    class Meta:
        collection = "accounts"

SurrealEngineAuth.configure_user_class(Account)
```

`UserBuiltin` is a base, not a table. Declare `Meta.collection` on your
concrete subclass — the metaclass does not inherit `Meta`, so a subclass
without one falls back to its lowercased class name. Every collection in
`surrealengine-auth` references users via `RecordIDField`, so custom user
collections work across memberships, sessions, identities, API keys, and audit
events.

## Users

```python
user, created = SurrealEngineAuth.register_user(
    "johndoe", "john@example.com", "a password",
    metadata={"first_name": "John"},
)

user = SurrealEngineAuth.get_user_by_username("johndoe")
user = SurrealEngineAuth.get_user_by_email("john@example.com")
user = SurrealEngineAuth.get_user_by_id(user.id)

SurrealEngineAuth.update_user(user, email="new@example.com")  # clears email confirmation
SurrealEngineAuth.deactivate_user(user)   # revokes all API keys and active sessions
SurrealEngineAuth.activate_user(user)

page = SurrealEngineAuth.list_users(page_number=1, page_size=50)
# {"items": [...], "total": n, "page": 1, "per_page": 50, "size": k, "pages": m}
```

Passwords are Argon2id by default. A hash written by 0.1.x (PBKDF2-SHA256,
100k rounds, with the salt in a separate column) still verifies, and is
rewritten as Argon2id the first time that user logs in.

### Changing a password

```python
# Requires the old password.
SurrealEngineAuth.change_password(user, "a new password", current_password="the old one")

# Or when the caller has already established the user's identity.
SurrealEngineAuth.change_password(user, "a new password")
```

Changing a password revokes everything the old one could reach: the account's
API keys, all active `UserSession` records, any outstanding passwordless-login
token, and any emailed 2FA code. It also clears the lockout counter and records
the events in the audit log.

To change the hash without saving — for a caller that manages the save
itself — use `user.set_password(new_password)` and then `user.save()`.

### Account lockout

Five failed attempts locks an account for 15 minutes. Tune with
`SurrealEngineAuth.max_attempts` and `SurrealEngineAuth.lockout_seconds`.
Lockout state is persisted in the `auth_lockouts` table (`LockoutRecord`) so
multi-worker deployments share one counter, and failed attempts are recorded
against unknown identifiers too so lockout cannot be bypassed by guessing
non-existent usernames.

## Multi-tenancy & RBAC

Multi-tenancy is completely opt-in: single-tenant applications can leave
`org_id=None` everywhere.

```python
org = SurrealEngineAuth.create_organization(
    "acme", "Acme Corp", verified_domains=["acme.com"], require_mfa=False
)
role = SurrealEngineAuth.create_role(
    "editor", permissions=["cms:posts:*", "cms:media:read"], org_id=org.id
)
SurrealEngineAuth.add_org_member(org, user, roles=["editor"])

# Wildcard permission checks (strictly isolated per organization):
SurrealEngineAuth.has_permission(user, "cms:posts:publish", org_id=org.id)  # True
SurrealEngineAuth.require_permission(user, "cms:billing:write", org_id=org.id)  # raises PermissionDenied

# Opt-in tenant enforcement during login:
user = SurrealEngineAuth.authenticate("johndoe", "password", org_id=org.id)
```

## Sessions & decoupled identities

DB-backed sessions (`UserSession`) store only a domain-separated keyed digest
of the session token, enforce sliding idle and absolute lifetimes (with
per-organization TTL overrides), and support rotation and revocation:

```python
created = SurrealEngineAuth.create_session(user, org_id=org.id)
raw_token = created["session_token"]  # shown once

user, session = SurrealEngineAuth.authenticate_with_session(raw_token, org_id=org.id)
rotated = SurrealEngineAuth.rotate_session(raw_token)  # invalidates old token
SurrealEngineAuth.revoke_session(rotated["session_token"])
SurrealEngineAuth.revoke_all_sessions(user)
```

External or passwordless accounts can be created without a local password and
linked to one or more `UserIdentity` providers:

```python
from surrealengine_auth import User

fed_user = User.create_federated_user("sso-alice", "alice@acme.com")
SurrealEngineAuth.link_identity(fed_user, "oidc:zitadel", "sub-12345", email="alice@acme.com", email_verified=True)
```

## API keys & service accounts

Newly issued API keys default to a prefixed high-entropy format
(`sea_live_<short_id>_<secret>` for users, `sea_sa_<short_id>_<secret>` for
service accounts), while legacy `v0.2.0` bare UUID4 keys continue verifying
through the same keyed digest lookup:

```python
result = SurrealEngineAuth.create_api_key(
    user,
    "Deploy Key",
    expires_in_days=90,
    scopes=["cms:posts:*"],
    org_id=org.id,
    allowed_ips=["10.0.0.0/8", "203.0.113.10"],
)

result["key"]      # public APIKey fields (key_hash omitted)
result["api_key"]  # plaintext key — returned exactly once

principal = SurrealEngineAuth.authenticate_with_api_key(
    result["api_key"],
    ip_address="203.0.113.10",
    org_id=org.id,
    required_scopes=["cms:posts:publish"],
)

# Or retrieve both the owning principal (UserBuiltin or ServiceAccount) and APIKey:
principal, api_key_record = SurrealEngineAuth.authenticate_api_key_context(
    result["api_key"],
    ip_address="203.0.113.10",
    org_id=org.id,
    required_scopes=["cms:posts:publish"],
)
```

Machine-to-machine identities use `ServiceAccount`, separate from human users:

```python
sa = SurrealEngineAuth.create_service_account(
    "ci-publisher", org_id=org.id, scopes=["cms:posts:*"]
)
sa_key = SurrealEngineAuth.create_service_account_api_key(
    sa, "GitHub Actions", scopes=["cms:posts:publish"], allowed_ips=["198.51.100.0/24"]
)
principal = SurrealEngineAuth.authenticate_with_api_key(
    sa_key["api_key"], ip_address="198.51.100.42", org_id=org.id, required_scopes=["cms:posts:publish"]
)
```

Key management helpers:

```python
keys = SurrealEngineAuth.list_api_keys(user)
active = SurrealEngineAuth.list_active_api_keys(user)
SurrealEngineAuth.revoke_api_key(user, key.key_id)
SurrealEngineAuth.refresh_api_key(key, expires_in_days=30)
SurrealEngineAuth.get_api_key(key.key_id)
```

## Two-factor authentication

```python
setup = SurrealEngineAuth.setup_two_factor(user, "authenticator")
setup["qrcode"]         # SVG data URL, show it to the user
setup["secret"]         # TOTP secret
setup["recovery_codes"] # shown once, store them

SurrealEngineAuth.send_two_factor_code(user)   # email method only; returns bool

user = SurrealEngineAuth.authenticate_with_two_factor(
    "john@example.com", "password", "123456",
)

SurrealEngineAuth.disable_two_factor(user)
```

Methods: `"authenticator"` (TOTP) and `"email"`.

**Email codes are six digits, valid for five minutes, single use, and capped
at five attempts.** Adjust with `User.email_code_expires_in` (seconds) and
`User.email_code_max_attempts`.

`setup_two_factor` returns the recovery codes once. They are stored hashed;
`verify_two_factor` accepts either a live TOTP/email code or one recovery
code, and consumes a recovery code on use.

## Email confirmation

```python
if created:
    SurrealEngineAuth.send_confirmation_email(user, "https://app.example.com")

user = SurrealEngineAuth.confirm_email(token_from_the_link)
```

Tokens are HMAC-signed with a `jti` so a confirmation link cannot be replayed.
Lifetime is `User.confirmation_token_expires_in` (default 24 hours), and can
be overridden per call.

## Passwordless login

```python
SurrealEngineAuth.send_passwordless_login_link(user, "https://app.example.com")
user = SurrealEngineAuth.authenticate_with_login_token(token)
```

One-time, like confirmation. Lifetime is `User.login_token_expires_in`
(default 15 minutes).

## Audit log

Every login, failure, key change, session lifecycle event, RBAC/scope denial,
service account change, and 2FA event is written to `SecurityEvent` with a
redacted `details` payload, user/actor link, optional `org_id` & `actor_type`,
IP address, and user agent.

```python
from surrealengine_auth import SecurityEvent

events = SecurityEvent.objects.filter(
    event_type="user_unauthenticated", user_id=user.id
).all()
```

`event_type` is a fixed vocabulary (`SecurityEvent.EVENT_TYPES`). `details`
never stores password hashes, codes, recovery codes, tokens, or key digests —
only field names and reasons. A malformed IP address is dropped rather than
failing the whole event.

## Async

Every service method has an `_async` twin with the same signature:

```python
user = await SurrealEngineAuth.authenticate_async("johndoe", "password")
```

The async path is complete, not partial: it never touches a synchronous
connection, so it works in an async-only application.

## Return values

Two things changed from 0.1.x and are worth stating plainly:

- `authenticate` **raises** `AuthenticationError` on failure. It no longer
  returns `None`, so a missing `if user:` check is a crash rather than an
  unauthenticated request.
- `register_user` returns `(None, False)` when the username or email is
  taken. 0.1.x returned the existing `User` object, which carried
  `password_hash`, `salt`, `totp_secret`, and `login_token`.

## Development

```bash
pip install -e ".[dev]"
pytest
```

## Requirements

- Python 3.11+
- `surrealengine>=2.2.1,<3`
- `surrealdb>=3.0.0,<4`

## License

MIT
