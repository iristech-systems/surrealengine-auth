"""
High-level authentication service.

Every public method is a thin, uniform wrapper: validate input, delegate to
the model, record exactly one :class:`SecurityEvent`. Each method raises
:class:`AuthenticationError` or :class:`PermissionDenied` on refusal and
returns the authenticated principal on success, so callers do not have to
distinguish "no such user" from "wrong password".

Compatibility notes for 0.1.x
------------------------------
* The sync method names and their ``_async`` twins are unchanged.
* ``register_user`` and ``authenticate`` still return ``(user, created)`` and
  ``user``. What changed is what a *failed* call returns: a refused
  registration yields ``(None, False)`` instead of leaking the existing
  ``User`` object (which carried ``password_hash``, ``salt``, ``totp_secret``
  and ``login_token``), and a failed login raises rather than returning None.
* ``authenticate_with_api_key`` takes the bare UUID4 key, and
  ``APIKey.formatted_key`` / ``APIKey.parse_key`` are gone because the
  ``"id.secret"`` scheme is no longer accepted or produced.
"""

from __future__ import annotations

import hashlib
import os
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Type, Union

from surrealengine.context import get_active_connection
from surrealengine.exceptions import DoesNotExist
from surrealengine.fields import EmailField
from surrealengine.surrealql import escape_identifier, escape_literal

from . import security
from .email_service import EmailService
from .logger import get_logger
from .models import (
    APIKey,
    LockoutRecord,
    Organization,
    OrgMembership,
    Role,
    SecurityEvent,
    ServiceAccount,
    TOTPManager,
    User,
    UserBuiltin,
    UserIdentity,
    UserSession,
)

__all__ = [
    "SurrealEngineAuth",
    "AuthenticationError",
    "PermissionDenied",
    "LockoutError",
]


class AuthenticationError(Exception):
    """Credentials are not valid.

    Deliberately does not distinguish between an unknown user, a wrong
    password, and an inactive account.
    """


class PermissionDenied(Exception):
    """The caller is authenticated but not allowed to do this."""


class LockoutError(AuthenticationError):
    """Too many failed attempts for this identifier."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class _Unset:
    """Sentinel distinguishing "not loaded" from "looked up, absent"."""

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "<unset>"


_UNSET: Any = _Unset()


def _as_utc(value: Any) -> datetime:
    """Coerce a stored timestamp into a timezone-aware UTC datetime.

    ``DateTimeField`` returns a ``PreciseDatetime`` and records written by
    other tools may be naive. Subtracting either from an aware ``now()``
    raises, which would turn a lockout check into an unhandled error.
    """
    if not isinstance(value, datetime):
        raise TypeError(f"Expected a datetime, got {type(value)!r}")
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _clear_outstanding_tokens(user: UserBuiltin) -> None:
    """Invalidate the session and 2FA material a password change should end.

    A passwordless login token and an emailed 2FA code are both short-lived
    grants that were issued to whoever knew the old password's address.
    Rotating the password should not leave them usable, so they are cleared
    here. The caller saves the user afterwards.
    """
    user.login_token = None
    user.login_token_expires_at = None
    user.confirmation_token_jti = None
    user.confirmation_token_expires_at = None
    user.tf_email_code_hash = None
    user.tf_email_code_expires_at = None
    user.tf_email_code_attempts = 0


def _optional_object_types(sql: str) -> str:
    """Wrap a bare ``object`` type in ``option<>`` so absent values are legal.

    surrealengine skips the ``option<>`` wrapper for object fields, on the
    assumption that ``object FLEXIBLE`` already implies optional. It does not:
    a row written before the field existed has no value for it, and updating
    that row then fails with ``Couldn't coerce value for field 'metadata' ...
    Expected 'object' but found 'NONE'``. That is exactly the row we are trying
    to migrate -- the one whose password hash is being upgraded to Argon2id.

    ``FLEXIBLE`` has to stay outside the wrapper (``option<object> FLEXIBLE``);
    ``option<object FLEXIBLE>`` is a parse error. Note ``option<object>``
    without ``FLEXIBLE`` is not a substitute: it rejects unknown keys, which
    would break every user storing their own data in ``metadata``.
    """
    match = re.search(r"TYPE\s+(option<)?object(\s+FLEXIBLE)?\b", sql)
    if match is None or "option<object" in sql:
        return sql
    if match.group(2):
        return sql[: match.start()] + "TYPE option<object> FLEXIBLE" + sql[match.end() :]
    return sql[: match.start()] + "TYPE option<object>" + sql[match.end() :]


def _migration_clause_for(sql: str, field: Any, model_field: Any) -> str:
    """Build a SurrealDB 4 ``MIGRATE EXISTING ROWS`` clause for ``field``.

    SurrealDB 4 (compatibility level 4) rejects ``DEFINE FIELD OVERWRITE`` on a
    populated ``SCHEMAFULL`` table when the new field type/assertion does not
    accept every value the old definition allowed (for example tightening a
    legacy ``SCHEMALESS`` column from ``option<string>`` to ``string`` or from
    ``option<string>`` to ``option<record>``).

    Each migration name must be unique per table and definition in SurrealDB 4,
    so we derive it deterministically from the field name and SQL statement.
    This clause is only appended on retry when SurrealDB explicitly asks for
    ``MIGRATE EXISTING ROWS``, keeping SurrealDB 3.x servers compatible.
    """
    type_str = (getattr(field, "type", "") or "").lower()
    is_record = "record" in type_str
    transform = (
        "IF type::is_string($value) THEN type::record($value) ELSE $value END"
        if is_record
        else "$value"
    )

    if not getattr(field, "required", False):
        fallback = "NONE"
    elif getattr(field, "choices", None):
        first = field.choices[0]
        if isinstance(first, str):
            fallback = escape_literal(first, allow_record_id_str=False)
        elif isinstance(first, bool):
            fallback = "true" if first else "false"
        else:
            fallback = str(first)
    elif isinstance(model_field, EmailField):
        fallback = '"invalid@invalid.local"'
    elif "datetime" in type_str:
        fallback = "d'1970-01-01T00:00:00Z'"
    elif "bool" in type_str:
        fallback = "false"
    elif any(token in type_str for token in ("int", "float", "number", "decimal")):
        fallback = "0"
    elif is_record:
        target_match = re.search(r"record<([^>]+)>", type_str)
        target_table = (
            target_match.group(1).strip("`⟨⟩") if target_match else "user"
        )
        fallback = f"r'{target_table}:__migrated__'"
    elif "array" in type_str or "set" in type_str:
        fallback = "[]"
    elif "object" in type_str:
        fallback = "{}"
    else:
        fallback = '""'

    raw_name = getattr(field, "name", "field") or "field"
    clean_name = re.sub(r"[^a-zA-Z0-9_]", "_", raw_name)
    digest = hashlib.sha256(sql.encode("utf-8")).hexdigest()[:8]
    mig_name = f"mig_{clean_name}_{digest}"

    return f" MIGRATE EXISTING ROWS AS {mig_name} USING {transform} FALLBACK {fallback}"


def _needs_row_migration(exc: Exception) -> bool:
    """True when SurrealDB 4 asked for ``MIGRATE EXISTING ROWS``."""
    return "MIGRATE EXISTING ROWS" in str(exc)


_BLOCKING_INDEX_RE = re.compile(
    r"the index [`'\"]([^`'\" ]+)[`'\"] reads it"
)


def _blocking_index_name(exc: Exception) -> Optional[str]:
    """Return the index name blocking a SurrealDB 4 field migration, if any."""
    match = _BLOCKING_INDEX_RE.search(str(exc))
    return match.group(1) if match else None


def _extract_table_indexes(info_result: Any) -> Dict[str, str]:
    """Parse the ``indexes`` map returned by ``INFO FOR TABLE <name>``."""
    if not info_result:
        return {}
    entry = info_result[0] if isinstance(info_result, list) else info_result
    if isinstance(entry, list) and entry:
        entry = entry[0]
    if isinstance(entry, dict) and isinstance(entry.get("indexes"), dict):
        return dict(entry["indexes"])
    return {}


def _field_specs_for(model: Type) -> List[Tuple[str, Any, Any]]:
    """Return ``(sql, field_def, model_field)`` tuples for ``model``."""
    from surrealengine.table import Table

    specs: List[Tuple[str, Any, Any]] = []
    collection = model._get_collection_name()
    model_fields = getattr(model, "_fields", {})
    by_db_name = {
        getattr(mf, "db_field", name): mf for name, mf in model_fields.items()
    }
    for field in model._build_fielddefs(True):
        model_field = by_db_name.get(field.name)
        for raw in Table._build_field_sql_recursive(collection, field):
            # "DEFINE FIELD x ON t ..." -> "DEFINE FIELD OVERWRITE x ON t ..."
            # surrealengine 2.1.0+ already emits OVERWRITE for .* sub-fields,
            # so only add it when it is not already present.
            if raw.startswith("DEFINE FIELD OVERWRITE "):
                sql = raw
            else:
                sql = raw.replace("DEFINE FIELD ", "DEFINE FIELD OVERWRITE ", 1)
            final_sql = _optional_object_types(sql) if not field.required else sql
            specs.append((final_sql, field, model_field))
    return specs


def _field_defs_for(model: Type) -> List[str]:
    """Return the ``DEFINE FIELD`` statements for ``model``, as OVERWRITE.

    surrealengine's own DDL is not reusable here: ``DEFINE TABLE`` lacks
    ``IF NOT EXISTS`` (so a second call raises) and a plain ``DEFINE FIELD``
    errors when the field already exists. ``OVERWRITE`` is the form that is
    safe to re-run -- it redefines the field in place, leaves existing rows
    untouched, and is what lets a 0.1.x column take on a new type.
    """
    return [sql for sql, _, _ in _field_specs_for(model)]


def _converge_table_sync(model: Type) -> None:
    """Bring ``model``'s table in line with the model, without losing rows.

    ``OVERWRITE`` on the table converts a 0.1.x ``SCHEMALESS`` table to
    ``SCHEMAFULL`` (``IF NOT EXISTS`` would leave it schemaless, and the field
    definitions below need a schemafull table) and keeps the rows. The fields
    are then defined with ``OVERWRITE`` as well: a plain ``DEFINE FIELD``
    errors on a field that already exists, and redefining a column without
    ``OVERWRITE`` leaves the table rejecting writes once it holds a value of
    the old type.

    On SurrealDB 4 (compatibility level 4), tightening a field definition on a
    populated ``SCHEMAFULL`` table requires an explicit ``MIGRATE EXISTING
    ROWS`` clause, and any index reading the field must be temporarily removed
    during the migration and restored afterwards.
    """
    connection = get_active_connection(async_mode=False)
    name = escape_identifier(model._get_collection_name())
    connection.client.query(f"DEFINE TABLE OVERWRITE {name} SCHEMAFULL")

    removed_indexes: Dict[str, str] = {}
    cached_indexes: Optional[Dict[str, str]] = None
    try:
        for sql, field_def, model_field in _field_specs_for(model):
            try:
                connection.client.query(sql)
            except Exception as exc:
                if not _needs_row_migration(exc):
                    raise
                migrated_sql = sql + _migration_clause_for(
                    sql, field_def, model_field
                )
                while True:
                    try:
                        connection.client.query(migrated_sql)
                        break
                    except Exception as mig_exc:
                        idx_name = _blocking_index_name(mig_exc)
                        if not idx_name or idx_name in removed_indexes:
                            raise
                        if cached_indexes is None:
                            info = connection.client.query(f"INFO FOR TABLE {name}")
                            cached_indexes = _extract_table_indexes(info)
                        if idx_name in cached_indexes:
                            removed_indexes[idx_name] = cached_indexes[idx_name]
                        connection.client.query(
                            f"REMOVE INDEX {escape_identifier(idx_name)} ON {name}"
                        )
    finally:
        for idx_sql in removed_indexes.values():
            connection.client.query(idx_sql)


async def _converge_table_async(model: Type) -> None:
    """Async counterpart of :func:`_converge_table_sync`."""
    connection = get_active_connection(async_mode=True)
    name = escape_identifier(model._get_collection_name())
    await connection.client.query(f"DEFINE TABLE OVERWRITE {name} SCHEMAFULL")

    removed_indexes: Dict[str, str] = {}
    cached_indexes: Optional[Dict[str, str]] = None
    try:
        for sql, field_def, model_field in _field_specs_for(model):
            try:
                await connection.client.query(sql)
            except Exception as exc:
                if not _needs_row_migration(exc):
                    raise
                migrated_sql = sql + _migration_clause_for(
                    sql, field_def, model_field
                )
                while True:
                    try:
                        await connection.client.query(migrated_sql)
                        break
                    except Exception as mig_exc:
                        idx_name = _blocking_index_name(mig_exc)
                        if not idx_name or idx_name in removed_indexes:
                            raise
                        if cached_indexes is None:
                            info = await connection.client.query(
                                f"INFO FOR TABLE {name}"
                            )
                            cached_indexes = _extract_table_indexes(info)
                        if idx_name in cached_indexes:
                            removed_indexes[idx_name] = cached_indexes[idx_name]
                        await connection.client.query(
                            f"REMOVE INDEX {escape_identifier(idx_name)} ON {name}"
                        )
    finally:
        for idx_sql in removed_indexes.values():
            await connection.client.query(idx_sql)


class SurrealEngineAuth:
    """Authentication and authorization facade.

    Configure once at startup, then call from anywhere::

        SurrealEngineAuth.configure_token_secret(os.environ["AUTH_SECRET"])
        user = SurrealEngineAuth.authenticate("alice", "hunter2")
    """

    _email_service: Optional[EmailService] = None
    _user_class: Type[UserBuiltin] = User
    _app_secret: Optional[str] = None

    #: Failed attempts allowed per identifier before the account locks.
    max_attempts: int = 5
    #: How long a lockout lasts, in seconds.
    lockout_seconds: int = 900
    #: Window in which failed attempts are counted, in seconds.
    attempt_window_seconds: int = 900
    #: Default sliding idle timeout for DB-backed sessions, in seconds (30 min).
    default_session_idle_ttl: int = 1800
    #: Default hard maximum lifetime for DB-backed sessions, in seconds (7 days).
    default_session_absolute_ttl: int = 86400 * 7

    # ------------------------------------------------------------------ #
    # Configuration
    # ------------------------------------------------------------------ #

    @classmethod
    def get_email_service(cls) -> EmailService:
        """Return the email service, building it from the environment once."""
        if cls._email_service is None:
            cls._email_service = EmailService(
                smtp_host=os.environ.get("SMTP_HOST", "localhost"),
                smtp_port=int(os.environ.get("SMTP_PORT", "25")),
                smtp_username=os.environ.get("SMTP_USERNAME"),
                smtp_password=os.environ.get("SMTP_PASSWORD"),
                use_tls=os.environ.get("SMTP_USE_TLS", "False").lower() == "true",
                use_ssl=os.environ.get("SMTP_USE_SSL", "False").lower() == "true",
                default_sender=os.environ.get(
                    "SMTP_SENDER", "noreply@example.com"
                ),
                templates_dir=os.environ.get("SMTP_TEMPLATES_DIR") or None,
                timeout=int(os.environ.get("SMTP_TIMEOUT", "30")),
                app_name=os.environ.get("SMTP_APP_NAME", "SurrealEngine Auth"),
                reply_to=os.environ.get("SMTP_REPLY_TO") or None,
            )
        return cls._email_service

    @classmethod
    def configure_email_service(cls, **kwargs: Any) -> None:
        """Replace the email service with one built from ``kwargs``."""
        cls._email_service = EmailService(**kwargs)

    @classmethod
    def configure_user_class(cls, user_class: Type[UserBuiltin]) -> None:
        """Use ``user_class`` instead of the bundled :class:`User`."""
        if not isinstance(user_class, type) or not issubclass(user_class, UserBuiltin):
            raise TypeError("user_class must be a subclass of UserBuiltin")
        cls._user_class = user_class

    @classmethod
    def configure_token_secret(
        cls, secret: Optional[str] = None, *, issuer: Optional[str] = None
    ) -> str:
        """Set the secret used to sign confirmation and login tokens.

        Pass a value with at least 32 bytes of entropy. When omitted,
        ``SURREALENGINE_AUTH_SECRET`` is read from the environment. If neither
        is available a secret is generated for this process and a warning is
        logged, which invalidates outstanding tokens on restart.
        """
        resolved = secret or os.environ.get("SURREALENGINE_AUTH_SECRET")
        if not resolved:
            resolved = security.TokenConfig.generate_secret()
            get_logger().warning(
                "No SURREALENGINE_AUTH_SECRET configured; generated an "
                "ephemeral signing secret. Tokens will not survive a restart."
            )
        cls.configure_app_secret(resolved)
        security.TokenConfig.configure(resolved, issuer=issuer)
        return resolved

    @classmethod
    def configure_app_secret(
        cls,
        secret: Optional[str] = None,
        *,
        secondary_secrets: Optional[Sequence[str]] = None,
    ) -> str:
        """Set the primary (and optional secondary rotation) secrets for digests.

        Shares the token secret when you have nothing specific in mind. Passing
        ``secondary_secrets`` enables zero-downtime secret rotation: newly
        issued keys use the primary secret, while verification checks the
        primary secret first and then each secondary secret.
        """
        resolved = secret or os.environ.get("SURREALENGINE_AUTH_SECRET")
        if not resolved:
            resolved = (
                security.TokenConfig.secret or security.TokenConfig.generate_secret()
            )
        cls._app_secret = resolved
        # Keyed digests are written and compared in different layers; both read
        # the secret from here so they cannot disagree.
        security.AppSecretConfig.configure(
            resolved, secondary_secrets=secondary_secrets
        )
        return resolved

    @classmethod
    def get_app_secret(cls) -> Optional[str]:
        """Return the primary secret currently used to key API key digests."""
        return cls._app_secret

    @classmethod
    def get_secondary_app_secrets(cls) -> Tuple[str, ...]:
        """Return secondary secrets accepted during zero-downtime key rotation."""
        return security.AppSecretConfig.secondary_secrets

    @classmethod
    def setup_database(cls) -> None:
        """Create or converge the auth tables and indexes (sync).

        Safe to call repeatedly, and safe to call against a database that a
        0.1.x or 0.2.x release already created. Run once at application startup.
        """
        for model in (
            cls._user_class,
            APIKey,
            SecurityEvent,
            Organization,
            Role,
            OrgMembership,
            UserIdentity,
            UserSession,
            LockoutRecord,
            ServiceAccount,
        ):
            _converge_table_sync(model)
            model.create_indexes_sync()

    @classmethod
    async def setup_database_async(cls) -> None:
        """Create or converge the auth tables and indexes (async).

        Async counterpart of :meth:`setup_database`, with the same guarantees.
        """
        for model in (
            cls._user_class,
            APIKey,
            SecurityEvent,
            Organization,
            Role,
            OrgMembership,
            UserIdentity,
            UserSession,
            LockoutRecord,
            ServiceAccount,
        ):
            await _converge_table_async(model)
            await model.create_indexes()

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    @classmethod
    def _lockout_key(cls, identifier: str) -> str:
        """Key for lockout bookkeeping.

        Derived from the identifier so the raw value is not stored in an
        audit record.
        """
        return security.fingerprint(identifier, length=16)

    @classmethod
    def _attempts_key(cls, identifier: str) -> str:
        return f"auth_attempts_{cls._lockout_key(identifier)}"

    @classmethod
    def _lockout_active(cls, count: int, last: Optional[datetime]) -> bool:
        """True when ``(count, last)`` should block further attempts.

        Blocking needs both a saturated counter and a window that has not yet
        elapsed. A missing timestamp with a saturated counter blocks, so a
        record written by an older version cannot be used to slip through.
        """
        if count < cls.max_attempts:
            return False
        if last is None:
            return True
        return (_utcnow() - _as_utc(last)).total_seconds() < cls.lockout_seconds

    @classmethod
    def _bump_memory(cls, identifier: str) -> int:
        key = cls._attempts_key(identifier)
        count, _ = _MEMORY_ATTEMPTS.get(key, (0, None))
        count += 1
        _MEMORY_ATTEMPTS[key] = (count, _utcnow())
        _prune_memory_attempts(max(cls.attempt_window_seconds, cls.lockout_seconds))
        return count

    @classmethod
    def _record_is_locked(cls, record: LockoutRecord) -> bool:
        if cls.max_attempts <= 0:
            return False
        count = int(record.attempts or 0)
        if count < cls.max_attempts:
            return False
        now = _utcnow()
        if record.locked_until is not None and now < _as_utc(record.locked_until):
            return True
        return cls._lockout_active(count, record.last_failed_at)

    @classmethod
    def _apply_lockout_bump(cls, record: LockoutRecord) -> int:
        now = _utcnow()
        window = max(cls.attempt_window_seconds, cls.lockout_seconds)
        if (
            record.last_failed_at is not None
            and (now - _as_utc(record.last_failed_at)).total_seconds() >= window
            and (record.locked_until is None or now >= _as_utc(record.locked_until))
        ):
            record.attempts = 0
            record.locked_until = None
        count = int(record.attempts or 0) + 1
        record.attempts = count
        record.last_failed_at = now
        if cls.max_attempts > 0 and count >= cls.max_attempts:
            record.locked_until = now + timedelta(seconds=cls.lockout_seconds)
        record.updated_at = now
        return count

    @classmethod
    def _bump_db_lockout_sync(cls, identifier: str) -> Optional[int]:
        key = cls._lockout_key(identifier)
        if not key:
            return None
        try:
            record = LockoutRecord.objects.filter_sync(
                identifier_key=key
            ).first_sync()
            if record is None:
                record = LockoutRecord(identifier_key=key, attempts=0)
            count = cls._apply_lockout_bump(record)
            record.save_sync()
            return count
        except Exception:
            return None

    @classmethod
    async def _bump_db_lockout_async(cls, identifier: str) -> Optional[int]:
        key = cls._lockout_key(identifier)
        if not key:
            return None
        try:
            record = await LockoutRecord.objects.filter(
                identifier_key=key
            ).first()
            if record is None:
                record = LockoutRecord(identifier_key=key, attempts=0)
            count = cls._apply_lockout_bump(record)
            await record.save()
            return count
        except Exception:
            return None

    @classmethod
    def _bump_attempts(
        cls, identifier: str, user: Any = _UNSET
    ) -> int:
        """Increment and return the failure count for ``identifier`` (sync).

        Persists to the shared :class:`LockoutRecord` table so multi-worker
        deployments enforce one global counter for both known and unknown
        identifiers. Also keeps ``user.failed_attempts`` in sync when a user
        record exists, and falls back to process-local memory only if the
        ``auth_lockouts`` table has not been provisioned yet.
        """
        db_count = cls._bump_db_lockout_sync(identifier)
        target = cls._find_user_sync(identifier) if user is _UNSET else user
        if target is not None:
            count = db_count if db_count is not None else int(target.failed_attempts or 0) + 1
            target.failed_attempts = count
            target.last_failed_at = _utcnow()
            target.save_sync()
            return count
        if db_count is not None:
            return db_count
        return cls._bump_memory(identifier)

    @classmethod
    async def _bump_attempts_async(
        cls, identifier: str, user: Any = _UNSET
    ) -> int:
        """Async :meth:`_bump_attempts`."""
        db_count = await cls._bump_db_lockout_async(identifier)
        target = await cls._find_user_async(identifier) if user is _UNSET else user
        if target is not None:
            count = db_count if db_count is not None else int(target.failed_attempts or 0) + 1
            target.failed_attempts = count
            target.last_failed_at = _utcnow()
            await target.save()
            return count
        if db_count is not None:
            return db_count
        return cls._bump_memory(identifier)

    @classmethod
    def _clear_attempts(cls, identifier: str, user: Any = _UNSET) -> None:
        """Reset the failure counter for ``identifier`` (sync).

        ``user`` should be the instance the caller is about to save. Clearing
        via a second lookup would be undone: the caller's stale instance would
        still hold the old counter and overwrite it on the next save.
        """
        key = cls._lockout_key(identifier)
        if key:
            try:
                record = LockoutRecord.objects.filter_sync(
                    identifier_key=key
                ).first_sync()
                if record is not None:
                    record.delete_sync()
            except Exception:
                pass
        target = cls._find_user_sync(identifier) if user is _UNSET else user
        if target is not None:
            target.failed_attempts = 0
            target.last_failed_at = None
            if user is _UNSET:
                target.save_sync()
        _MEMORY_ATTEMPTS.pop(cls._attempts_key(identifier), None)

    @classmethod
    async def _clear_attempts_async(
        cls, identifier: str, user: Any = _UNSET
    ) -> None:
        """Async :meth:`_clear_attempts`."""
        key = cls._lockout_key(identifier)
        if key:
            try:
                record = await LockoutRecord.objects.filter(
                    identifier_key=key
                ).first()
                if record is not None:
                    await record.delete()
            except Exception:
                pass
        target = await cls._find_user_async(identifier) if user is _UNSET else user
        if target is not None:
            target.failed_attempts = 0
            target.last_failed_at = None
            if user is _UNSET:
                await target.save()
        _MEMORY_ATTEMPTS.pop(cls._attempts_key(identifier), None)

    @classmethod
    def _is_locked_out(cls, identifier: str, user: Any = _UNSET) -> bool:
        if cls.max_attempts <= 0:
            return False
        key = cls._lockout_key(identifier)
        if key:
            try:
                record = LockoutRecord.objects.filter_sync(
                    identifier_key=key
                ).first_sync()
                if record is not None:
                    return cls._record_is_locked(record)
            except Exception:
                pass
        target = cls._find_user_sync(identifier) if user is _UNSET else user
        if target is not None:
            return cls._lockout_active(
                int(target.failed_attempts or 0), target.last_failed_at
            )
        count, last = _MEMORY_ATTEMPTS.get(cls._attempts_key(identifier), (0, None))
        return cls._lockout_active(count, last)

    @classmethod
    async def _is_locked_out_async(
        cls, identifier: str, user: Any = _UNSET
    ) -> bool:
        """Async :meth:`_is_locked_out`."""
        if cls.max_attempts <= 0:
            return False
        key = cls._lockout_key(identifier)
        if key:
            try:
                record = await LockoutRecord.objects.filter(
                    identifier_key=key
                ).first()
                if record is not None:
                    return cls._record_is_locked(record)
            except Exception:
                pass
        target = await cls._find_user_async(identifier) if user is _UNSET else user
        if target is not None:
            return cls._lockout_active(
                int(target.failed_attempts or 0), target.last_failed_at
            )
        count, last = _MEMORY_ATTEMPTS.get(cls._attempts_key(identifier), (0, None))
        return cls._lockout_active(count, last)

    @classmethod
    def unlock_identifier(cls, identifier: str) -> None:
        """Manually clear lockout state for ``identifier`` (sync)."""
        cls._clear_attempts(identifier)

    @classmethod
    async def unlock_identifier_async(cls, identifier: str) -> None:
        """Manually clear lockout state for ``identifier`` (async)."""
        await cls._clear_attempts_async(identifier)

    @classmethod
    def _ensure_local_identity_sync(
        cls, user: UserBuiltin, *, touch: bool = False
    ) -> Optional[UserIdentity]:
        """Lazily create or touch the ``"local"`` :class:`UserIdentity` (sync)."""
        canonical_uid = security.canonical_record_id(user.id)
        if not canonical_uid:
            return None
        try:
            key = UserIdentity.build_identity_key("local", canonical_uid)
            ident = UserIdentity.objects.filter_sync(
                identity_key=key
            ).first_sync()
            if ident is None:
                ident = UserIdentity.create(
                    canonical_uid,
                    "local",
                    canonical_uid,
                    email=user.email,
                    email_verified=bool(user.confirmed_at),
                )
                if touch:
                    ident.last_used_at = _utcnow()
                    ident.save_sync()
                return ident
            if touch:
                now = _utcnow()
                ident.last_used_at = now
                ident.email = (
                    user.email.strip().lower()
                    if isinstance(user.email, str) and user.email.strip()
                    else ident.email
                )
                ident.email_verified = bool(user.confirmed_at)
                ident.updated_at = now
                ident.save_sync()
            return ident
        except Exception:
            return None

    @classmethod
    async def _ensure_local_identity_async(
        cls, user: UserBuiltin, *, touch: bool = False
    ) -> Optional[UserIdentity]:
        """Lazily create or touch the ``"local"`` :class:`UserIdentity` (async)."""
        canonical_uid = security.canonical_record_id(user.id)
        if not canonical_uid:
            return None
        try:
            key = UserIdentity.build_identity_key("local", canonical_uid)
            ident = await UserIdentity.objects.filter(identity_key=key).first()
            if ident is None:
                ident = await UserIdentity.create_async(
                    canonical_uid,
                    "local",
                    canonical_uid,
                    email=user.email,
                    email_verified=bool(user.confirmed_at),
                )
                if touch:
                    ident.last_used_at = _utcnow()
                    await ident.save()
                return ident
            if touch:
                now = _utcnow()
                ident.last_used_at = now
                ident.email = (
                    user.email.strip().lower()
                    if isinstance(user.email, str) and user.email.strip()
                    else ident.email
                )
                ident.email_verified = bool(user.confirmed_at)
                ident.updated_at = now
                await ident.save()
            return ident
        except Exception:
            return None

    @classmethod
    def _find_user_sync(cls, identifier: str) -> Optional[UserBuiltin]:
        """Look up a user by username or email (sync)."""
        if not identifier or not isinstance(identifier, str):
            return None
        user = cls._user_class.objects.filter_sync(username=identifier).first_sync()
        if user is None:
            user = cls._user_class.objects.filter_sync(email=identifier).first_sync()
        return user

    @classmethod
    async def _find_user_async(cls, identifier: str) -> Optional[UserBuiltin]:
        """Look up a user by username or email (async)."""
        if not identifier or not isinstance(identifier, str):
            return None
        user = await cls._user_class.objects.filter(username=identifier).first()
        if user is None:
            user = await cls._user_class.objects.filter(email=identifier).first()
        return user

    @classmethod
    def _check_credentials(
        cls, user: Optional[UserBuiltin], password: str
    ) -> UserBuiltin:
        """Validate credentials for an already-loaded ``user``.

        A missing user still pays for an Argon2 verification so the response
        time does not reveal whether the account exists.
        """
        if user is None:
            security.dummy_verify()
            raise AuthenticationError("Invalid credentials")
        if not user.verify_password(password):
            raise AuthenticationError("Invalid credentials")
        if not user.is_active:
            raise AuthenticationError("Invalid credentials")
        return user

    @classmethod
    async def _check_credentials_async(
        cls, user: Optional[UserBuiltin], password: str
    ) -> UserBuiltin:
        return cls._check_credentials(user, password)

    # ------------------------------------------------------------------ #
    # Registration
    # ------------------------------------------------------------------ #

    @classmethod
    def _validate_registration(
        cls, username: str, email: str, password: str
    ) -> None:
        if not username or not isinstance(username, str):
            raise ValueError("username is required")
        if not email or not isinstance(email, str):
            raise ValueError("email is required")
        if not password or not isinstance(password, str):
            raise ValueError("password is required")

    @classmethod
    def register_user(
        cls,
        username: str,
        email: str,
        password: str,
        is_admin: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> "tuple":
        """Register a user (sync).

        Returns:
            ``(user, True)`` on success, or ``(None, False)`` when the
            username or email is already taken. The conflicting account is
            never returned; 0.1.x did, which handed the caller another
            user's password hash, salt, TOTP secret, and login token.
        """
        cls._validate_registration(username, email, password)

        existing = cls._user_class.objects.filter_sync(username=username).first_sync()
        if existing is None:
            existing = cls._user_class.objects.filter_sync(email=email).first_sync()
        if existing is not None:
            SecurityEvent.log_event(
                event_type="user_registered",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "username or email already registered"},
            )
            return None, False

        try:
            user = cls._user_class.create_user(
                username=username,
                email=email,
                password=password,
                is_admin=is_admin,
                metadata=metadata,
            )
        except Exception as exc:
            # A concurrent registration can slip between the check above and
            # the write. The unique index is the real guard, so translate the
            # driver's constraint error into the same (None, False) result.
            if _is_unique_violation(exc):
                return None, False
            raise

        cls._ensure_local_identity_sync(user, touch=False)

        SecurityEvent.log_event(
            event_type="user_registered",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "email": user.email},
        )
        return user, True

    @classmethod
    async def register_user_async(
        cls,
        username: str,
        email: str,
        password: str,
        is_admin: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> "tuple":
        """Register a user (async). See :meth:`register_user`."""
        cls._validate_registration(username, email, password)

        existing = await cls._user_class.objects.filter(username=username).first()
        if existing is None:
            existing = await cls._user_class.objects.filter(email=email).first()
        if existing is not None:
            await SecurityEvent.log_event_async(
                event_type="user_registered",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "username or email already registered"},
            )
            return None, False

        try:
            user = await cls._user_class.create_user_async(
                username=username,
                email=email,
                password=password,
                is_admin=is_admin,
                metadata=metadata,
            )
        except Exception as exc:
            if _is_unique_violation(exc):
                return None, False
            raise

        await cls._ensure_local_identity_async(user, touch=False)

        await SecurityEvent.log_event_async(
            event_type="user_registered",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "email": user.email},
        )
        return user, True

    # ------------------------------------------------------------------ #
    # Password authentication
    # ------------------------------------------------------------------ #

    @classmethod
    def authenticate(
        cls,
        username_or_email: str,
        password: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        *,
        org_id: Optional[Any] = None,
    ) -> UserBuiltin:
        """Authenticate with a username or email and password (sync).

        When ``org_id`` is provided (accepts an :class:`Organization`, record
        ID, or slug), the organization must be active and the user must hold an
        active :class:`OrgMembership` in it.

        Raises:
            LockoutError: too many recent failures for this identifier.
            AuthenticationError: invalid credentials.
            PermissionDenied: ``org_id`` was supplied and the user is not an
                active member of an active organization.
        """
        # One lookup serves both the lockout check and the credential check.
        user = cls._find_user_sync(username_or_email)
        if cls._is_locked_out(username_or_email, user):
            SecurityEvent.log_event(
                event_type="account_locked",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"identifier_fp": cls._lockout_key(username_or_email)},
            )
            raise LockoutError("Too many failed attempts; try again later")

        try:
            authenticated = cls._check_credentials(user, password or "")
        except AuthenticationError:
            cls._bump_attempts(username_or_email, user)
            SecurityEvent.log_event(
                event_type="user_unauthenticated",
                user_id=user.id if user else None,
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "identifier_fp": cls._lockout_key(username_or_email),
                    "reason": "Invalid credentials",
                },
            )
            raise

        # Opportunistically re-hash a legacy PBKDF2 hash on a successful
        # login, the only moment the plaintext password is available.
        if user is not None and user.upgrade_password_hash_with(password or ""):
            user.save_sync()

        cls._clear_attempts(username_or_email, authenticated)
        authenticated.last_login = _utcnow()
        authenticated.save_sync()
        cls._ensure_local_identity_sync(authenticated, touch=True)

        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = cls._resolve_org_sync(org_id)
            resolved_org_id = security.canonical_record_id(org.id) if org else None
            membership = (
                cls.get_org_membership(org, authenticated)
                if (org is not None and org.is_active)
                else None
            )
            if membership is None or not membership.is_active:
                SecurityEvent.log_event(
                    event_type="permission_denied",
                    user_id=authenticated.id,
                    org_id=resolved_org_id,
                    actor_type="user",
                    ip_address=ip_address,
                    user_agent=user_agent,
                    details={
                        "username": authenticated.username,
                        "reason": "User is not an active member of organization",
                    },
                )
                raise PermissionDenied(
                    "User is not an active member of this organization"
                )

        SecurityEvent.log_event(
            event_type="user_authenticated",
            user_id=authenticated.id,
            org_id=resolved_org_id,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": authenticated.username},
        )
        return authenticated

    @classmethod
    async def authenticate_async(
        cls,
        username_or_email: str,
        password: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        *,
        org_id: Optional[Any] = None,
    ) -> UserBuiltin:
        """Authenticate with a username or email and password (async)."""
        # One lookup serves both the lockout check and the credential check.
        user = await cls._find_user_async(username_or_email)
        if await cls._is_locked_out_async(username_or_email, user):
            await SecurityEvent.log_event_async(
                event_type="account_locked",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"identifier_fp": cls._lockout_key(username_or_email)},
            )
            raise LockoutError("Too many failed attempts; try again later")

        try:
            authenticated = await cls._check_credentials_async(user, password or "")
        except AuthenticationError:
            await cls._bump_attempts_async(username_or_email, user)
            await SecurityEvent.log_event_async(
                event_type="user_unauthenticated",
                user_id=user.id if user else None,
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "identifier_fp": cls._lockout_key(username_or_email),
                    "reason": "Invalid credentials",
                },
            )
            raise

        if user is not None and user.upgrade_password_hash_with(password or ""):
            await user.save()

        await cls._clear_attempts_async(username_or_email, authenticated)
        authenticated.last_login = _utcnow()
        await authenticated.save()
        await cls._ensure_local_identity_async(authenticated, touch=True)

        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = await cls._resolve_org_async(org_id)
            resolved_org_id = security.canonical_record_id(org.id) if org else None
            membership = (
                await cls.get_org_membership_async(org, authenticated)
                if (org is not None and org.is_active)
                else None
            )
            if membership is None or not membership.is_active:
                await SecurityEvent.log_event_async(
                    event_type="permission_denied",
                    user_id=authenticated.id,
                    org_id=resolved_org_id,
                    actor_type="user",
                    ip_address=ip_address,
                    user_agent=user_agent,
                    details={
                        "username": authenticated.username,
                        "reason": "User is not an active member of organization",
                    },
                )
                raise PermissionDenied(
                    "User is not an active member of this organization"
                )

        await SecurityEvent.log_event_async(
            event_type="user_authenticated",
            user_id=authenticated.id,
            org_id=resolved_org_id,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": authenticated.username},
        )
        return authenticated

    # ------------------------------------------------------------------ #
    # API key authentication
    # ------------------------------------------------------------------ #

    @staticmethod
    def _api_key_actor_info(
        principal: Union[UserBuiltin, ServiceAccount],
    ) -> Tuple[str, Any, str, Optional[str]]:
        if isinstance(principal, ServiceAccount):
            return (
                "service_account",
                principal.id,
                principal.name,
                security.canonical_record_id(principal.org_id),
            )
        return ("user", principal.id, principal.username, None)

    @staticmethod
    def _evaluate_api_key_policy(
        key: APIKey,
        principal: Union[UserBuiltin, ServiceAccount],
        *,
        key_org_id: Optional[str],
        requested_org_supplied: bool,
        requested_org: Optional[Organization],
        bound_org: Optional[Organization],
        membership: Optional[OrgMembership],
        ip_address: Optional[str],
        required_scopes: Optional[Sequence[str]],
    ) -> Tuple[Optional[str], Optional[Tuple[str, str, Dict[str, Any]]]]:
        """Evaluate IP, tenant, membership, and scope policies for an API key.

        Returns ``(resolved_org_id, denial)`` where ``denial`` is ``None`` on
        success or ``(event_type, message, details)`` when access is refused.
        """
        _, _, actor_name, _ = SurrealEngineAuth._api_key_actor_info(principal)
        resolved_org_id = key_org_id

        if not key.allows_ip(ip_address):
            return resolved_org_id, (
                "api_key_ip_denied",
                "API key is not permitted from this IP address",
                {
                    "actor": actor_name,
                    "api_key_id": key.key_id,
                    "key_prefix": key.key_prefix,
                },
            )

        effective_org: Optional[Organization] = None
        if requested_org_supplied:
            if requested_org is None or not requested_org.is_active:
                target_id = (
                    security.canonical_record_id(requested_org.id)
                    if requested_org
                    else resolved_org_id
                )
                return target_id, (
                    "permission_denied",
                    "Organization is not active",
                    {
                        "actor": actor_name,
                        "api_key_id": key.key_id,
                        "reason": "Organization not found or inactive",
                    },
                )
            req_org_id = security.canonical_record_id(requested_org.id)
            if key_org_id is not None and key_org_id != req_org_id:
                return req_org_id, (
                    "permission_denied",
                    "API key is bound to a different organization",
                    {
                        "actor": actor_name,
                        "api_key_id": key.key_id,
                        "reason": "API key is bound to a different organization",
                    },
                )
            effective_org = requested_org
            resolved_org_id = req_org_id
        elif key_org_id is not None:
            if bound_org is None or not bound_org.is_active:
                return key_org_id, (
                    "permission_denied",
                    "Organization is not active",
                    {
                        "actor": actor_name,
                        "api_key_id": key.key_id,
                        "reason": "Bound organization is inactive",
                    },
                )
            effective_org = bound_org

        if effective_org is not None and isinstance(principal, UserBuiltin):
            if membership is None or not membership.is_active:
                return resolved_org_id, (
                    "permission_denied",
                    "User is not an active member of this organization",
                    {
                        "username": principal.username,
                        "api_key_id": key.key_id,
                        "reason": "Key owner is not an active member of organization",
                    },
                )

        if required_scopes:
            missing = security.missing_scopes(key.scopes or [], required_scopes)
            if missing:
                return resolved_org_id, (
                    "scope_denied",
                    "API key missing required scope(s): " + ", ".join(missing),
                    {
                        "actor": actor_name,
                        "api_key_id": key.key_id,
                        "missing_scopes": missing,
                    },
                )

        return resolved_org_id, None

    @classmethod
    def _load_api_key_principal_sync(
        cls, key: APIKey
    ) -> Tuple[Optional[Union[UserBuiltin, ServiceAccount]], str, str]:
        if key.service_account_id is not None:
            sa = ServiceAccount.objects.get_sync(
                id=key.service_account_id, allow_none=True
            )
            if sa is None or not sa.is_active:
                return None, "service_account", "Service account missing or inactive"
            return sa, "service_account", ""
        user = cls._user_class.objects.get_sync(id=key.user, allow_none=True)
        if user is None or not user.is_active:
            return None, "user", "Key owner missing or inactive"
        return user, "user", ""

    @classmethod
    async def _load_api_key_principal_async(
        cls, key: APIKey
    ) -> Tuple[Optional[Union[UserBuiltin, ServiceAccount]], str, str]:
        if key.service_account_id is not None:
            sa = await ServiceAccount.objects.get(
                id=key.service_account_id, allow_none=True
            )
            if sa is None or not sa.is_active:
                return None, "service_account", "Service account missing or inactive"
            return sa, "service_account", ""
        user = await cls._user_class.objects.get(id=key.user, allow_none=True)
        if user is None or not user.is_active:
            return None, "user", "Key owner missing or inactive"
        return user, "user", ""

    @classmethod
    def authenticate_api_key_context(
        cls,
        api_key: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        *,
        required_scopes: Optional[Sequence[str]] = None,
        org_id: Optional[Any] = None,
    ) -> Tuple[Union[UserBuiltin, ServiceAccount], APIKey]:
        """Authenticate an API key and return ``(principal, api_key)`` (sync)."""
        key = APIKey.verify_key(
            api_key,
            app_secret=cls.get_app_secret(),
            secondary_secrets=cls.get_secondary_app_secrets(),
        )
        if key is None:
            SecurityEvent.log_event(
                event_type="api_key_authentication_failed",
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "key_fp": security.fingerprint(api_key),
                    "reason": "Unknown, revoked, or expired API key",
                },
            )
            raise AuthenticationError("Invalid API key")

        principal, actor_type, failure_reason = cls._load_api_key_principal_sync(key)
        if principal is None:
            SecurityEvent.log_event(
                event_type="api_key_authentication_failed",
                actor_type=actor_type,
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "key_fp": security.fingerprint(api_key),
                    "reason": failure_reason,
                },
            )
            raise AuthenticationError("Invalid API key")

        _, actor_id, actor_name, principal_org_id = cls._api_key_actor_info(principal)
        key_org_id = security.canonical_record_id(key.org_id) or principal_org_id
        requested_org = cls._resolve_org_sync(org_id) if org_id is not None else None
        bound_org = (
            Organization.objects.get_sync(id=key_org_id, allow_none=True)
            if (org_id is None and key_org_id is not None)
            else None
        )
        effective_org = requested_org if org_id is not None else bound_org
        membership = (
            cls.get_org_membership(effective_org, principal)
            if (
                effective_org is not None
                and effective_org.is_active
                and isinstance(principal, UserBuiltin)
            )
            else None
        )

        resolved_org_id, denial = cls._evaluate_api_key_policy(
            key,
            principal,
            key_org_id=key_org_id,
            requested_org_supplied=(org_id is not None),
            requested_org=requested_org,
            bound_org=bound_org,
            membership=membership,
            ip_address=ip_address,
            required_scopes=required_scopes,
        )
        if denial is not None:
            event_type, message, details = denial
            SecurityEvent.log_event(
                event_type=event_type,
                user_id=actor_id,
                org_id=resolved_org_id,
                actor_type=actor_type,
                ip_address=ip_address,
                user_agent=user_agent,
                details=details,
            )
            raise PermissionDenied(message)

        SecurityEvent.log_event(
            event_type="api_key_authentication_succeeded",
            user_id=actor_id,
            org_id=resolved_org_id,
            actor_type=actor_type,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": actor_name,
                "api_key_id": key.key_id,
                "key_prefix": key.key_prefix,
            },
        )
        return principal, key

    @classmethod
    async def authenticate_api_key_context_async(
        cls,
        api_key: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        *,
        required_scopes: Optional[Sequence[str]] = None,
        org_id: Optional[Any] = None,
    ) -> Tuple[Union[UserBuiltin, ServiceAccount], APIKey]:
        """Authenticate an API key and return ``(principal, api_key)`` (async)."""
        key = await APIKey.verify_key_async(
            api_key,
            app_secret=cls.get_app_secret(),
            secondary_secrets=cls.get_secondary_app_secrets(),
        )
        if key is None:
            await SecurityEvent.log_event_async(
                event_type="api_key_authentication_failed",
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "key_fp": security.fingerprint(api_key),
                    "reason": "Unknown, revoked, or expired API key",
                },
            )
            raise AuthenticationError("Invalid API key")

        principal, actor_type, failure_reason = (
            await cls._load_api_key_principal_async(key)
        )
        if principal is None:
            await SecurityEvent.log_event_async(
                event_type="api_key_authentication_failed",
                actor_type=actor_type,
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "key_fp": security.fingerprint(api_key),
                    "reason": failure_reason,
                },
            )
            raise AuthenticationError("Invalid API key")

        _, actor_id, actor_name, principal_org_id = cls._api_key_actor_info(principal)
        key_org_id = security.canonical_record_id(key.org_id) or principal_org_id
        requested_org = (
            await cls._resolve_org_async(org_id) if org_id is not None else None
        )
        bound_org = (
            await Organization.objects.get(id=key_org_id, allow_none=True)
            if (org_id is None and key_org_id is not None)
            else None
        )
        effective_org = requested_org if org_id is not None else bound_org
        membership = (
            await cls.get_org_membership_async(effective_org, principal)
            if (
                effective_org is not None
                and effective_org.is_active
                and isinstance(principal, UserBuiltin)
            )
            else None
        )

        resolved_org_id, denial = cls._evaluate_api_key_policy(
            key,
            principal,
            key_org_id=key_org_id,
            requested_org_supplied=(org_id is not None),
            requested_org=requested_org,
            bound_org=bound_org,
            membership=membership,
            ip_address=ip_address,
            required_scopes=required_scopes,
        )
        if denial is not None:
            event_type, message, details = denial
            await SecurityEvent.log_event_async(
                event_type=event_type,
                user_id=actor_id,
                org_id=resolved_org_id,
                actor_type=actor_type,
                ip_address=ip_address,
                user_agent=user_agent,
                details=details,
            )
            raise PermissionDenied(message)

        await SecurityEvent.log_event_async(
            event_type="api_key_authentication_succeeded",
            user_id=actor_id,
            org_id=resolved_org_id,
            actor_type=actor_type,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": actor_name,
                "api_key_id": key.key_id,
                "key_prefix": key.key_prefix,
            },
        )
        return principal, key

    @classmethod
    def authenticate_with_api_key(
        cls,
        api_key: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        *,
        required_scopes: Optional[Sequence[str]] = None,
        org_id: Optional[Any] = None,
    ) -> Union[UserBuiltin, ServiceAccount]:
        """Authenticate with an API key (sync).

        Returns the owning :class:`UserBuiltin` or :class:`ServiceAccount`.
        """
        principal, _ = cls.authenticate_api_key_context(
            api_key,
            ip_address=ip_address,
            user_agent=user_agent,
            required_scopes=required_scopes,
            org_id=org_id,
        )
        return principal

    @classmethod
    async def authenticate_with_api_key_async(
        cls,
        api_key: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        *,
        required_scopes: Optional[Sequence[str]] = None,
        org_id: Optional[Any] = None,
    ) -> Union[UserBuiltin, ServiceAccount]:
        """Authenticate with an API key (async). See the sync variant."""
        principal, _ = await cls.authenticate_api_key_context_async(
            api_key,
            ip_address=ip_address,
            user_agent=user_agent,
            required_scopes=required_scopes,
            org_id=org_id,
        )
        return principal

    # ------------------------------------------------------------------ #
    # API key management
    # ------------------------------------------------------------------ #

    @classmethod
    def create_api_key(
        cls,
        user: UserBuiltin,
        name: str,
        expires_in_days: int = 365,
        scopes: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        *,
        org_id: Optional[Any] = None,
        allowed_ips: Optional[Iterable[str]] = None,
        key_prefix: Optional[str] = security.DEFAULT_API_KEY_PREFIX,
    ) -> Dict[str, Any]:
        """Create an API key for ``user`` (sync).

        The returned dict has a ``key`` (public fields) and ``api_key``
        (plaintext, shown once).
        """
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = cls._resolve_org_sync(org_id)
            if org is None or not org.is_active:
                raise PermissionDenied("Organization is not active")
            membership = cls.get_org_membership(org, user)
            if membership is None or not membership.is_active:
                raise PermissionDenied(
                    "User is not an active member of this organization"
                )
            resolved_org_id = security.canonical_record_id(org.id)

        result = user.create_api_key(
            name=name,
            expires_in_days=expires_in_days,
            scopes=scopes,
            metadata=metadata,
            org_id=resolved_org_id,
            allowed_ips=allowed_ips,
            key_prefix=key_prefix,
        )
        SecurityEvent.log_event(
            event_type="api_key_created",
            user_id=user.id,
            org_id=resolved_org_id,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": user.username,
                "api_key_id": result["key"]["key_id"],
                "key_prefix": result["key"].get("key_prefix"),
                "api_key_name": name,
            },
        )
        return result

    @classmethod
    async def create_api_key_async(
        cls,
        user: UserBuiltin,
        name: str,
        expires_in_days: int = 365,
        scopes: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        *,
        org_id: Optional[Any] = None,
        allowed_ips: Optional[Iterable[str]] = None,
        key_prefix: Optional[str] = security.DEFAULT_API_KEY_PREFIX,
    ) -> Dict[str, Any]:
        """Create an API key for ``user`` (async)."""
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = await cls._resolve_org_async(org_id)
            if org is None or not org.is_active:
                raise PermissionDenied("Organization is not active")
            membership = await cls.get_org_membership_async(org, user)
            if membership is None or not membership.is_active:
                raise PermissionDenied(
                    "User is not an active member of this organization"
                )
            resolved_org_id = security.canonical_record_id(org.id)

        result = await user.create_api_key_async(
            name=name,
            expires_in_days=expires_in_days,
            scopes=scopes,
            metadata=metadata,
            org_id=resolved_org_id,
            allowed_ips=allowed_ips,
            key_prefix=key_prefix,
        )
        await SecurityEvent.log_event_async(
            event_type="api_key_created",
            user_id=user.id,
            org_id=resolved_org_id,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": user.username,
                "api_key_id": result["key"]["key_id"],
                "key_prefix": result["key"].get("key_prefix"),
                "api_key_name": name,
            },
        )
        return result

    @classmethod
    def revoke_api_key(
        cls,
        user: UserBuiltin,
        key_id: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Revoke one of ``user``'s keys (sync)."""
        result = user.revoke_api_key(key_id)
        if result:
            SecurityEvent.log_event(
                event_type="api_key_revoked",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={"username": user.username, "api_key_id": key_id},
            )
        return result

    @classmethod
    async def revoke_api_key_async(
        cls,
        user: UserBuiltin,
        key_id: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Revoke one of ``user``'s keys (async)."""
        result = await user.revoke_api_key_async(key_id)
        if result:
            await SecurityEvent.log_event_async(
                event_type="api_key_revoked",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={"username": user.username, "api_key_id": key_id},
            )
        return result

    @classmethod
    def refresh_api_key(
        cls,
        api_key: APIKey,
        expires_in_days: int = 365,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> APIKey:
        """Extend a key's expiry (sync)."""
        old_expires_at = api_key.expires_at
        api_key.refresh(expires_in_days)
        SecurityEvent.log_event(
            event_type="api_key_refreshed",
            user_id=api_key.user,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "api_key_id": api_key.key_id,
                "old_expires_at": old_expires_at.isoformat() if old_expires_at else None,
                "new_expires_at": api_key.expires_at.isoformat()
                if api_key.expires_at
                else None,
            },
        )
        return api_key

    @classmethod
    async def refresh_api_key_async(
        cls,
        api_key: APIKey,
        expires_in_days: int = 365,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> APIKey:
        """Extend a key's expiry (async)."""
        old_expires_at = api_key.expires_at
        await api_key.refresh_async(expires_in_days)
        await SecurityEvent.log_event_async(
            event_type="api_key_refreshed",
            user_id=api_key.user,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "api_key_id": api_key.key_id,
                "old_expires_at": old_expires_at.isoformat() if old_expires_at else None,
                "new_expires_at": api_key.expires_at.isoformat()
                if api_key.expires_at
                else None,
            },
        )
        return api_key

    @staticmethod
    def get_api_key(
        key_id: str, dereference: bool = True
    ) -> Optional[APIKey]:
        """Fetch a key by its public ``key_id`` (sync)."""
        return APIKey.objects.get_sync(
            key_id=key_id, dereference=dereference, allow_none=True
        )

    @staticmethod
    async def get_api_key_async(
        key_id: str, dereference: bool = True
    ) -> Optional[APIKey]:
        """Fetch a key by its public ``key_id`` (async)."""
        return await APIKey.objects.get(
            key_id=key_id, dereference=dereference, allow_none=True
        )

    @staticmethod
    def list_api_keys(user: UserBuiltin) -> List[APIKey]:
        """All of ``user``'s keys (sync)."""
        return user.get_api_keys()

    @staticmethod
    async def list_api_keys_async(user: UserBuiltin) -> List[APIKey]:
        """All of ``user``'s keys (async)."""
        return await user.get_api_keys_async()

    @staticmethod
    def list_active_api_keys(user: UserBuiltin) -> List[APIKey]:
        """Keys of ``user`` that still authenticate (sync)."""
        return user.get_active_api_keys()

    @staticmethod
    async def list_active_api_keys_async(user: UserBuiltin) -> List[APIKey]:
        """Keys of ``user`` that still authenticate (async)."""
        return await user.get_active_api_keys_async()

    # ------------------------------------------------------------------ #
    # User lookup and management
    # ------------------------------------------------------------------ #

    @classmethod
    def get_user_by_id(cls, user_id: str) -> Optional[UserBuiltin]:
        """Fetch a user by record id (sync)."""
        return cls._user_class.objects.get_sync(id=user_id, allow_none=True)

    @classmethod
    async def get_user_by_id_async(cls, user_id: str) -> Optional[UserBuiltin]:
        """Fetch a user by record id (async)."""
        return await cls._user_class.objects.get(id=user_id, allow_none=True)

    @classmethod
    def get_user_by_username(cls, username: str) -> Optional[UserBuiltin]:
        """Fetch a user by username (sync)."""
        return cls._user_class.objects.get_sync(
            username=username, allow_none=True
        )

    @classmethod
    async def get_user_by_username_async(cls, username: str) -> Optional[UserBuiltin]:
        """Fetch a user by username (async)."""
        return await cls._user_class.objects.get(username=username, allow_none=True)

    @classmethod
    def get_user_by_email(cls, email: str) -> Optional[UserBuiltin]:
        """Fetch a user by email (sync)."""
        return cls._user_class.objects.get_sync(email=email, allow_none=True)

    @classmethod
    async def get_user_by_email_async(cls, email: str) -> Optional[UserBuiltin]:
        """Fetch a user by email (async)."""
        return await cls._user_class.objects.get(email=email, allow_none=True)

    @classmethod
    def _count_users_sync(cls) -> int:
        """Total number of user records (sync).

        ``QuerySet.count_sync()`` is not usable here: it runs
        ``SELECT count() FROM users`` without ``GROUP ALL``, which returns one
        row per record, and surrealengine reads only the first — so three
        users counted as one. ``GROUP ALL`` collapses to a single row.
        """
        connection = get_active_connection(async_mode=False)
        table = escape_identifier(cls._user_class._get_collection_name())
        rows = connection.query(f"SELECT count() FROM {table} GROUP ALL")
        if not rows or not rows[0]:
            return 0
        row = rows[0][0] if isinstance(rows[0], list) else rows[0]
        if not isinstance(row, dict):
            return 0
        for value in row.values():
            if isinstance(value, (int, float)):
                return int(value)
        return 0

    @classmethod
    async def _count_users_async(cls) -> int:
        """Total number of user records (async). See :meth:`_count_users_sync`."""
        connection = get_active_connection(async_mode=True)
        table = escape_identifier(cls._user_class._get_collection_name())
        rows = await connection.query(f"SELECT count() FROM {table} GROUP ALL")
        if not rows or not rows[0]:
            return 0
        row = rows[0][0] if isinstance(rows[0], list) else rows[0]
        if not isinstance(row, dict):
            return 0
        for value in row.values():
            if isinstance(value, (int, float)):
                return int(value)
        return 0

    @classmethod
    def list_users(
        cls, page_number: int = 1, page_size: int = 100
    ) -> Dict[str, Any]:
        """Paginated user list (sync).

        The ``size`` key is retained for 0.1.x callers.
        """
        result = cls._user_class.objects.filter_sync().paginate_sync(
            page_number, page_size
        )
        total = cls._count_users_sync()
        per_page = result.per_page
        return {
            "items": result.items,
            "total": total,
            "page": result.page,
            "size": per_page,
            "per_page": per_page,
            "pages": max(1, -(-total // per_page)) if per_page else 0,
        }

    @classmethod
    async def list_users_async(
        cls, page_number: int = 1, page_size: int = 100
    ) -> Dict[str, Any]:
        """Paginated user list (async)."""
        result = await cls._user_class.objects.filter().paginate(
            page_number, page_size
        )
        total = await cls._count_users_async()
        per_page = result.per_page
        return {
            "items": result.items,
            "total": total,
            "page": result.page,
            "size": per_page,
            "per_page": per_page,
            "pages": max(1, -(-total // per_page)) if per_page else 0,
        }

    #: Fields that :meth:`update_user` refuses to set. Each one either grants
    #: privilege, is a credential, or has a dedicated lifecycle method that
    #: must enforce side effects (for example deactivation revokes keys and
    #: email confirmation must verify ownership).
    PROTECTED_FIELDS = frozenset(
        {
            "id",
            "password_hash",
            "salt",
            "totp_secret",
            "tf_primary_method",
            "tf_phone_number",
            "tf_email_code_hash",
            "tf_email_code_expires_at",
            "tf_email_code_attempts",
            "tf_recovery_codes",
            "tf_last_totp_step",
            "login_token",
            "login_token_expires_at",
            "confirmation_token_jti",
            "confirmation_token_expires_at",
            "failed_attempts",
            "last_failed_at",
            "is_admin",
            "is_active",
            "confirmed_at",
            "last_login",
            "created_at",
            "updated_at",
        }
    )

    @staticmethod
    def _apply_user_updates(
        user: UserBuiltin,
        kwargs: Dict[str, Any],
        *,
        password_changed: bool,
    ) -> List[str]:
        old_email = getattr(user, "email", None)
        updated_fields: List[str] = []
        for key, value in kwargs.items():
            if key not in ("ip_address", "user_agent") and hasattr(user, key):
                setattr(user, key, value)
                updated_fields.append(key)

        if "email" in updated_fields and getattr(user, "email", None) != old_email:
            # An email address is only trusted after confirmation; changing it
            # must not carry the old confirmation or an emailed 2FA code forward.
            user.confirmed_at = None
            user.confirmation_token_jti = None
            user.confirmation_token_expires_at = None
            user.tf_email_code_hash = None
            user.tf_email_code_expires_at = None
            user.tf_email_code_attempts = 0

        if password_changed:
            updated_fields.append("password")
        user.updated_at = _utcnow()
        return updated_fields

    @classmethod
    def update_user(
        cls,
        user: UserBuiltin,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        **kwargs: Any,
    ) -> UserBuiltin:
        """Update user attributes (sync).

        ``password`` is handled through :meth:`UserBuiltin.update_password`.
        Attributes in :attr:`PROTECTED_FIELDS` are rejected with
        :class:`PermissionDenied`; use the dedicated methods for those.
        """
        cls._reject_protected(kwargs)

        password = kwargs.pop("password", None)
        if password is not None:
            user.update_password(password)

        updated_fields = cls._apply_user_updates(
            user, kwargs, password_changed=password is not None
        )
        user.save_sync()

        SecurityEvent.log_event(
            event_type="user_updated",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": user.username,
                # Field names only: the previous implementation logged values.
                "updated_fields": updated_fields,
            },
        )
        if password is not None:
            SecurityEvent.log_event(
                event_type="password_changed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={"username": user.username},
            )
        return user

    @classmethod
    async def update_user_async(
        cls,
        user: UserBuiltin,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        **kwargs: Any,
    ) -> UserBuiltin:
        """Update user attributes (async). See :meth:`update_user`."""
        cls._reject_protected(kwargs)

        password = kwargs.pop("password", None)
        if password is not None:
            await user.update_password_async(password)

        updated_fields = cls._apply_user_updates(
            user, kwargs, password_changed=password is not None
        )
        await user.save()

        await SecurityEvent.log_event_async(
            event_type="user_updated",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "updated_fields": updated_fields},
        )
        if password is not None:
            await SecurityEvent.log_event_async(
                event_type="password_changed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={"username": user.username},
            )
        return user

    @staticmethod
    def _reject_protected(kwargs: Dict[str, Any]) -> None:
        offending = sorted(set(kwargs) & SurrealEngineAuth.PROTECTED_FIELDS)
        if offending:
            raise PermissionDenied(
                "cannot set protected field(s): " + ", ".join(offending)
            )

    @classmethod
    def change_password(
        cls,
        user: UserBuiltin,
        new_password: str,
        current_password: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        *,
        except_session_id: Optional[str] = None,
    ) -> UserBuiltin:
        """Set a new password for ``user`` and revoke what the old one had (sync).

        Changing the password revokes the account's active sessions (unless
        preserved via ``except_session_id``), its API keys, and its
        outstanding passwordless-login and email-2FA material.

        Raises:
            AuthenticationError: ``current_password`` was supplied and is wrong.
            ValueError: ``new_password`` is empty.
        """
        cls._verify_current_password(user, current_password)

        revoked = cls._revoke_on_password_change_sync(user, ip_address, user_agent)
        revoked_sessions = cls._revoke_user_sessions_safe_sync(
            user,
            except_session_id=except_session_id,
            reason="Password changed",
            ip_address=ip_address,
            user_agent=user_agent,
        )

        user.set_password(new_password)
        # A password change is a successful authentication; the failure
        # counter that would otherwise lock the account out is cleared.
        cls._clear_attempts(user.username, user)
        user.last_login = _utcnow()
        user.save_sync()
        cls._ensure_local_identity_sync(user, touch=False)

        SecurityEvent.log_event(
            event_type="password_changed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": user.username,
                "revoked_api_keys": revoked,
                "revoked_sessions": revoked_sessions,
            },
        )
        return user

    @classmethod
    async def change_password_async(
        cls,
        user: UserBuiltin,
        new_password: str,
        current_password: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        *,
        except_session_id: Optional[str] = None,
    ) -> UserBuiltin:
        """Set a new password for ``user`` and revoke what the old one had.

        Async counterpart of :meth:`change_password`, with the same
        guarantees.
        """
        cls._verify_current_password(user, current_password)

        revoked = await cls._revoke_on_password_change_async(
            user, ip_address, user_agent
        )
        revoked_sessions = await cls._revoke_user_sessions_safe_async(
            user,
            except_session_id=except_session_id,
            reason="Password changed",
            ip_address=ip_address,
            user_agent=user_agent,
        )

        await user.set_password_async(new_password)
        await cls._clear_attempts_async(user.username, user)
        user.last_login = _utcnow()
        await user.save()
        await cls._ensure_local_identity_async(user, touch=False)

        await SecurityEvent.log_event_async(
            event_type="password_changed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": user.username,
                "revoked_api_keys": revoked,
                "revoked_sessions": revoked_sessions,
            },
        )
        return user

    @classmethod
    def _verify_current_password(
        cls, user: UserBuiltin, current_password: Optional[str]
    ) -> None:
        """Check ``current_password`` against the stored hash, if one was given."""
        if current_password is None:
            return
        if not user.verify_password(current_password):
            raise AuthenticationError("current password is incorrect")

    @classmethod
    def _revoke_on_password_change_sync(
        cls,
        user: UserBuiltin,
        ip_address: Optional[str],
        user_agent: Optional[str],
    ) -> List[str]:
        """Revoke API keys and outstanding tokens after a password change."""
        revoked: List[str] = []
        for key in user.get_active_api_keys():
            key.revoke()
            revoked.append(key.key_id)
            SecurityEvent.log_event(
                event_type="api_key_revoked",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "username": user.username,
                    "api_key_id": key.key_id,
                    "reason": "Password changed",
                },
            )
        _clear_outstanding_tokens(user)
        return revoked

    @classmethod
    async def _revoke_on_password_change_async(
        cls,
        user: UserBuiltin,
        ip_address: Optional[str],
        user_agent: Optional[str],
    ) -> List[str]:
        """Revoke API keys and outstanding tokens after a password change."""
        revoked: List[str] = []
        for key in await user.get_active_api_keys_async():
            await key.revoke_async()
            revoked.append(key.key_id)
            await SecurityEvent.log_event_async(
                event_type="api_key_revoked",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "username": user.username,
                    "api_key_id": key.key_id,
                    "reason": "Password changed",
                },
            )
        _clear_outstanding_tokens(user)
        return revoked

    @classmethod
    def deactivate_user(
        cls,
        user: UserBuiltin,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> UserBuiltin:
        """Deactivate an account and revoke all of its sessions and keys (sync).

        Sessions and keys are revoked first: 0.1.x saved the deactivation and
        then revoked keys, so a failure in between left live credentials on a
        disabled account.
        """
        revoked_sessions = cls._revoke_user_sessions_safe_sync(
            user,
            reason="User account deactivated",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        revoked: List[str] = []
        for key in user.get_active_api_keys():
            key.revoke()
            revoked.append(key.key_id)
            SecurityEvent.log_event(
                event_type="api_key_revoked",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "username": user.username,
                    "api_key_id": key.key_id,
                    "reason": "User account deactivated",
                },
            )

        user.is_active = False
        user.updated_at = _utcnow()
        user.save_sync()

        SecurityEvent.log_event(
            event_type="user_deactivated",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": user.username,
                "email": user.email,
                "revoked_api_keys": revoked,
                "revoked_sessions": revoked_sessions,
            },
        )
        return user

    @classmethod
    async def deactivate_user_async(
        cls,
        user: UserBuiltin,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> UserBuiltin:
        """Deactivate an account and revoke all of its sessions and keys (async)."""
        revoked_sessions = await cls._revoke_user_sessions_safe_async(
            user,
            reason="User account deactivated",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        revoked: List[str] = []
        for key in await user.get_active_api_keys_async():
            await key.revoke_async()
            revoked.append(key.key_id)
            await SecurityEvent.log_event_async(
                event_type="api_key_revoked",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "username": user.username,
                    "api_key_id": key.key_id,
                    "reason": "User account deactivated",
                },
            )

        user.is_active = False
        user.updated_at = _utcnow()
        await user.save()

        await SecurityEvent.log_event_async(
            event_type="user_deactivated",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": user.username,
                "email": user.email,
                "revoked_api_keys": revoked,
                "revoked_sessions": revoked_sessions,
            },
        )
        return user

    @classmethod
    def activate_user(
        cls,
        user: UserBuiltin,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> UserBuiltin:
        """Reactivate an account (sync)."""
        user.is_active = True
        user.updated_at = _utcnow()
        user.save_sync()
        SecurityEvent.log_event(
            event_type="user_activated",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "email": user.email},
        )
        return user

    @classmethod
    async def activate_user_async(
        cls,
        user: UserBuiltin,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> UserBuiltin:
        """Reactivate an account (async)."""
        user.is_active = True
        user.updated_at = _utcnow()
        await user.save()
        await SecurityEvent.log_event_async(
            event_type="user_activated",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "email": user.email},
        )
        return user

    # ------------------------------------------------------------------ #
    # Email confirmation
    # ------------------------------------------------------------------ #

    @classmethod
    def send_confirmation_email(
        cls,
        user: User,
        base_url: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        *,
        expires_in: Optional[int] = None,
    ) -> bool:
        """Email a signed confirmation link (sync).

        Issuing a new token invalidates any previously sent link.
        """
        ttl = (
            user.confirmation_token_expires_in
            if expires_in is None
            else int(expires_in)
        )
        token = user.generate_confirmation_token(expires_in=ttl)
        link = f"{base_url.rstrip('/')}/confirm-email/{token}"
        result = cls.get_email_service().send_confirmation_email_sync(
            user, link, expires_in=ttl
        )
        SecurityEvent.log_event(
            event_type="confirmation_email_sent" if result
            else "confirmation_email_send_failed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "email": user.email},
        )
        return result

    @classmethod
    async def send_confirmation_email_async(
        cls,
        user: User,
        base_url: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        *,
        expires_in: Optional[int] = None,
    ) -> bool:
        """Email a signed confirmation link (async)."""
        ttl = (
            user.confirmation_token_expires_in
            if expires_in is None
            else int(expires_in)
        )
        token = await user.generate_confirmation_token_async(expires_in=ttl)
        link = f"{base_url.rstrip('/')}/confirm-email/{token}"
        result = await cls.get_email_service().send_confirmation_email(
            user, link, expires_in=ttl
        )
        await SecurityEvent.log_event_async(
            event_type="confirmation_email_sent" if result
            else "confirmation_email_send_failed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "email": user.email},
        )
        return result

    @classmethod
    def confirm_email(
        cls,
        token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> User:
        """Redeem a confirmation token (sync).

        Raises:
            AuthenticationError: invalid, expired, or already-used token.
        """
        target_cls = (
            cls._user_class
            if hasattr(cls._user_class, "verify_confirmation_token")
            else User
        )
        user = target_cls.verify_confirmation_token(token)
        if user is None:
            SecurityEvent.log_event(
                event_type="email_confirmation_failed",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "Invalid, expired, or already-used token"},
            )
            raise AuthenticationError("Invalid confirmation token")

        SecurityEvent.log_event(
            event_type="email_confirmed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username},
        )
        return user

    @classmethod
    async def confirm_email_async(
        cls,
        token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> User:
        """Redeem a confirmation token (async)."""
        target_cls = (
            cls._user_class
            if hasattr(cls._user_class, "verify_confirmation_token_async")
            else User
        )
        user = await target_cls.verify_confirmation_token_async(token)
        if user is None:
            await SecurityEvent.log_event_async(
                event_type="email_confirmation_failed",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "Invalid, expired, or already-used token"},
            )
            raise AuthenticationError("Invalid confirmation token")

        await SecurityEvent.log_event_async(
            event_type="email_confirmed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username},
        )
        return user

    # ------------------------------------------------------------------ #
    # Two-factor authentication
    # ------------------------------------------------------------------ #

    @classmethod
    def setup_two_factor(
        cls,
        user: User,
        method: str,
        phone_number: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Enrol a 2FA method (sync)."""
        previous = user.tf_primary_method
        result = user.setup_two_factor(method, phone_number)
        SecurityEvent.log_event(
            event_type="two_factor_enabled",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "previous_method": previous},
        )
        return result

    @classmethod
    async def setup_two_factor_async(
        cls,
        user: User,
        method: str,
        phone_number: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Enrol a 2FA method (async)."""
        previous = user.tf_primary_method
        result = await user.setup_two_factor_async(method, phone_number)
        await SecurityEvent.log_event_async(
            event_type="two_factor_enabled",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "previous_method": previous},
        )
        return result

    @classmethod
    def verify_two_factor(
        cls,
        user: User,
        code: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Verify a 2FA code or recovery code (sync). Single-use."""
        ok = user.verify_two_factor(code)
        SecurityEvent.log_event(
            event_type="two_factor_verified" if ok
            else "two_factor_verification_failed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "method": user.tf_primary_method},
        )
        return ok

    @classmethod
    async def verify_two_factor_async(
        cls,
        user: User,
        code: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Verify a 2FA code or recovery code (async). Single-use."""
        ok = await user.verify_two_factor_async(code)
        await SecurityEvent.log_event_async(
            event_type="two_factor_verified" if ok
            else "two_factor_verification_failed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "method": user.tf_primary_method},
        )
        return ok

    @classmethod
    def disable_two_factor(
        cls,
        user: User,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> None:
        """Disable 2FA and discard its secrets (sync)."""
        user.disable_two_factor()
        SecurityEvent.log_event(
            event_type="two_factor_disabled",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username},
        )

    @classmethod
    async def disable_two_factor_async(
        cls,
        user: User,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> None:
        """Disable 2FA and discard its secrets (async)."""
        await user.disable_two_factor_async()
        await SecurityEvent.log_event_async(
            event_type="two_factor_disabled",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username},
        )

    @classmethod
    def _issue_email_code_or_log(
        cls,
        user: User,
        *,
        ip_address: Optional[str],
        user_agent: Optional[str],
    ) -> Optional[str]:
        """Mint an emailed 2FA code, or log why we could not.

        Returns the plaintext for the caller to email, or None. Persisting
        happens in the caller so the async path can await its own save.
        """
        if user.tf_primary_method != "email":
            SecurityEvent.log_event(
                event_type="two_factor_code_send_failed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "Email 2FA not configured"},
            )
            return None
        try:
            return user.issue_email_two_factor_code()
        except ValueError as exc:
            SecurityEvent.log_event(
                event_type="two_factor_code_send_failed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": str(exc)},
            )
            return None

    @classmethod
    async def _issue_email_code_or_log_async(
        cls,
        user: User,
        *,
        ip_address: Optional[str],
        user_agent: Optional[str],
    ) -> Optional[str]:
        """Async counterpart of :meth:`_issue_email_code_or_log`.

        Minting the code is pure and shared; the audit write is not. An async
        application has an async default connection, so the sync
        ``log_event`` here would either reach for a sync connection that does
        not exist or block the loop writing to the async one.
        """
        if user.tf_primary_method != "email":
            await SecurityEvent.log_event_async(
                event_type="two_factor_code_send_failed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "Email 2FA not configured"},
            )
            return None
        try:
            return user.issue_email_two_factor_code()
        except ValueError as exc:
            await SecurityEvent.log_event_async(
                event_type="two_factor_code_send_failed",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": str(exc)},
            )
            return None

    @classmethod
    def _log_email_code_sent(
        cls,
        user: User,
        sent: bool,
        *,
        ip_address: Optional[str],
        user_agent: Optional[str],
    ) -> None:
        SecurityEvent.log_event(
            event_type="two_factor_code_sent" if sent
            else "two_factor_code_send_failed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": user.username,
                "method": "email",
                "email": user.email,
                "expires_in": user.email_code_expires_in,
            },
        )

    @classmethod
    async def _log_email_code_sent_async(
        cls,
        user: User,
        sent: bool,
        *,
        ip_address: Optional[str],
        user_agent: Optional[str],
    ) -> None:
        """Async counterpart of :meth:`_log_email_code_sent`."""
        await SecurityEvent.log_event_async(
            event_type="two_factor_code_sent" if sent
            else "two_factor_code_send_failed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": user.username,
                "method": "email",
                "email": user.email,
                "expires_in": user.email_code_expires_in,
            },
        )

    @classmethod
    def send_two_factor_code(
        cls,
        user: User,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Email a fresh one-time 2FA code (sync).

        Returns True when the message was accepted. The code is not returned
        to the caller; 0.1.x returned it, so any endpoint that surfaced the
        return value handed out the second factor.

        The code is single-use and valid for
        ``UserBuiltin.email_code_expires_in`` seconds (five by default). 0.1.x
        emailed a rotating TOTP instead, which expires after 30 seconds --
        shorter than most mail delivery, so the code was usually dead on
        arrival.
        """
        code = cls._issue_email_code_or_log(
            user, ip_address=ip_address, user_agent=user_agent
        )
        if not code:
            return False

        # Persist before sending: if the process dies mid-send the code is
        # already dead, rather than live in memory and unverifiable.
        user.save_sync()
        sent = bool(
            cls.get_email_service().send_two_factor_code_sync(
                user, code, expires_in=user.email_code_expires_in
            )
        )
        cls._log_email_code_sent(
            user, sent, ip_address=ip_address, user_agent=user_agent
        )
        return sent

    @classmethod
    async def send_two_factor_code_async(
        cls,
        user: User,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Email a fresh one-time 2FA code (async). See
        :meth:`send_two_factor_code`."""
        code = await cls._issue_email_code_or_log_async(
            user, ip_address=ip_address, user_agent=user_agent
        )
        if not code:
            return False

        await user.save()
        sent = bool(
            await cls.get_email_service().send_two_factor_code(
                user, code, expires_in=user.email_code_expires_in
            )
        )
        await cls._log_email_code_sent_async(
            user, sent, ip_address=ip_address, user_agent=user_agent
        )
        return sent

    @staticmethod
    def generate_qrcode(user: User) -> Optional[str]:
        """SVG data URL for the user's TOTP secret (sync)."""
        if not user.totp_secret:
            return None
        return TOTPManager.generate_qrcode(user.totp_secret, user.username)

    @classmethod
    def authenticate_with_two_factor(
        cls,
        username_or_email: str,
        password: str,
        code: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> UserBuiltin:
        """Password plus 2FA (sync).

        Enforces both authenticator (TOTP) and email 2FA when configured.

        Raises:
            AuthenticationError: bad password, or 2FA is enabled and the code
                is wrong.
        """
        user = cls.authenticate(username_or_email, password, ip_address, user_agent)

        if not user.tf_primary_method:
            return user

        if user.verify_two_factor(code):
            SecurityEvent.log_event(
                event_type="two_factor_authentication_succeeded",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={"username": user.username, "method": user.tf_primary_method},
            )
            return user

        SecurityEvent.log_event(
            event_type="two_factor_authentication_failed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": user.username,
                "method": user.tf_primary_method,
                "reason": "Invalid code",
            },
        )
        raise AuthenticationError("Invalid two-factor code")

    @classmethod
    async def authenticate_with_two_factor_async(
        cls,
        username_or_email: str,
        password: str,
        code: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> UserBuiltin:
        """Password plus 2FA (async)."""
        user = await cls.authenticate_async(
            username_or_email, password, ip_address, user_agent
        )

        if not user.tf_primary_method:
            return user

        if await user.verify_two_factor_async(code):
            await SecurityEvent.log_event_async(
                event_type="two_factor_authentication_succeeded",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
                details={"username": user.username, "method": user.tf_primary_method},
            )
            return user

        await SecurityEvent.log_event_async(
            event_type="two_factor_authentication_failed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": user.username,
                "method": user.tf_primary_method,
                "reason": "Invalid code",
            },
        )
        raise AuthenticationError("Invalid two-factor code")

    # ------------------------------------------------------------------ #
    # Passwordless login
    # ------------------------------------------------------------------ #

    @classmethod
    def send_passwordless_login_link(
        cls,
        user: User,
        base_url: str,
        expires_in: int = 3600,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Email a single-use login link (sync).

        Sending a new link invalidates the previous token.
        """
        token = user.generate_login_token(expires_in)
        link = f"{base_url.rstrip('/')}/login/{token}"
        result = cls.get_email_service().send_passwordless_login_link_sync(
            user, link, expires_in=expires_in
        )
        SecurityEvent.log_event(
            event_type="passwordless_login_link_sent" if result
            else "passwordless_login_link_send_failed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "email": user.email},
        )
        return result

    @classmethod
    async def send_passwordless_login_link_async(
        cls,
        user: User,
        base_url: str,
        expires_in: int = 3600,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Email a single-use login link (async)."""
        token = await user.generate_login_token_async(expires_in)
        link = f"{base_url.rstrip('/')}/login/{token}"
        result = await cls.get_email_service().send_passwordless_login_link(
            user, link, expires_in=expires_in
        )
        await SecurityEvent.log_event_async(
            event_type="passwordless_login_link_sent" if result
            else "passwordless_login_link_send_failed",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "email": user.email},
        )
        return result

    @classmethod
    def authenticate_with_login_token(
        cls,
        token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> User:
        """Redeem a passwordless login token (sync).

        Raises:
            AuthenticationError: invalid, expired, or already-used token.
        """
        target_cls = (
            cls._user_class
            if hasattr(cls._user_class, "verify_login_token")
            else User
        )
        user = target_cls.verify_login_token(token)
        if user is None:
            SecurityEvent.log_event(
                event_type="passwordless_login_failed",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "Invalid or expired token"},
            )
            raise AuthenticationError("Invalid or expired login token")

        SecurityEvent.log_event(
            event_type="passwordless_login_succeeded",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "email": user.email},
        )
        return user

    @classmethod
    async def authenticate_with_login_token_async(
        cls,
        token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> User:
        """Redeem a passwordless login token (async)."""
        target_cls = (
            cls._user_class
            if hasattr(cls._user_class, "verify_login_token_async")
            else User
        )
        user = await target_cls.verify_login_token_async(token)
        if user is None:
            await SecurityEvent.log_event_async(
                event_type="passwordless_login_failed",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"reason": "Invalid or expired token"},
            )
            raise AuthenticationError("Invalid or expired login token")

        await SecurityEvent.log_event_async(
            event_type="passwordless_login_succeeded",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"username": user.username, "email": user.email},
        )
        return user

    # ------------------------------------------------------------------ #
    # Organizations (multi-tenancy)
    # ------------------------------------------------------------------ #

    PROTECTED_ORG_FIELDS = frozenset({"id", "is_active", "created_at", "updated_at"})

    @staticmethod
    def _resolve_user_id(user: Any) -> Optional[str]:
        if isinstance(user, UserBuiltin):
            return security.canonical_record_id(user.id)
        return security.canonical_record_id(user)

    @classmethod
    def _resolve_org_sync(cls, org: Any) -> Optional[Organization]:
        """Resolve an :class:`Organization`, record ID, or slug (sync)."""
        if org is None:
            return None
        if isinstance(org, Organization):
            if org.id is None:
                return org
            fresh = Organization.objects.get_sync(id=org.id, allow_none=True)
            return fresh if fresh is not None else org
        canonical = security.canonical_record_id(org)
        if canonical:
            found = Organization.objects.get_sync(id=canonical, allow_none=True)
            if found is not None:
                return found
        if isinstance(org, str):
            return Organization.get_by_slug(org)
        return None

    @classmethod
    async def _resolve_org_async(cls, org: Any) -> Optional[Organization]:
        """Resolve an :class:`Organization`, record ID, or slug (async)."""
        if org is None:
            return None
        if isinstance(org, Organization):
            if org.id is None:
                return org
            fresh = await Organization.objects.get(id=org.id, allow_none=True)
            return fresh if fresh is not None else org
        canonical = security.canonical_record_id(org)
        if canonical:
            found = await Organization.objects.get(id=canonical, allow_none=True)
            if found is not None:
                return found
        if isinstance(org, str):
            return await Organization.get_by_slug_async(org)
        return None

    @classmethod
    def _apply_org_updates(
        cls, org: Organization, kwargs: Dict[str, Any]
    ) -> List[str]:
        offending = sorted(set(kwargs) & cls.PROTECTED_ORG_FIELDS)
        if offending:
            raise PermissionDenied(
                "cannot set protected organization field(s): " + ", ".join(offending)
            )
        updated: List[str] = []
        for key, value in kwargs.items():
            if not hasattr(org, key):
                continue
            if key == "slug":
                value = security.normalise_slug(value)
            elif key == "name":
                if not isinstance(value, str) or not value.strip():
                    raise ValueError("organization name is required")
                value = value.strip()
            elif key == "verified_domains":
                value = Organization.normalise_domains(value)
            elif key == "allowed_auth_methods":
                value = [
                    s
                    for s in (security.normalise_scope(v) for v in (value or ()))
                    if s
                ]
            elif key in ("session_idle_ttl", "session_absolute_ttl"):
                if value is not None:
                    value = int(value)
                    if value <= 0:
                        raise ValueError(f"{key} must be positive")
            setattr(org, key, value)
            updated.append(key)
        org.updated_at = _utcnow()
        return updated

    @classmethod
    def create_organization(
        cls,
        slug: str,
        name: str,
        *,
        verified_domains: Optional[Iterable[str]] = None,
        require_mfa: bool = False,
        session_idle_ttl: Optional[int] = None,
        session_absolute_ttl: Optional[int] = None,
        allowed_auth_methods: Optional[Iterable[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Organization:
        """Create a new tenant organization (sync)."""
        try:
            org = Organization.create(
                slug,
                name,
                verified_domains=verified_domains,
                require_mfa=require_mfa,
                session_idle_ttl=session_idle_ttl,
                session_absolute_ttl=session_absolute_ttl,
                allowed_auth_methods=allowed_auth_methods,
                metadata=metadata,
            )
        except Exception as exc:
            if _is_unique_violation(exc):
                raise ValueError(f"organization slug {slug!r} already exists") from exc
            raise
        SecurityEvent.log_event(
            event_type="org_created",
            user_id=actor_user_id,
            org_id=org.id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"slug": org.slug, "name": org.name},
        )
        return org

    @classmethod
    async def create_organization_async(
        cls,
        slug: str,
        name: str,
        *,
        verified_domains: Optional[Iterable[str]] = None,
        require_mfa: bool = False,
        session_idle_ttl: Optional[int] = None,
        session_absolute_ttl: Optional[int] = None,
        allowed_auth_methods: Optional[Iterable[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Organization:
        """Create a new tenant organization (async)."""
        try:
            org = await Organization.create_async(
                slug,
                name,
                verified_domains=verified_domains,
                require_mfa=require_mfa,
                session_idle_ttl=session_idle_ttl,
                session_absolute_ttl=session_absolute_ttl,
                allowed_auth_methods=allowed_auth_methods,
                metadata=metadata,
            )
        except Exception as exc:
            if _is_unique_violation(exc):
                raise ValueError(f"organization slug {slug!r} already exists") from exc
            raise
        await SecurityEvent.log_event_async(
            event_type="org_created",
            user_id=actor_user_id,
            org_id=org.id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"slug": org.slug, "name": org.name},
        )
        return org

    @classmethod
    def get_organization(cls, org_id_or_slug: Any) -> Optional[Organization]:
        """Look up an organization by record ID or slug (sync)."""
        return cls._resolve_org_sync(org_id_or_slug)

    @classmethod
    async def get_organization_async(
        cls, org_id_or_slug: Any
    ) -> Optional[Organization]:
        """Look up an organization by record ID or slug (async)."""
        return await cls._resolve_org_async(org_id_or_slug)

    @staticmethod
    def get_organization_by_slug(slug: str) -> Optional[Organization]:
        """Look up an organization by slug (sync)."""
        return Organization.get_by_slug(slug)

    @staticmethod
    async def get_organization_by_slug_async(slug: str) -> Optional[Organization]:
        """Look up an organization by slug (async)."""
        return await Organization.get_by_slug_async(slug)

    @staticmethod
    def get_organization_by_domain(domain: str) -> Optional[Organization]:
        """Look up an active organization by verified DNS domain (sync)."""
        return Organization.get_by_domain(domain)

    @staticmethod
    async def get_organization_by_domain_async(
        domain: str,
    ) -> Optional[Organization]:
        """Look up an active organization by verified DNS domain (async)."""
        return await Organization.get_by_domain_async(domain)

    @classmethod
    def discover_organization_for_email(
        cls, email: str
    ) -> Optional[Organization]:
        """Resolve the active organization for an email's domain (sync)."""
        if not isinstance(email, str) or "@" not in email:
            return None
        domain = email.rsplit("@", 1)[1]
        return cls.get_organization_by_domain(domain)

    @classmethod
    async def discover_organization_for_email_async(
        cls, email: str
    ) -> Optional[Organization]:
        """Resolve the active organization for an email's domain (async)."""
        if not isinstance(email, str) or "@" not in email:
            return None
        domain = email.rsplit("@", 1)[1]
        return await cls.get_organization_by_domain_async(domain)

    @classmethod
    def update_organization(
        cls,
        org: Organization,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        **kwargs: Any,
    ) -> Organization:
        """Update mutable organization settings/policy (sync)."""
        updated_fields = cls._apply_org_updates(org, kwargs)
        try:
            org.save_sync()
        except Exception as exc:
            if _is_unique_violation(exc):
                raise ValueError("organization slug already exists") from exc
            raise
        SecurityEvent.log_event(
            event_type="org_updated",
            user_id=actor_user_id,
            org_id=org.id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"slug": org.slug, "updated_fields": updated_fields},
        )
        return org

    @classmethod
    async def update_organization_async(
        cls,
        org: Organization,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        **kwargs: Any,
    ) -> Organization:
        """Update mutable organization settings/policy (async)."""
        updated_fields = cls._apply_org_updates(org, kwargs)
        try:
            await org.save()
        except Exception as exc:
            if _is_unique_violation(exc):
                raise ValueError("organization slug already exists") from exc
            raise
        await SecurityEvent.log_event_async(
            event_type="org_updated",
            user_id=actor_user_id,
            org_id=org.id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"slug": org.slug, "updated_fields": updated_fields},
        )
        return org

    @classmethod
    def deactivate_organization(
        cls,
        org: Organization,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Organization:
        """Deactivate an organization, blocking tenant-scoped access (sync)."""
        org.is_active = False
        org.updated_at = _utcnow()
        org.save_sync()
        SecurityEvent.log_event(
            event_type="org_deactivated",
            user_id=actor_user_id,
            org_id=org.id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"slug": org.slug},
        )
        return org

    @classmethod
    async def deactivate_organization_async(
        cls,
        org: Organization,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Organization:
        """Deactivate an organization, blocking tenant-scoped access (async)."""
        org.is_active = False
        org.updated_at = _utcnow()
        await org.save()
        await SecurityEvent.log_event_async(
            event_type="org_deactivated",
            user_id=actor_user_id,
            org_id=org.id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"slug": org.slug},
        )
        return org

    @classmethod
    def activate_organization(
        cls,
        org: Organization,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Organization:
        """Reactivate a deactivated organization (sync)."""
        org.is_active = True
        org.updated_at = _utcnow()
        org.save_sync()
        SecurityEvent.log_event(
            event_type="org_activated",
            user_id=actor_user_id,
            org_id=org.id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"slug": org.slug},
        )
        return org

    @classmethod
    async def activate_organization_async(
        cls,
        org: Organization,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Organization:
        """Reactivate a deactivated organization (async)."""
        org.is_active = True
        org.updated_at = _utcnow()
        await org.save()
        await SecurityEvent.log_event_async(
            event_type="org_activated",
            user_id=actor_user_id,
            org_id=org.id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"slug": org.slug},
        )
        return org

    @staticmethod
    def list_organizations(*, active_only: bool = False) -> List[Organization]:
        """List organizations (sync)."""
        if active_only:
            return list(Organization.objects.filter_sync(is_active=True).all_sync())
        return list(Organization.objects.all_sync())

    @staticmethod
    async def list_organizations_async(
        *, active_only: bool = False
    ) -> List[Organization]:
        """List organizations (async)."""
        if active_only:
            return list(await Organization.objects.filter(is_active=True).all())
        return list(await Organization.objects.all())

    # ------------------------------------------------------------------ #
    # Roles
    # ------------------------------------------------------------------ #

    @classmethod
    def create_role(
        cls,
        name: str,
        permissions: Optional[Iterable[str]] = None,
        *,
        org_id: Optional[Any] = None,
        description: Optional[str] = None,
        is_system: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Role:
        """Create a global (``org_id=None``) or org-scoped role (sync)."""
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = cls._resolve_org_sync(org_id)
            if org is None:
                raise ValueError(f"organization not found: {org_id!r}")
            resolved_org_id = security.canonical_record_id(org.id)
        try:
            role = Role.create(
                name,
                permissions,
                org_id=resolved_org_id,
                description=description,
                is_system=is_system,
                metadata=metadata,
            )
        except Exception as exc:
            if _is_unique_violation(exc):
                raise ValueError(
                    f"role {name!r} already exists in this scope"
                ) from exc
            raise
        SecurityEvent.log_event(
            event_type="role_created",
            user_id=actor_user_id,
            org_id=resolved_org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"role": role.name, "permissions": role.permissions},
        )
        return role

    @classmethod
    async def create_role_async(
        cls,
        name: str,
        permissions: Optional[Iterable[str]] = None,
        *,
        org_id: Optional[Any] = None,
        description: Optional[str] = None,
        is_system: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Role:
        """Create a global (``org_id=None``) or org-scoped role (async)."""
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = await cls._resolve_org_async(org_id)
            if org is None:
                raise ValueError(f"organization not found: {org_id!r}")
            resolved_org_id = security.canonical_record_id(org.id)
        try:
            role = await Role.create_async(
                name,
                permissions,
                org_id=resolved_org_id,
                description=description,
                is_system=is_system,
                metadata=metadata,
            )
        except Exception as exc:
            if _is_unique_violation(exc):
                raise ValueError(
                    f"role {name!r} already exists in this scope"
                ) from exc
            raise
        await SecurityEvent.log_event_async(
            event_type="role_created",
            user_id=actor_user_id,
            org_id=resolved_org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"role": role.name, "permissions": role.permissions},
        )
        return role

    @classmethod
    def get_role(cls, name: str, *, org_id: Optional[Any] = None) -> Optional[Role]:
        """Look up a role by name in the global or given org scope (sync)."""
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = cls._resolve_org_sync(org_id)
            if org is None:
                return None
            resolved_org_id = security.canonical_record_id(org.id)
        try:
            key = Role.build_scope_key(name, resolved_org_id)
        except ValueError:
            return None
        return Role.objects.filter_sync(scope_key=key).first_sync()

    @classmethod
    async def get_role_async(
        cls, name: str, *, org_id: Optional[Any] = None
    ) -> Optional[Role]:
        """Look up a role by name in the global or given org scope (async)."""
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = await cls._resolve_org_async(org_id)
            if org is None:
                return None
            resolved_org_id = security.canonical_record_id(org.id)
        try:
            key = Role.build_scope_key(name, resolved_org_id)
        except ValueError:
            return None
        return await Role.objects.filter(scope_key=key).first()

    @staticmethod
    def _apply_role_updates(
        role: Role,
        permissions: Optional[Iterable[str]],
        description: Any,
        metadata: Optional[Dict[str, Any]],
    ) -> List[str]:
        updated: List[str] = []
        if permissions is not None:
            seen = set()
            clean: List[str] = []
            for p in permissions:
                norm = security.normalise_scope(p)
                if norm and norm not in seen:
                    seen.add(norm)
                    clean.append(norm)
            role.permissions = clean
            updated.append("permissions")
        if description is not _UNSET:
            role.description = description
            updated.append("description")
        if metadata is not None:
            role.metadata = metadata
            updated.append("metadata")
        role.updated_at = _utcnow()
        return updated

    @classmethod
    def update_role(
        cls,
        role: Role,
        *,
        permissions: Optional[Iterable[str]] = None,
        description: Any = _UNSET,
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Role:
        """Update role permissions, description, or metadata (sync)."""
        updated = cls._apply_role_updates(role, permissions, description, metadata)
        role.save_sync()
        SecurityEvent.log_event(
            event_type="role_updated",
            user_id=actor_user_id,
            org_id=role.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"role": role.name, "updated_fields": updated},
        )
        return role

    @classmethod
    async def update_role_async(
        cls,
        role: Role,
        *,
        permissions: Optional[Iterable[str]] = None,
        description: Any = _UNSET,
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Role:
        """Update role permissions, description, or metadata (async)."""
        updated = cls._apply_role_updates(role, permissions, description, metadata)
        await role.save()
        await SecurityEvent.log_event_async(
            event_type="role_updated",
            user_id=actor_user_id,
            org_id=role.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"role": role.name, "updated_fields": updated},
        )
        return role

    @classmethod
    def delete_role(
        cls,
        role: Role,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Delete a non-system role (sync)."""
        if role.is_system:
            raise PermissionDenied(f"cannot delete system role {role.name!r}")
        role.delete_sync()
        SecurityEvent.log_event(
            event_type="role_deleted",
            user_id=actor_user_id,
            org_id=role.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"role": role.name},
        )
        return True

    @classmethod
    async def delete_role_async(
        cls,
        role: Role,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Delete a non-system role (async)."""
        if role.is_system:
            raise PermissionDenied(f"cannot delete system role {role.name!r}")
        await role.delete()
        await SecurityEvent.log_event_async(
            event_type="role_deleted",
            user_id=actor_user_id,
            org_id=role.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"role": role.name},
        )
        return True

    @staticmethod
    def _filter_roles_for_org(
        all_roles: List[Role], resolved_org_id: Optional[str], include_global: bool
    ) -> List[Role]:
        if resolved_org_id is None:
            return [
                r for r in all_roles if security.canonical_record_id(r.org_id) is None
            ]
        result: List[Role] = []
        for role in all_roles:
            role_org = security.canonical_record_id(role.org_id)
            if role_org == resolved_org_id or (include_global and role_org is None):
                result.append(role)
        return result

    @classmethod
    def list_roles(
        cls, *, org_id: Optional[Any] = None, include_global: bool = True
    ) -> List[Role]:
        """List global roles or roles visible to ``org_id`` (sync)."""
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = cls._resolve_org_sync(org_id)
            if org is None:
                return []
            resolved_org_id = security.canonical_record_id(org.id)
        return cls._filter_roles_for_org(
            list(Role.objects.all_sync()), resolved_org_id, include_global
        )

    @classmethod
    async def list_roles_async(
        cls, *, org_id: Optional[Any] = None, include_global: bool = True
    ) -> List[Role]:
        """List global roles or roles visible to ``org_id`` (async)."""
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = await cls._resolve_org_async(org_id)
            if org is None:
                return []
            resolved_org_id = security.canonical_record_id(org.id)
        return cls._filter_roles_for_org(
            list(await Role.objects.all()), resolved_org_id, include_global
        )

    # ------------------------------------------------------------------ #
    # Organization memberships
    # ------------------------------------------------------------------ #

    @classmethod
    def add_org_member(
        cls,
        org: Any,
        user: Any,
        *,
        roles: Optional[Iterable[str]] = None,
        permissions: Optional[Iterable[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> OrgMembership:
        """Add ``user`` to ``org`` with optional roles and direct grants (sync)."""
        resolved_org = cls._resolve_org_sync(org)
        if resolved_org is None:
            raise ValueError(f"organization not found: {org!r}")
        user_id = cls._resolve_user_id(user)
        if not user_id:
            raise ValueError("user must be a persisted user or valid record ID")
        try:
            membership = OrgMembership.create(
                resolved_org.id,
                user_id,
                roles=roles,
                permissions=permissions,
                metadata=metadata,
            )
        except Exception as exc:
            if _is_unique_violation(exc):
                raise ValueError(
                    "user is already a member of this organization"
                ) from exc
            raise
        SecurityEvent.log_event(
            event_type="org_member_added",
            user_id=user_id,
            org_id=resolved_org.id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "roles": membership.roles,
                "permissions": membership.permissions,
                "actor_user_id": security.canonical_record_id(actor_user_id),
            },
        )
        return membership

    @classmethod
    async def add_org_member_async(
        cls,
        org: Any,
        user: Any,
        *,
        roles: Optional[Iterable[str]] = None,
        permissions: Optional[Iterable[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> OrgMembership:
        """Add ``user`` to ``org`` with optional roles and direct grants (async)."""
        resolved_org = await cls._resolve_org_async(org)
        if resolved_org is None:
            raise ValueError(f"organization not found: {org!r}")
        user_id = cls._resolve_user_id(user)
        if not user_id:
            raise ValueError("user must be a persisted user or valid record ID")
        try:
            membership = await OrgMembership.create_async(
                resolved_org.id,
                user_id,
                roles=roles,
                permissions=permissions,
                metadata=metadata,
            )
        except Exception as exc:
            if _is_unique_violation(exc):
                raise ValueError(
                    "user is already a member of this organization"
                ) from exc
            raise
        await SecurityEvent.log_event_async(
            event_type="org_member_added",
            user_id=user_id,
            org_id=resolved_org.id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "roles": membership.roles,
                "permissions": membership.permissions,
                "actor_user_id": security.canonical_record_id(actor_user_id),
            },
        )
        return membership

    @classmethod
    def get_org_membership(cls, org: Any, user: Any) -> Optional[OrgMembership]:
        """Look up a user's membership in ``org`` (sync)."""
        resolved_org = cls._resolve_org_sync(org)
        user_id = cls._resolve_user_id(user)
        if resolved_org is None or not user_id:
            return None
        key = OrgMembership.build_membership_key(resolved_org.id, user_id)
        return OrgMembership.objects.filter_sync(membership_key=key).first_sync()

    @classmethod
    async def get_org_membership_async(
        cls, org: Any, user: Any
    ) -> Optional[OrgMembership]:
        """Look up a user's membership in ``org`` (async)."""
        resolved_org = await cls._resolve_org_async(org)
        user_id = cls._resolve_user_id(user)
        if resolved_org is None or not user_id:
            return None
        key = OrgMembership.build_membership_key(resolved_org.id, user_id)
        return await OrgMembership.objects.filter(membership_key=key).first()

    @staticmethod
    def _apply_membership_updates(
        membership: OrgMembership,
        roles: Optional[Iterable[str]],
        permissions: Optional[Iterable[str]],
        is_active: Optional[bool],
        metadata: Optional[Dict[str, Any]],
    ) -> List[str]:
        updated: List[str] = []
        if roles is not None:
            seen = set()
            clean: List[str] = []
            for r in roles:
                norm = security.normalise_scope(r)
                if norm and norm not in seen:
                    seen.add(norm)
                    clean.append(norm)
            membership.roles = clean
            updated.append("roles")
        if permissions is not None:
            seen = set()
            clean_p: List[str] = []
            for p in permissions:
                norm = security.normalise_scope(p)
                if norm and norm not in seen:
                    seen.add(norm)
                    clean_p.append(norm)
            membership.permissions = clean_p
            updated.append("permissions")
        if is_active is not None:
            membership.is_active = bool(is_active)
            updated.append("is_active")
        if metadata is not None:
            membership.metadata = metadata
            updated.append("metadata")
        membership.updated_at = _utcnow()
        return updated

    @classmethod
    def update_org_member(
        cls,
        org: Any,
        user: Any,
        *,
        roles: Optional[Iterable[str]] = None,
        permissions: Optional[Iterable[str]] = None,
        is_active: Optional[bool] = None,
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> OrgMembership:
        """Update a user's membership in ``org`` (sync)."""
        membership = cls.get_org_membership(org, user)
        if membership is None:
            raise ValueError("membership not found")
        updated = cls._apply_membership_updates(
            membership, roles, permissions, is_active, metadata
        )
        membership.save_sync()
        SecurityEvent.log_event(
            event_type="org_member_updated",
            user_id=membership.user_id,
            org_id=membership.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"updated_fields": updated},
        )
        return membership

    @classmethod
    async def update_org_member_async(
        cls,
        org: Any,
        user: Any,
        *,
        roles: Optional[Iterable[str]] = None,
        permissions: Optional[Iterable[str]] = None,
        is_active: Optional[bool] = None,
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> OrgMembership:
        """Update a user's membership in ``org`` (async)."""
        membership = await cls.get_org_membership_async(org, user)
        if membership is None:
            raise ValueError("membership not found")
        updated = cls._apply_membership_updates(
            membership, roles, permissions, is_active, metadata
        )
        await membership.save()
        await SecurityEvent.log_event_async(
            event_type="org_member_updated",
            user_id=membership.user_id,
            org_id=membership.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"updated_fields": updated},
        )
        return membership

    @classmethod
    def assign_role(
        cls,
        org: Any,
        user: Any,
        role_name: str,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> OrgMembership:
        """Grant ``role_name`` to ``user`` within ``org`` (sync)."""
        clean_role = security.normalise_scope(role_name)
        if not clean_role:
            raise ValueError("role_name must not be empty")
        membership = cls.get_org_membership(org, user)
        if membership is None:
            raise ValueError("membership not found")
        roles = list(membership.roles or [])
        if clean_role not in roles:
            roles.append(clean_role)
            membership.roles = roles
            membership.updated_at = _utcnow()
            membership.save_sync()
        SecurityEvent.log_event(
            event_type="role_assigned",
            user_id=membership.user_id,
            org_id=membership.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"role": clean_role},
        )
        return membership

    @classmethod
    async def assign_role_async(
        cls,
        org: Any,
        user: Any,
        role_name: str,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> OrgMembership:
        """Grant ``role_name`` to ``user`` within ``org`` (async)."""
        clean_role = security.normalise_scope(role_name)
        if not clean_role:
            raise ValueError("role_name must not be empty")
        membership = await cls.get_org_membership_async(org, user)
        if membership is None:
            raise ValueError("membership not found")
        roles = list(membership.roles or [])
        if clean_role not in roles:
            roles.append(clean_role)
            membership.roles = roles
            membership.updated_at = _utcnow()
            await membership.save()
        await SecurityEvent.log_event_async(
            event_type="role_assigned",
            user_id=membership.user_id,
            org_id=membership.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"role": clean_role},
        )
        return membership

    @classmethod
    def revoke_role(
        cls,
        org: Any,
        user: Any,
        role_name: str,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> OrgMembership:
        """Revoke ``role_name`` from ``user`` within ``org`` (sync)."""
        clean_role = security.normalise_scope(role_name)
        membership = cls.get_org_membership(org, user)
        if membership is None:
            raise ValueError("membership not found")
        roles = [r for r in (membership.roles or []) if r != clean_role]
        membership.roles = roles
        membership.updated_at = _utcnow()
        membership.save_sync()
        SecurityEvent.log_event(
            event_type="role_revoked",
            user_id=membership.user_id,
            org_id=membership.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"role": clean_role},
        )
        return membership

    @classmethod
    async def revoke_role_async(
        cls,
        org: Any,
        user: Any,
        role_name: str,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> OrgMembership:
        """Revoke ``role_name`` from ``user`` within ``org`` (async)."""
        clean_role = security.normalise_scope(role_name)
        membership = await cls.get_org_membership_async(org, user)
        if membership is None:
            raise ValueError("membership not found")
        roles = [r for r in (membership.roles or []) if r != clean_role]
        membership.roles = roles
        membership.updated_at = _utcnow()
        await membership.save()
        await SecurityEvent.log_event_async(
            event_type="role_revoked",
            user_id=membership.user_id,
            org_id=membership.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"role": clean_role},
        )
        return membership

    @classmethod
    def remove_org_member(
        cls,
        org: Any,
        user: Any,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Remove ``user``'s membership from ``org`` (sync)."""
        membership = cls.get_org_membership(org, user)
        if membership is None:
            return False
        user_id = membership.user_id
        org_id = membership.org_id
        membership.delete_sync()
        SecurityEvent.log_event(
            event_type="org_member_removed",
            user_id=user_id,
            org_id=org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"actor_user_id": security.canonical_record_id(actor_user_id)},
        )
        return True

    @classmethod
    async def remove_org_member_async(
        cls,
        org: Any,
        user: Any,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Remove ``user``'s membership from ``org`` (async)."""
        membership = await cls.get_org_membership_async(org, user)
        if membership is None:
            return False
        user_id = membership.user_id
        org_id = membership.org_id
        await membership.delete()
        await SecurityEvent.log_event_async(
            event_type="org_member_removed",
            user_id=user_id,
            org_id=org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"actor_user_id": security.canonical_record_id(actor_user_id)},
        )
        return True

    @classmethod
    def list_org_members(
        cls, org: Any, *, active_only: bool = True
    ) -> List[OrgMembership]:
        """List memberships belonging to ``org`` (sync)."""
        resolved_org = cls._resolve_org_sync(org)
        if resolved_org is None:
            return []
        members = list(
            OrgMembership.objects.filter_sync(org_id=resolved_org.id).all_sync()
        )
        return [m for m in members if m.is_active] if active_only else members

    @classmethod
    async def list_org_members_async(
        cls, org: Any, *, active_only: bool = True
    ) -> List[OrgMembership]:
        """List memberships belonging to ``org`` (async)."""
        resolved_org = await cls._resolve_org_async(org)
        if resolved_org is None:
            return []
        members = list(
            await OrgMembership.objects.filter(org_id=resolved_org.id).all()
        )
        return [m for m in members if m.is_active] if active_only else members

    @classmethod
    def list_user_organizations(
        cls, user: Any, *, active_only: bool = True
    ) -> List[Organization]:
        """List organizations that ``user`` belongs to (sync)."""
        user_id = cls._resolve_user_id(user)
        if not user_id:
            return []
        memberships = list(
            OrgMembership.objects.filter_sync(user_id=user_id).all_sync()
        )
        orgs: List[Organization] = []
        for m in memberships:
            if active_only and not m.is_active:
                continue
            org = Organization.objects.get_sync(id=m.org_id, allow_none=True)
            if org is not None and (not active_only or org.is_active):
                orgs.append(org)
        return orgs

    @classmethod
    async def list_user_organizations_async(
        cls, user: Any, *, active_only: bool = True
    ) -> List[Organization]:
        """List organizations that ``user`` belongs to (async)."""
        user_id = cls._resolve_user_id(user)
        if not user_id:
            return []
        memberships = list(
            await OrgMembership.objects.filter(user_id=user_id).all()
        )
        orgs: List[Organization] = []
        for m in memberships:
            if active_only and not m.is_active:
                continue
            org = await Organization.objects.get(id=m.org_id, allow_none=True)
            if org is not None and (not active_only or org.is_active):
                orgs.append(org)
        return orgs

    # ------------------------------------------------------------------ #
    # Authorization & permission enforcement
    # ------------------------------------------------------------------ #

    @staticmethod
    def _collect_permissions(
        direct_permissions: Optional[Iterable[str]], roles: Iterable[Role]
    ) -> List[str]:
        seen = set()
        collected: List[str] = []
        for perm in direct_permissions or ():
            norm = security.normalise_scope(perm)
            if norm and norm not in seen:
                seen.add(norm)
                collected.append(norm)
        for role in roles:
            for perm in role.permissions or ():
                norm = security.normalise_scope(perm)
                if norm and norm not in seen:
                    seen.add(norm)
                    collected.append(norm)
        return collected

    @classmethod
    def get_user_permissions(
        cls,
        user: UserBuiltin,
        *,
        org_id: Optional[Any] = None,
        allow_global_admin: bool = False,
    ) -> List[str]:
        """Resolve effective permissions for ``user`` (sync).

        * Inactive users always receive ``[]``.
        * When ``org_id is None``, global ``user.is_admin`` grants ``["*"]``.
        * When ``org_id`` is supplied, resolution is strictly tenant-isolated:
          the organization must be active, the user must hold an active
          :class:`OrgMembership` in that organization, and role names resolve
          only against that organization's roles (with fallback to global
          roles where ``Role.org_id`` is ``None``). Global ``is_admin`` does
          not bypass tenant isolation unless ``allow_global_admin=True``.
        """
        if user is None or not user.is_active:
            return []
        if org_id is None:
            return ["*"] if user.is_admin else []

        org = cls._resolve_org_sync(org_id)
        if org is None or not org.is_active:
            return []
        if allow_global_admin and user.is_admin:
            return ["*"]

        membership = cls.get_org_membership(org, user)
        if membership is None or not membership.is_active:
            return []

        resolved_roles: List[Role] = []
        for role_name in membership.roles or []:
            role = cls.get_role(role_name, org_id=org.id)
            if role is None:
                role = cls.get_role(role_name, org_id=None)
            if role is not None:
                resolved_roles.append(role)
        return cls._collect_permissions(membership.permissions, resolved_roles)

    @classmethod
    async def get_user_permissions_async(
        cls,
        user: UserBuiltin,
        *,
        org_id: Optional[Any] = None,
        allow_global_admin: bool = False,
    ) -> List[str]:
        """Resolve effective permissions for ``user`` (async)."""
        if user is None or not user.is_active:
            return []
        if org_id is None:
            return ["*"] if user.is_admin else []

        org = await cls._resolve_org_async(org_id)
        if org is None or not org.is_active:
            return []
        if allow_global_admin and user.is_admin:
            return ["*"]

        membership = await cls.get_org_membership_async(org, user)
        if membership is None or not membership.is_active:
            return []

        resolved_roles: List[Role] = []
        for role_name in membership.roles or []:
            role = await cls.get_role_async(role_name, org_id=org.id)
            if role is None:
                role = await cls.get_role_async(role_name, org_id=None)
            if role is not None:
                resolved_roles.append(role)
        return cls._collect_permissions(membership.permissions, resolved_roles)

    @classmethod
    def has_permission(
        cls,
        user: UserBuiltin,
        permission: str,
        *,
        org_id: Optional[Any] = None,
        allow_global_admin: bool = False,
    ) -> bool:
        """True when ``user`` holds ``permission`` in the given context (sync)."""
        perms = cls.get_user_permissions(
            user, org_id=org_id, allow_global_admin=allow_global_admin
        )
        return security.has_permission(perms, permission)

    @classmethod
    async def has_permission_async(
        cls,
        user: UserBuiltin,
        permission: str,
        *,
        org_id: Optional[Any] = None,
        allow_global_admin: bool = False,
    ) -> bool:
        """True when ``user`` holds ``permission`` in the given context (async)."""
        perms = await cls.get_user_permissions_async(
            user, org_id=org_id, allow_global_admin=allow_global_admin
        )
        return security.has_permission(perms, permission)

    @classmethod
    def require_permission(
        cls,
        user: UserBuiltin,
        permission: str,
        *,
        org_id: Optional[Any] = None,
        allow_global_admin: bool = False,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> None:
        """Assert that ``user`` holds ``permission``, else audit and raise (sync).

        Raises:
            PermissionDenied: when the permission is not granted.
        """
        if cls.has_permission(
            user,
            permission,
            org_id=org_id,
            allow_global_admin=allow_global_admin,
        ):
            return
        resolved_org = cls._resolve_org_sync(org_id) if org_id is not None else None
        SecurityEvent.log_event(
            event_type="permission_denied",
            user_id=user.id if user is not None else None,
            org_id=resolved_org.id if resolved_org is not None else None,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": getattr(user, "username", None),
                "permission": permission,
            },
        )
        raise PermissionDenied(f"Missing required permission: {permission}")

    @classmethod
    async def require_permission_async(
        cls,
        user: UserBuiltin,
        permission: str,
        *,
        org_id: Optional[Any] = None,
        allow_global_admin: bool = False,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> None:
        """Assert that ``user`` holds ``permission``, else audit and raise (async)."""
        if await cls.has_permission_async(
            user,
            permission,
            org_id=org_id,
            allow_global_admin=allow_global_admin,
        ):
            return
        resolved_org = (
            await cls._resolve_org_async(org_id) if org_id is not None else None
        )
        await SecurityEvent.log_event_async(
            event_type="permission_denied",
            user_id=user.id if user is not None else None,
            org_id=resolved_org.id if resolved_org is not None else None,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "username": getattr(user, "username", None),
                "permission": permission,
            },
        )
        raise PermissionDenied(f"Missing required permission: {permission}")

    # ------------------------------------------------------------------ #
    # Decoupled identities
    # ------------------------------------------------------------------ #

    @classmethod
    def link_identity(
        cls,
        user: Any,
        provider: str,
        provider_subject: str,
        *,
        email: Optional[str] = None,
        email_verified: bool = False,
        provider_data: Optional[Dict[str, Any]] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> UserIdentity:
        """Link a provider identity (e.g. ``"oidc:zitadel"``) to ``user`` (sync)."""
        user_id = cls._resolve_user_id(user)
        if not user_id:
            raise ValueError("user must be a persisted user or valid record ID")
        try:
            ident = UserIdentity.create(
                user_id,
                provider,
                provider_subject,
                email=email,
                email_verified=email_verified,
                provider_data=provider_data,
            )
        except Exception as exc:
            if _is_unique_violation(exc):
                raise ValueError(
                    f"identity ({provider!r}, {provider_subject!r}) is already linked"
                ) from exc
            raise
        SecurityEvent.log_event(
            event_type="identity_linked",
            user_id=user_id,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "provider": ident.provider,
                "provider_subject": ident.provider_subject,
            },
        )
        return ident

    @classmethod
    async def link_identity_async(
        cls,
        user: Any,
        provider: str,
        provider_subject: str,
        *,
        email: Optional[str] = None,
        email_verified: bool = False,
        provider_data: Optional[Dict[str, Any]] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> UserIdentity:
        """Link a provider identity to ``user`` (async)."""
        user_id = cls._resolve_user_id(user)
        if not user_id:
            raise ValueError("user must be a persisted user or valid record ID")
        try:
            ident = await UserIdentity.create_async(
                user_id,
                provider,
                provider_subject,
                email=email,
                email_verified=email_verified,
                provider_data=provider_data,
            )
        except Exception as exc:
            if _is_unique_violation(exc):
                raise ValueError(
                    f"identity ({provider!r}, {provider_subject!r}) is already linked"
                ) from exc
            raise
        await SecurityEvent.log_event_async(
            event_type="identity_linked",
            user_id=user_id,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "provider": ident.provider,
                "provider_subject": ident.provider_subject,
            },
        )
        return ident

    @staticmethod
    def get_identity(provider: str, provider_subject: str) -> Optional[UserIdentity]:
        """Look up a provider identity by ``(provider, provider_subject)`` (sync)."""
        try:
            key = UserIdentity.build_identity_key(provider, provider_subject)
        except ValueError:
            return None
        return UserIdentity.objects.filter_sync(identity_key=key).first_sync()

    @staticmethod
    async def get_identity_async(
        provider: str, provider_subject: str
    ) -> Optional[UserIdentity]:
        """Look up a provider identity by ``(provider, provider_subject)`` (async)."""
        try:
            key = UserIdentity.build_identity_key(provider, provider_subject)
        except ValueError:
            return None
        return await UserIdentity.objects.filter(identity_key=key).first()

    @classmethod
    def get_user_by_identity(
        cls, provider: str, provider_subject: str
    ) -> Optional[UserBuiltin]:
        """Resolve the user linked to ``(provider, provider_subject)`` (sync)."""
        ident = cls.get_identity(provider, provider_subject)
        if ident is None:
            return None
        return cls._user_class.objects.get_sync(id=ident.user_id, allow_none=True)

    @classmethod
    async def get_user_by_identity_async(
        cls, provider: str, provider_subject: str
    ) -> Optional[UserBuiltin]:
        """Resolve the user linked to ``(provider, provider_subject)`` (async)."""
        ident = await cls.get_identity_async(provider, provider_subject)
        if ident is None:
            return None
        return await cls._user_class.objects.get(id=ident.user_id, allow_none=True)

    @classmethod
    def list_user_identities(cls, user: Any) -> List[UserIdentity]:
        """List all identities linked to ``user`` (sync)."""
        user_id = cls._resolve_user_id(user)
        if not user_id:
            return []
        return list(UserIdentity.objects.filter_sync(user_id=user_id).all_sync())

    @classmethod
    async def list_user_identities_async(cls, user: Any) -> List[UserIdentity]:
        """List all identities linked to ``user`` (async)."""
        user_id = cls._resolve_user_id(user)
        if not user_id:
            return []
        return list(await UserIdentity.objects.filter(user_id=user_id).all())

    @classmethod
    def unlink_identity(
        cls,
        user: Any,
        provider: str,
        provider_subject: Optional[str] = None,
        *,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Unlink a provider identity owned by ``user`` (sync)."""
        user_id = cls._resolve_user_id(user)
        if not user_id:
            return False
        identities = cls.list_user_identities(user_id)
        target = None
        for ident in identities:
            if ident.provider != provider:
                continue
            if provider_subject is not None and ident.provider_subject != provider_subject:
                continue
            target = ident
            break
        if target is None:
            return False
        target.delete_sync()
        SecurityEvent.log_event(
            event_type="identity_unlinked",
            user_id=user_id,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "provider": target.provider,
                "provider_subject": target.provider_subject,
            },
        )
        return True

    @classmethod
    async def unlink_identity_async(
        cls,
        user: Any,
        provider: str,
        provider_subject: Optional[str] = None,
        *,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Unlink a provider identity owned by ``user`` (async)."""
        user_id = cls._resolve_user_id(user)
        if not user_id:
            return False
        identities = await cls.list_user_identities_async(user_id)
        target = None
        for ident in identities:
            if ident.provider != provider:
                continue
            if provider_subject is not None and ident.provider_subject != provider_subject:
                continue
            target = ident
            break
        if target is None:
            return False
        await target.delete()
        await SecurityEvent.log_event_async(
            event_type="identity_unlinked",
            user_id=user_id,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "provider": target.provider,
                "provider_subject": target.provider_subject,
            },
        )
        return True

    # ------------------------------------------------------------------ #
    # DB-backed sessions
    # ------------------------------------------------------------------ #

    @classmethod
    def _resolve_session_ttls(
        cls,
        org: Optional[Organization],
        idle_ttl: Optional[int],
        absolute_ttl: Optional[int],
    ) -> Tuple[int, int]:
        eff_idle = (
            idle_ttl
            if idle_ttl is not None
            else (
                org.session_idle_ttl
                if (org is not None and org.session_idle_ttl is not None)
                else cls.default_session_idle_ttl
            )
        )
        eff_abs = (
            absolute_ttl
            if absolute_ttl is not None
            else (
                org.session_absolute_ttl
                if (org is not None and org.session_absolute_ttl is not None)
                else cls.default_session_absolute_ttl
            )
        )
        return int(eff_idle), int(eff_abs)

    @classmethod
    def create_session(
        cls,
        user: UserBuiltin,
        *,
        org_id: Optional[Any] = None,
        auth_method: str = "local",
        mfa_verified: bool = False,
        idle_ttl: Optional[int] = None,
        absolute_ttl: Optional[int] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Issue a DB-backed session for ``user`` (sync).

        Returns ``{"session": session.to_dict(), "session_token": raw_token,
        "user": user.to_dict()}``. The raw ``session_token`` is returned once
        and never persisted in plaintext.
        """
        if user is None or not user.is_active:
            raise AuthenticationError("Cannot create session for inactive user")
        resolved_org = cls._resolve_org_sync(org_id) if org_id is not None else None
        if org_id is not None:
            if resolved_org is None or not resolved_org.is_active:
                raise PermissionDenied("Organization is not active")
            membership = cls.get_org_membership(resolved_org, user)
            if membership is None or not membership.is_active:
                raise PermissionDenied(
                    "User is not an active member of this organization"
                )
        eff_idle, eff_abs = cls._resolve_session_ttls(
            resolved_org, idle_ttl, absolute_ttl
        )
        session, raw_token = UserSession.create(
            user.id,
            org_id=resolved_org.id if resolved_org is not None else None,
            auth_method=auth_method,
            mfa_verified=mfa_verified,
            idle_ttl=eff_idle,
            absolute_ttl=eff_abs,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata=metadata,
            app_secret=cls.get_app_secret(),
        )
        SecurityEvent.log_event(
            event_type="session_created",
            user_id=user.id,
            org_id=resolved_org.id if resolved_org is not None else None,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "session_id": session.session_id,
                "auth_method": session.auth_method,
                "mfa_verified": session.mfa_verified,
            },
        )
        return {
            "session": session.to_dict(),
            "session_token": raw_token,
            "user": user.to_dict(),
        }

    @classmethod
    async def create_session_async(
        cls,
        user: UserBuiltin,
        *,
        org_id: Optional[Any] = None,
        auth_method: str = "local",
        mfa_verified: bool = False,
        idle_ttl: Optional[int] = None,
        absolute_ttl: Optional[int] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Issue a DB-backed session for ``user`` (async)."""
        if user is None or not user.is_active:
            raise AuthenticationError("Cannot create session for inactive user")
        resolved_org = (
            await cls._resolve_org_async(org_id) if org_id is not None else None
        )
        if org_id is not None:
            if resolved_org is None or not resolved_org.is_active:
                raise PermissionDenied("Organization is not active")
            membership = await cls.get_org_membership_async(resolved_org, user)
            if membership is None or not membership.is_active:
                raise PermissionDenied(
                    "User is not an active member of this organization"
                )
        eff_idle, eff_abs = cls._resolve_session_ttls(
            resolved_org, idle_ttl, absolute_ttl
        )
        session, raw_token = await UserSession.create_async(
            user.id,
            org_id=resolved_org.id if resolved_org is not None else None,
            auth_method=auth_method,
            mfa_verified=mfa_verified,
            idle_ttl=eff_idle,
            absolute_ttl=eff_abs,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata=metadata,
            app_secret=cls.get_app_secret(),
        )
        await SecurityEvent.log_event_async(
            event_type="session_created",
            user_id=user.id,
            org_id=resolved_org.id if resolved_org is not None else None,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "session_id": session.session_id,
                "auth_method": session.auth_method,
                "mfa_verified": session.mfa_verified,
            },
        )
        return {
            "session": session.to_dict(),
            "session_token": raw_token,
            "user": user.to_dict(),
        }

    @classmethod
    def authenticate_with_session(
        cls,
        session_token: str,
        *,
        org_id: Optional[Any] = None,
        touch: bool = True,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Tuple[UserBuiltin, UserSession]:
        """Validate a session token and return ``(user, session)`` (sync).

        Raises:
            AuthenticationError: unknown, expired, or revoked session, or
                missing/inactive user.
            PermissionDenied: session tenant mismatch or inactive org/membership.
        """
        session = UserSession.verify_token(
            session_token,
            app_secret=cls.get_app_secret(),
            touch=touch,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        if session is None:
            raise AuthenticationError("Invalid or expired session")
        user = cls._user_class.objects.get_sync(id=session.user_id, allow_none=True)
        if user is None or not user.is_active:
            raise AuthenticationError("Invalid or expired session")

        if org_id is not None:
            resolved_org = cls._resolve_org_sync(org_id)
            if resolved_org is None or not resolved_org.is_active:
                raise PermissionDenied("Organization is not active")
            target_org_id = security.canonical_record_id(resolved_org.id)
            session_org_id = security.canonical_record_id(session.org_id)
            if session_org_id is not None and session_org_id != target_org_id:
                raise PermissionDenied("Session is scoped to a different organization")
            membership = cls.get_org_membership(resolved_org, user)
            if membership is None or not membership.is_active:
                raise PermissionDenied(
                    "User is not an active member of this organization"
                )
        elif session.org_id is not None:
            org = Organization.objects.get_sync(id=session.org_id, allow_none=True)
            if org is None or not org.is_active:
                raise PermissionDenied("Organization is not active")

        return user, session

    @classmethod
    async def authenticate_with_session_async(
        cls,
        session_token: str,
        *,
        org_id: Optional[Any] = None,
        touch: bool = True,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Tuple[UserBuiltin, UserSession]:
        """Validate a session token and return ``(user, session)`` (async)."""
        session = await UserSession.verify_token_async(
            session_token,
            app_secret=cls.get_app_secret(),
            touch=touch,
            ip_address=ip_address,
            user_agent=user_agent,
        )
        if session is None:
            raise AuthenticationError("Invalid or expired session")
        user = await cls._user_class.objects.get(id=session.user_id, allow_none=True)
        if user is None or not user.is_active:
            raise AuthenticationError("Invalid or expired session")

        if org_id is not None:
            resolved_org = await cls._resolve_org_async(org_id)
            if resolved_org is None or not resolved_org.is_active:
                raise PermissionDenied("Organization is not active")
            target_org_id = security.canonical_record_id(resolved_org.id)
            session_org_id = security.canonical_record_id(session.org_id)
            if session_org_id is not None and session_org_id != target_org_id:
                raise PermissionDenied("Session is scoped to a different organization")
            membership = await cls.get_org_membership_async(resolved_org, user)
            if membership is None or not membership.is_active:
                raise PermissionDenied(
                    "User is not an active member of this organization"
                )
        elif session.org_id is not None:
            org = await Organization.objects.get(id=session.org_id, allow_none=True)
            if org is None or not org.is_active:
                raise PermissionDenied("Organization is not active")

        return user, session

    @classmethod
    def rotate_session(
        cls,
        session_token: str,
        *,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Rotate a live session's bearer token, invalidating the old one (sync)."""
        user, session = cls.authenticate_with_session(
            session_token, touch=False, ip_address=ip_address, user_agent=user_agent
        )
        new_token = session.rotate(
            app_secret=cls.get_app_secret(),
            ip_address=ip_address,
            user_agent=user_agent,
        )
        SecurityEvent.log_event(
            event_type="session_rotated",
            user_id=user.id,
            org_id=session.org_id,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"session_id": session.session_id},
        )
        return {
            "session": session.to_dict(),
            "session_token": new_token,
            "user": user.to_dict(),
        }

    @classmethod
    async def rotate_session_async(
        cls,
        session_token: str,
        *,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Rotate a live session's bearer token, invalidating the old one (async)."""
        user, session = await cls.authenticate_with_session_async(
            session_token, touch=False, ip_address=ip_address, user_agent=user_agent
        )
        new_token = await session.rotate_async(
            app_secret=cls.get_app_secret(),
            ip_address=ip_address,
            user_agent=user_agent,
        )
        await SecurityEvent.log_event_async(
            event_type="session_rotated",
            user_id=user.id,
            org_id=session.org_id,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"session_id": session.session_id},
        )
        return {
            "session": session.to_dict(),
            "session_token": new_token,
            "user": user.to_dict(),
        }

    @classmethod
    def revoke_session(
        cls,
        session_id_or_token: str,
        *,
        user: Optional[Any] = None,
        reason: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Revoke a session by public ``session_id`` or raw token (sync)."""
        if not session_id_or_token or not isinstance(session_id_or_token, str):
            return False
        session = UserSession.objects.filter_sync(
            session_id=session_id_or_token
        ).first_sync()
        if session is None:
            digest = security.hash_session_token(
                session_id_or_token, app_secret=cls.get_app_secret()
            )
            session = UserSession.objects.filter_sync(
                token_hash=digest
            ).first_sync()
        if session is None or not session.is_active:
            return False
        if user is not None:
            owner_id = cls._resolve_user_id(user)
            if security.canonical_record_id(session.user_id) != owner_id:
                return False
        session.revoke(reason=reason)
        SecurityEvent.log_event(
            event_type="session_revoked",
            user_id=session.user_id,
            org_id=session.org_id,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"session_id": session.session_id, "reason": reason},
        )
        return True

    @classmethod
    async def revoke_session_async(
        cls,
        session_id_or_token: str,
        *,
        user: Optional[Any] = None,
        reason: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Revoke a session by public ``session_id`` or raw token (async)."""
        if not session_id_or_token or not isinstance(session_id_or_token, str):
            return False
        session = await UserSession.objects.filter(
            session_id=session_id_or_token
        ).first()
        if session is None:
            digest = security.hash_session_token(
                session_id_or_token, app_secret=cls.get_app_secret()
            )
            session = await UserSession.objects.filter(token_hash=digest).first()
        if session is None or not session.is_active:
            return False
        if user is not None:
            owner_id = cls._resolve_user_id(user)
            if security.canonical_record_id(session.user_id) != owner_id:
                return False
        await session.revoke_async(reason=reason)
        await SecurityEvent.log_event_async(
            event_type="session_revoked",
            user_id=session.user_id,
            org_id=session.org_id,
            actor_type="user",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"session_id": session.session_id, "reason": reason},
        )
        return True

    @classmethod
    def list_sessions(
        cls, user: Any, *, active_only: bool = True
    ) -> List[UserSession]:
        """List sessions owned by ``user`` (sync)."""
        user_id = cls._resolve_user_id(user)
        if not user_id:
            return []
        sessions = list(UserSession.objects.filter_sync(user_id=user_id).all_sync())
        if active_only:
            return [s for s in sessions if s.is_usable()]
        return sessions

    @classmethod
    async def list_sessions_async(
        cls, user: Any, *, active_only: bool = True
    ) -> List[UserSession]:
        """List sessions owned by ``user`` (async)."""
        user_id = cls._resolve_user_id(user)
        if not user_id:
            return []
        sessions = list(await UserSession.objects.filter(user_id=user_id).all())
        if active_only:
            return [s for s in sessions if s.is_usable()]
        return sessions

    @classmethod
    def revoke_all_sessions(
        cls,
        user: Any,
        *,
        except_session_id: Optional[str] = None,
        reason: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> int:
        """Revoke all active sessions for ``user`` (sync). Returns count revoked."""
        user_id = cls._resolve_user_id(user)
        if not user_id:
            return 0
        revoked_ids: List[str] = []
        for session in UserSession.objects.filter_sync(user_id=user_id).all_sync():
            if not session.is_active:
                continue
            if except_session_id and session.session_id == except_session_id:
                continue
            session.revoke(reason=reason)
            revoked_ids.append(session.session_id)
        if revoked_ids:
            SecurityEvent.log_event(
                event_type="sessions_revoked_all",
                user_id=user_id,
                actor_type="user",
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "revoked_count": len(revoked_ids),
                    "reason": reason,
                    "except_session_id": except_session_id,
                },
            )
        return len(revoked_ids)

    @classmethod
    async def revoke_all_sessions_async(
        cls,
        user: Any,
        *,
        except_session_id: Optional[str] = None,
        reason: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> int:
        """Revoke all active sessions for ``user`` (async). Returns count revoked."""
        user_id = cls._resolve_user_id(user)
        if not user_id:
            return 0
        revoked_ids: List[str] = []
        for session in await UserSession.objects.filter(user_id=user_id).all():
            if not session.is_active:
                continue
            if except_session_id and session.session_id == except_session_id:
                continue
            await session.revoke_async(reason=reason)
            revoked_ids.append(session.session_id)
        if revoked_ids:
            await SecurityEvent.log_event_async(
                event_type="sessions_revoked_all",
                user_id=user_id,
                actor_type="user",
                ip_address=ip_address,
                user_agent=user_agent,
                details={
                    "revoked_count": len(revoked_ids),
                    "reason": reason,
                    "except_session_id": except_session_id,
                },
            )
        return len(revoked_ids)

    @classmethod
    def _revoke_user_sessions_safe_sync(
        cls,
        user: UserBuiltin,
        *,
        except_session_id: Optional[str] = None,
        reason: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> int:
        try:
            return cls.revoke_all_sessions(
                user,
                except_session_id=except_session_id,
                reason=reason,
                ip_address=ip_address,
                user_agent=user_agent,
            )
        except Exception:
            return 0

    @classmethod
    async def _revoke_user_sessions_safe_async(
        cls,
        user: UserBuiltin,
        *,
        except_session_id: Optional[str] = None,
        reason: Optional[str] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> int:
        try:
            return await cls.revoke_all_sessions_async(
                user,
                except_session_id=except_session_id,
                reason=reason,
                ip_address=ip_address,
                user_agent=user_agent,
            )
        except Exception:
            return 0

    # ------------------------------------------------------------------ #
    # Service accounts (machine identities)
    # ------------------------------------------------------------------ #

    @classmethod
    def create_service_account(
        cls,
        name: str,
        *,
        org_id: Optional[Any] = None,
        description: Optional[str] = None,
        roles: Optional[Iterable[str]] = None,
        scopes: Optional[Iterable[str]] = None,
        created_by: Optional[Any] = None,
        metadata: Optional[Dict[str, Any]] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> ServiceAccount:
        """Create a machine identity (sync)."""
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = cls._resolve_org_sync(org_id)
            if org is None or not org.is_active:
                raise ValueError(f"organization not found or inactive: {org_id!r}")
            resolved_org_id = security.canonical_record_id(org.id)
        creator_id = cls._resolve_user_id(created_by) if created_by is not None else None
        try:
            sa = ServiceAccount.create(
                name,
                org_id=resolved_org_id,
                description=description,
                roles=roles,
                scopes=scopes,
                created_by=creator_id,
                metadata=metadata,
            )
        except Exception as exc:
            if _is_unique_violation(exc):
                raise ValueError(
                    f"service account {name!r} already exists in this scope"
                ) from exc
            raise
        SecurityEvent.log_event(
            event_type="service_account_created",
            user_id=creator_id or sa.id,
            org_id=resolved_org_id,
            actor_type="user" if creator_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "service_account_id": security.canonical_record_id(sa.id),
                "name": sa.name,
                "scopes": sa.scopes,
                "roles": sa.roles,
            },
        )
        return sa

    @classmethod
    async def create_service_account_async(
        cls,
        name: str,
        *,
        org_id: Optional[Any] = None,
        description: Optional[str] = None,
        roles: Optional[Iterable[str]] = None,
        scopes: Optional[Iterable[str]] = None,
        created_by: Optional[Any] = None,
        metadata: Optional[Dict[str, Any]] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> ServiceAccount:
        """Create a machine identity (async)."""
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = await cls._resolve_org_async(org_id)
            if org is None or not org.is_active:
                raise ValueError(f"organization not found or inactive: {org_id!r}")
            resolved_org_id = security.canonical_record_id(org.id)
        creator_id = cls._resolve_user_id(created_by) if created_by is not None else None
        try:
            sa = await ServiceAccount.create_async(
                name,
                org_id=resolved_org_id,
                description=description,
                roles=roles,
                scopes=scopes,
                created_by=creator_id,
                metadata=metadata,
            )
        except Exception as exc:
            if _is_unique_violation(exc):
                raise ValueError(
                    f"service account {name!r} already exists in this scope"
                ) from exc
            raise
        await SecurityEvent.log_event_async(
            event_type="service_account_created",
            user_id=creator_id or sa.id,
            org_id=resolved_org_id,
            actor_type="user" if creator_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "service_account_id": security.canonical_record_id(sa.id),
                "name": sa.name,
                "scopes": sa.scopes,
                "roles": sa.roles,
            },
        )
        return sa

    @classmethod
    def get_service_account(
        cls, account_id_or_name: Any, *, org_id: Optional[Any] = None
    ) -> Optional[ServiceAccount]:
        """Look up a service account by record ID or ``(name, org_id)`` (sync)."""
        if isinstance(account_id_or_name, ServiceAccount):
            if account_id_or_name.id is None:
                return account_id_or_name
            return ServiceAccount.objects.get_sync(
                id=account_id_or_name.id, allow_none=True
            )
        canonical = security.canonical_record_id(account_id_or_name)
        if canonical:
            found = ServiceAccount.objects.get_sync(id=canonical, allow_none=True)
            if found is not None:
                return found
        if not isinstance(account_id_or_name, str):
            return None
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = cls._resolve_org_sync(org_id)
            if org is None:
                return None
            resolved_org_id = security.canonical_record_id(org.id)
        try:
            key = ServiceAccount.build_account_key(account_id_or_name, resolved_org_id)
        except ValueError:
            return None
        return ServiceAccount.objects.filter_sync(account_key=key).first_sync()

    @classmethod
    async def get_service_account_async(
        cls, account_id_or_name: Any, *, org_id: Optional[Any] = None
    ) -> Optional[ServiceAccount]:
        """Look up a service account by record ID or ``(name, org_id)`` (async)."""
        if isinstance(account_id_or_name, ServiceAccount):
            if account_id_or_name.id is None:
                return account_id_or_name
            return await ServiceAccount.objects.get(
                id=account_id_or_name.id, allow_none=True
            )
        canonical = security.canonical_record_id(account_id_or_name)
        if canonical:
            found = await ServiceAccount.objects.get(id=canonical, allow_none=True)
            if found is not None:
                return found
        if not isinstance(account_id_or_name, str):
            return None
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = await cls._resolve_org_async(org_id)
            if org is None:
                return None
            resolved_org_id = security.canonical_record_id(org.id)
        try:
            key = ServiceAccount.build_account_key(account_id_or_name, resolved_org_id)
        except ValueError:
            return None
        return await ServiceAccount.objects.filter(account_key=key).first()

    @staticmethod
    def _apply_service_account_updates(
        sa: ServiceAccount,
        description: Any,
        roles: Optional[Iterable[str]],
        scopes: Optional[Iterable[str]],
        metadata: Optional[Dict[str, Any]],
    ) -> List[str]:
        updated: List[str] = []
        if description is not _UNSET:
            sa.description = description
            updated.append("description")
        if roles is not None:
            seen = set()
            clean_r: List[str] = []
            for r in roles:
                norm = security.normalise_scope(r)
                if norm and norm not in seen:
                    seen.add(norm)
                    clean_r.append(norm)
            sa.roles = clean_r
            updated.append("roles")
        if scopes is not None:
            seen = set()
            clean_s: List[str] = []
            for s in scopes:
                norm = security.normalise_scope(s)
                if norm and norm not in seen:
                    seen.add(norm)
                    clean_s.append(norm)
            sa.scopes = clean_s
            updated.append("scopes")
        if metadata is not None:
            sa.metadata = metadata
            updated.append("metadata")
        sa.updated_at = _utcnow()
        return updated

    @classmethod
    def update_service_account(
        cls,
        service_account: ServiceAccount,
        *,
        description: Any = _UNSET,
        roles: Optional[Iterable[str]] = None,
        scopes: Optional[Iterable[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> ServiceAccount:
        """Update service account attributes (sync)."""
        updated = cls._apply_service_account_updates(
            service_account, description, roles, scopes, metadata
        )
        service_account.save_sync()
        SecurityEvent.log_event(
            event_type="service_account_updated",
            user_id=actor_user_id or service_account.id,
            org_id=service_account.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"name": service_account.name, "updated_fields": updated},
        )
        return service_account

    @classmethod
    async def update_service_account_async(
        cls,
        service_account: ServiceAccount,
        *,
        description: Any = _UNSET,
        roles: Optional[Iterable[str]] = None,
        scopes: Optional[Iterable[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> ServiceAccount:
        """Update service account attributes (async)."""
        updated = cls._apply_service_account_updates(
            service_account, description, roles, scopes, metadata
        )
        await service_account.save()
        await SecurityEvent.log_event_async(
            event_type="service_account_updated",
            user_id=actor_user_id or service_account.id,
            org_id=service_account.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"name": service_account.name, "updated_fields": updated},
        )
        return service_account

    @classmethod
    def deactivate_service_account(
        cls,
        service_account: ServiceAccount,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> ServiceAccount:
        """Deactivate a service account and revoke all of its API keys (sync)."""
        revoked: List[str] = []
        for key in service_account.get_active_api_keys():
            key.revoke()
            revoked.append(key.key_id)
        service_account.is_active = False
        service_account.updated_at = _utcnow()
        service_account.save_sync()
        SecurityEvent.log_event(
            event_type="service_account_deactivated",
            user_id=actor_user_id or service_account.id,
            org_id=service_account.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"name": service_account.name, "revoked_api_keys": revoked},
        )
        return service_account

    @classmethod
    async def deactivate_service_account_async(
        cls,
        service_account: ServiceAccount,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> ServiceAccount:
        """Deactivate a service account and revoke all of its API keys (async)."""
        revoked: List[str] = []
        for key in await service_account.get_active_api_keys_async():
            await key.revoke_async()
            revoked.append(key.key_id)
        service_account.is_active = False
        service_account.updated_at = _utcnow()
        await service_account.save()
        await SecurityEvent.log_event_async(
            event_type="service_account_deactivated",
            user_id=actor_user_id or service_account.id,
            org_id=service_account.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"name": service_account.name, "revoked_api_keys": revoked},
        )
        return service_account

    @classmethod
    def activate_service_account(
        cls,
        service_account: ServiceAccount,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> ServiceAccount:
        """Reactivate a service account (sync)."""
        service_account.is_active = True
        service_account.updated_at = _utcnow()
        service_account.save_sync()
        SecurityEvent.log_event(
            event_type="service_account_activated",
            user_id=actor_user_id or service_account.id,
            org_id=service_account.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"name": service_account.name},
        )
        return service_account

    @classmethod
    async def activate_service_account_async(
        cls,
        service_account: ServiceAccount,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> ServiceAccount:
        """Reactivate a service account (async)."""
        service_account.is_active = True
        service_account.updated_at = _utcnow()
        await service_account.save()
        await SecurityEvent.log_event_async(
            event_type="service_account_activated",
            user_id=actor_user_id or service_account.id,
            org_id=service_account.org_id,
            actor_type="user" if actor_user_id else "system",
            ip_address=ip_address,
            user_agent=user_agent,
            details={"name": service_account.name},
        )
        return service_account

    @classmethod
    def list_service_accounts(
        cls, *, org_id: Optional[Any] = None, active_only: bool = True
    ) -> List[ServiceAccount]:
        """List service accounts (global or for ``org_id``) (sync)."""
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = cls._resolve_org_sync(org_id)
            if org is None:
                return []
            resolved_org_id = security.canonical_record_id(org.id)
        accounts = list(ServiceAccount.objects.all_sync())
        result: List[ServiceAccount] = []
        for sa in accounts:
            if active_only and not sa.is_active:
                continue
            sa_org = security.canonical_record_id(sa.org_id)
            if org_id is not None:
                if sa_org == resolved_org_id:
                    result.append(sa)
            elif sa_org is None:
                result.append(sa)
        return result

    @classmethod
    async def list_service_accounts_async(
        cls, *, org_id: Optional[Any] = None, active_only: bool = True
    ) -> List[ServiceAccount]:
        """List service accounts (global or for ``org_id``) (async)."""
        resolved_org_id: Optional[str] = None
        if org_id is not None:
            org = await cls._resolve_org_async(org_id)
            if org is None:
                return []
            resolved_org_id = security.canonical_record_id(org.id)
        accounts = list(await ServiceAccount.objects.all())
        result: List[ServiceAccount] = []
        for sa in accounts:
            if active_only and not sa.is_active:
                continue
            sa_org = security.canonical_record_id(sa.org_id)
            if org_id is not None:
                if sa_org == resolved_org_id:
                    result.append(sa)
            elif sa_org is None:
                result.append(sa)
        return result

    @staticmethod
    def _validate_service_account_key_scopes(
        service_account: ServiceAccount, scopes: Optional[List[str]]
    ) -> List[str]:
        if not service_account.is_active:
            raise PermissionDenied("Cannot issue API key for inactive service account")
        if scopes is None:
            return list(service_account.scopes) if service_account.scopes else ["read"]
        if service_account.scopes:
            disallowed = security.missing_scopes(service_account.scopes, scopes)
            if disallowed:
                raise PermissionDenied(
                    "Requested scope(s) exceed service account grant: "
                    + ", ".join(disallowed)
                )
        return list(scopes)

    @classmethod
    def create_service_account_api_key(
        cls,
        service_account: ServiceAccount,
        name: str,
        *,
        expires_in_days: int = 365,
        scopes: Optional[List[str]] = None,
        allowed_ips: Optional[Iterable[str]] = None,
        key_prefix: Optional[str] = "sea_sa",
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Issue an API key owned by ``service_account`` (sync)."""
        resolved_scopes = cls._validate_service_account_key_scopes(
            service_account, scopes
        )
        result = service_account.create_api_key(
            name=name,
            expires_in_days=expires_in_days,
            scopes=resolved_scopes,
            metadata=metadata,
            allowed_ips=allowed_ips,
            key_prefix=key_prefix,
        )
        SecurityEvent.log_event(
            event_type="api_key_created",
            user_id=actor_user_id or service_account.id,
            org_id=service_account.org_id,
            actor_type="user" if actor_user_id else "service_account",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "service_account": service_account.name,
                "api_key_id": result["key"]["key_id"],
                "key_prefix": result["key"].get("key_prefix"),
                "api_key_name": name,
            },
        )
        return result

    @classmethod
    async def create_service_account_api_key_async(
        cls,
        service_account: ServiceAccount,
        name: str,
        *,
        expires_in_days: int = 365,
        scopes: Optional[List[str]] = None,
        allowed_ips: Optional[Iterable[str]] = None,
        key_prefix: Optional[str] = "sea_sa",
        metadata: Optional[Dict[str, Any]] = None,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Issue an API key owned by ``service_account`` (async)."""
        resolved_scopes = cls._validate_service_account_key_scopes(
            service_account, scopes
        )
        result = await service_account.create_api_key_async(
            name=name,
            expires_in_days=expires_in_days,
            scopes=resolved_scopes,
            metadata=metadata,
            allowed_ips=allowed_ips,
            key_prefix=key_prefix,
        )
        await SecurityEvent.log_event_async(
            event_type="api_key_created",
            user_id=actor_user_id or service_account.id,
            org_id=service_account.org_id,
            actor_type="user" if actor_user_id else "service_account",
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "service_account": service_account.name,
                "api_key_id": result["key"]["key_id"],
                "key_prefix": result["key"].get("key_prefix"),
                "api_key_name": name,
            },
        )
        return result

    @classmethod
    def revoke_service_account_api_key(
        cls,
        service_account: ServiceAccount,
        key_id: str,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Revoke one of ``service_account``'s API keys (sync)."""
        needle = str(key_id)
        for key in service_account.get_api_keys():
            if str(key.id) == needle or key.key_id == needle:
                key.revoke()
                SecurityEvent.log_event(
                    event_type="api_key_revoked",
                    user_id=actor_user_id or service_account.id,
                    org_id=service_account.org_id,
                    actor_type="user" if actor_user_id else "service_account",
                    ip_address=ip_address,
                    user_agent=user_agent,
                    details={
                        "service_account": service_account.name,
                        "api_key_id": key.key_id,
                    },
                )
                return True
        return False

    @classmethod
    async def revoke_service_account_api_key_async(
        cls,
        service_account: ServiceAccount,
        key_id: str,
        *,
        actor_user_id: Optional[Any] = None,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        """Revoke one of ``service_account``'s API keys (async)."""
        needle = str(key_id)
        for key in await service_account.get_api_keys_async():
            if str(key.id) == needle or key.key_id == needle:
                await key.revoke_async()
                await SecurityEvent.log_event_async(
                    event_type="api_key_revoked",
                    user_id=actor_user_id or service_account.id,
                    org_id=service_account.org_id,
                    actor_type="user" if actor_user_id else "service_account",
                    ip_address=ip_address,
                    user_agent=user_agent,
                    details={
                        "service_account": service_account.name,
                        "api_key_id": key.key_id,
                    },
                )
                return True
        return False


#: Failure counters for identifiers with no user record, keyed by fingerprint.
#: Values are ``(count, last_failure_at)``. Process-local by necessity: there
#: is no record to hold the state, so a restart resets it and a multi-process
#: deployment counts per process rather than globally. Swap in a shared store
#: by overriding :meth:`SurrealEngineAuth._bump_attempts`.
_MEMORY_ATTEMPTS: Dict[str, Tuple[int, Optional[datetime]]] = {}
_MEMORY_ATTEMPTS_CAP = 10_000


def _prune_memory_attempts(window_seconds: int) -> None:
    """Bound process-local lockout state against identifier-spray growth."""
    if len(_MEMORY_ATTEMPTS) <= _MEMORY_ATTEMPTS_CAP:
        return
    cutoff = _utcnow() - timedelta(seconds=max(window_seconds, 1))
    expired = [
        key
        for key, (_, last) in _MEMORY_ATTEMPTS.items()
        if last is None or _as_utc(last) < cutoff
    ]
    for key in expired:
        _MEMORY_ATTEMPTS.pop(key, None)
    if len(_MEMORY_ATTEMPTS) <= _MEMORY_ATTEMPTS_CAP:
        return
    # Still over cap: drop oldest entries first.
    overflow = len(_MEMORY_ATTEMPTS) - _MEMORY_ATTEMPTS_CAP
    for key, _ in sorted(
        _MEMORY_ATTEMPTS.items(),
        key=lambda item: item[1][1] or datetime.min.replace(tzinfo=timezone.utc),
    )[:overflow]:
        _MEMORY_ATTEMPTS.pop(key, None)


def _is_unique_violation(exc: Exception) -> bool:
    """True when ``exc`` is SurrealDB's unique-index violation.

    Registering a user races: two requests can both pass the "does it exist"
    check, and only the database index keeps them honest. The SDK surfaces
    this as a ``SurrealError`` whose message names the index.
    """
    message = str(exc).lower()
    if "already exists" in message:
        return True
    return "index" in message and "already contains" in message
