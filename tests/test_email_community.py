"""Community email features, header security, templates, and async service parity.

Runs completely offline using :class:`EmailService`'s pluggable ``transport``
hook and embedded SurrealDB 4 (``mem://``).
"""

import email
from email.message import Message

import pytest

from surrealengine_auth import (
    AuthenticationError,
    EmailService,
    SecurityEvent,
    SurrealEngineAuth,
)

PASSWORD = "correct horse battery staple"


class RecordingTransport:
    """In-memory async email transport for offline delivery tests."""

    def __init__(self, *, accept: bool = True, fail: bool = False):
        self.sent = []
        self.accept = accept
        self.fail = fail

    async def __call__(self, message, *, sender, recipients):
        if self.fail:
            raise RuntimeError("transport unavailable")
        self.sent.append(
            {
                "message": email.message_from_string(message.as_string()),
                "sender": sender,
                "recipients": list(recipients),
            }
        )
        return self.accept

    @staticmethod
    def bodies(message: Message):
        text = html = None
        for part in message.walk():
            if part.get_content_maintype() == "multipart":
                continue
            if part.get_content_type() == "text/plain":
                text = part.get_payload(decode=True).decode("utf-8")
            elif part.get_content_type() == "text/html":
                html = part.get_payload(decode=True).decode("utf-8")
        return text, html


class TestEmailServiceCommunityFeatures:
    @pytest.mark.asyncio
    async def test_pluggable_async_transport_headers_and_branding(self, async_user):
        transport = RecordingTransport()
        svc = EmailService(
            default_sender="auth@acme.example",
            reply_to="support@acme.example",
            app_name="Acme Portal",
            default_context={
                "brand_color": "#0f766e",
                "support_email": "help@acme.example",
            },
            transport=transport,
        )

        ok = await svc.send_confirmation_email(
            async_user, "https://acme.example/confirm/tok", expires_in=3600
        )
        assert ok is True
        assert len(transport.sent) == 1
        record = transport.sent[0]
        msg = record["message"]
        assert msg["From"] == "auth@acme.example"
        assert msg["To"] == "alice@example.com"
        assert msg["Reply-To"] == "support@acme.example"
        assert msg["Auto-Submitted"] == "auto-generated"
        assert msg["Date"]
        assert "@acme.example" in msg["Message-ID"]

        text, html = transport.bodies(msg)
        assert "Acme Portal" in text
        assert "Acme Portal" in html
        assert "help@acme.example" in html
        assert "#0f766e" in html
        assert "60 minutes" in text
        assert '<html lang="en">' in html

    def test_pluggable_sync_transport_works(self, user):
        captured = []

        def sync_transport(message, *, sender, recipients):
            captured.append((sender, recipients, message["Subject"]))
            return True

        svc = EmailService(
            default_sender="auth@acme.example",
            app_name="SyncApp",
            transport=sync_transport,
        )
        ok = svc.send_password_reset_email_sync(
            user, "https://acme.example/reset/xyz", expires_in=900
        )
        assert ok is True
        assert captured == [
            ("auth@acme.example", ["alice@example.com"], "Reset Your Password")
        ]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "bad_recipient,bad_subject,bad_reply_to",
        [
            ("victim@example.com\r\nBcc: attacker@evil.com", "OK", None),
            ("victim@example.com", "Hello\nBcc: attacker@evil.com", None),
            ("victim@example.com", "OK", "help@example.com\r\nX-Evil: 1"),
            ("victim@example.com\x00", "OK", None),
        ],
    )
    async def test_smtp_header_injection_is_rejected(
        self, bad_recipient, bad_subject, bad_reply_to
    ):
        transport = RecordingTransport()
        svc = EmailService(transport=transport)
        ok = await svc.send_email(
            recipient=bad_recipient,
            subject=bad_subject,
            template_name="confirmation",
            context={
                "user": type("U", (), {"username": "alice"})(),
                "confirmation_link": "https://example.com/c",
            },
            reply_to=bad_reply_to,
        )
        assert ok is False
        assert transport.sent == []

    @pytest.mark.asyncio
    async def test_html_autoescapes_untrusted_names(self):
        transport = RecordingTransport()
        svc = EmailService(transport=transport)
        ok = await svc.send_org_invitation_email(
            "invitee@example.com",
            "<script>alert(1)</script>",
            "https://example.com/invite/abc",
            inviter_name="<b>Mallory</b>",
            role_name="editor",
            expires_in=1440 * 60,
        )
        assert ok is True
        text, html = transport.bodies(transport.sent[0]["message"])
        assert "<script>" not in html
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
        assert "&lt;b&gt;Mallory&lt;/b&gt;" in html
        assert "editor" in text
        assert "1440 minutes" in text

    @pytest.mark.asyncio
    async def test_security_alert_and_password_reset_templates(self, async_user):
        transport = RecordingTransport()
        svc = EmailService(transport=transport, app_name="MyCMS")

        assert (
            await svc.send_password_reset_email(
                async_user, "https://cms.example/reset/123", expires_in=1800
            )
            is True
        )
        text, html = transport.bodies(transport.sent[-1]["message"])
        assert "https://cms.example/reset/123" in text
        assert "30 minutes" in html
        assert '<html lang="en">' in html

        assert (
            await svc.send_security_alert_email(
                async_user,
                "Password changed",
                ip_address="203.0.113.42",
                user_agent="Mozilla/5.0",
                action_url="https://cms.example/security",
            )
            is True
        )
        alert_msg = transport.sent[-1]["message"]
        assert alert_msg["Subject"] == "Security Alert: Password changed"
        text, html = transport.bodies(alert_msg)
        assert "203.0.113.42" in text
        assert "Mozilla/5.0" in html
        assert "https://cms.example/security" in html
        assert '<html lang="en">' in html

    def test_all_bundled_html_templates_declare_lang_and_viewport(self):
        svc = EmailService()
        for name, ctx in [
            ("confirmation", {"user": type("U", (), {"username": "a"})(), "confirmation_link": "https://e/c"}),
            ("two_factor", {"user": type("U", (), {"username": "a"})(), "code": "123456"}),
            ("passwordless_login", {"user": type("U", (), {"username": "a"})(), "login_link": "https://e/l"}),
            ("password_reset", {"user": type("U", (), {"username": "a"})(), "reset_link": "https://e/r"}),
            ("org_invitation", {"organization_name": "Acme", "invite_link": "https://e/i"}),
            ("security_alert", {"user": type("U", (), {"username": "a"})(), "event_summary": "New sign-in"}),
        ]:
            rendered = svc.render_template(name, ctx)
            assert '<html lang="en">' in rendered["html"], name
            assert 'name="viewport"' in rendered["html"], name
            assert rendered["text"].strip(), name

    def test_invalid_constructor_args_rejected(self):
        with pytest.raises(ValueError):
            EmailService(use_tls=True, use_ssl=True)
        with pytest.raises(ValueError):
            EmailService(timeout=0)
        with pytest.raises(ValueError):
            EmailService(default_sender="bad\r\n@example.com")

    def test_custom_templates_dir_can_override_base_or_single_template(self, tmp_path):
        # Overriding only base.html restyles every built-in template.
        base_dir = tmp_path / "override_base"
        base_dir.mkdir()
        (base_dir / "base.html").write_text(
            '<!DOCTYPE html><html lang="en"><head><title>{% block title %}{% endblock %}</title></head>'
            '<body><main data-custom="yes">{% block content %}{% endblock %}</main></body></html>',
            encoding="utf-8",
        )
        svc = EmailService(templates_dir=str(base_dir))
        rendered = svc.render_template(
            "confirmation",
            {
                "user": type("U", (), {"username": "alice"})(),
                "confirmation_link": "https://example.com/confirm/1",
            },
        )
        assert 'data-custom="yes"' in rendered["html"]
        assert "https://example.com/confirm/1" in rendered["html"]

        # Overriding only one child template still inherits built-in base.html.
        child_dir = tmp_path / "override_child"
        child_dir.mkdir()
        (child_dir / "confirmation.html").write_text(
            '{% extends "base.html" %}{% block title %}Custom Confirm{% endblock %}'
            '{% block content %}<p>Welcome {{ user.username }}: {{ confirmation_link }}</p>{% endblock %}',
            encoding="utf-8",
        )
        svc2 = EmailService(templates_dir=str(child_dir), app_name="CustomBrand")
        rendered2 = svc2.render_template(
            "confirmation",
            {
                "user": type("U", (), {"username": "alice"})(),
                "confirmation_link": "https://example.com/confirm/2",
            },
        )
        assert "<title>Custom Confirm</title>" in rendered2["html"]
        assert "CustomBrand" in rendered2["html"]
        assert "Welcome alice" in rendered2["html"]


class TestServiceEmailAndTwoFactorAsyncParity:
    @pytest.mark.asyncio
    async def test_confirmation_and_passwordless_async_roundtrip(
        self, async_connection, async_user
    ):
        transport = RecordingTransport()
        original = SurrealEngineAuth._email_service
        SurrealEngineAuth._email_service = EmailService(transport=transport)
        try:
            assert (
                await SurrealEngineAuth.send_confirmation_email_async(
                    async_user, "https://app.example", expires_in=600
                )
                is True
            )
            text, _ = transport.bodies(transport.sent[-1]["message"])
            assert "10 minutes" in text
            token = [
                line.strip().rsplit("/", 1)[1]
                for line in text.splitlines()
                if "https://app.example/confirm-email/" in line
            ][0]
            confirmed = await SurrealEngineAuth.confirm_email_async(token)
            assert confirmed.id == async_user.id
            assert confirmed.confirmed_at is not None

            # Replaying the confirmation token fails.
            with pytest.raises(AuthenticationError):
                await SurrealEngineAuth.confirm_email_async(token)

            # Passwordless login async roundtrip.
            assert (
                await SurrealEngineAuth.send_passwordless_login_link_async(
                    async_user, "https://app.example", expires_in=300
                )
                is True
            )
            text, _ = transport.bodies(transport.sent[-1]["message"])
            login_tok = [
                line.strip().rsplit("/", 1)[1]
                for line in text.splitlines()
                if "https://app.example/login/" in line
            ][0]
            authed = await SurrealEngineAuth.authenticate_with_login_token_async(
                login_tok
            )
            assert authed.id == async_user.id
            with pytest.raises(AuthenticationError):
                await SurrealEngineAuth.authenticate_with_login_token_async(login_tok)
        finally:
            SurrealEngineAuth._email_service = original

    @pytest.mark.asyncio
    async def test_two_factor_async_enforces_email_and_totp(
        self, async_connection, async_user
    ):
        transport = RecordingTransport()
        original = SurrealEngineAuth._email_service
        SurrealEngineAuth._email_service = EmailService(transport=transport)
        try:
            # Email 2FA MUST be enforced by authenticate_with_two_factor_async!
            await SurrealEngineAuth.setup_two_factor_async(async_user, "email")
            assert await SurrealEngineAuth.send_two_factor_code_async(async_user) is True
            text, _ = transport.bodies(transport.sent[-1]["message"])
            code = next(
                line.strip()
                for line in text.splitlines()
                if line.strip().isdigit() and len(line.strip()) == 6
            )
            with pytest.raises(AuthenticationError):
                await SurrealEngineAuth.authenticate_with_two_factor_async(
                    "alice", PASSWORD, "000000" if code != "000000" else "111111"
                )
            authed = await SurrealEngineAuth.authenticate_with_two_factor_async(
                "alice", PASSWORD, code
            )
            assert authed.id == async_user.id

            # TOTP setup/verify/disable async.
            await SurrealEngineAuth.setup_two_factor_async(async_user, "authenticator")
            totp = async_user.generate_two_factor_code()
            assert await SurrealEngineAuth.verify_two_factor_async(async_user, totp) is True
            await SurrealEngineAuth.disable_two_factor_async(async_user)
            assert async_user.tf_primary_method is None

            events = await SecurityEvent.objects.filter(
                user_id=async_user.id
            ).all()
            event_types = {e.event_type for e in events}
            assert "two_factor_authentication_succeeded" in event_types
            assert "two_factor_disabled" in event_types
        finally:
            SurrealEngineAuth._email_service = original
