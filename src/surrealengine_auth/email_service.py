"""
SMTP and pluggable-transport delivery for authentication emails.

Templates live in ``templates/`` and are rendered with Jinja2 with autoescaping
on for HTML, so a username or email address containing markup cannot inject
into a message body.

Transport & deliverability notes
--------------------------------
* ``use_ssl`` selects implicit TLS (typically port 465) and ``use_tls``
  selects STARTTLS on a plaintext connection (typically port 587).
* ``send_email_sync`` refuses to run inside a live event loop instead of
  raising a confusing "loop already running" error. Async applications should
  call the ``async`` methods.
* Outgoing messages include RFC 5322 ``Date``, ``Message-ID``, optional
  ``Reply-To``, and ``Auto-Submitted: auto-generated`` headers, and reject
  CR/LF characters in header fields to prevent SMTP header injection.
* Pass a custom ``transport`` callable (sync or async) to route rendered MIME
  messages through an HTTP API provider (SES, Postmark, Resend, SendGrid) or
  a background job queue without losing template rendering or audit logging.
"""

from __future__ import annotations

import asyncio
import inspect
import os
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid
from typing import Any, Callable, Dict, List, Optional

import aiosmtplib
from jinja2 import ChoiceLoader, Environment, FileSystemLoader, select_autoescape

from .logger import get_logger

__all__ = ["EmailService"]


def _as_minutes(expires_in: Optional[int]) -> Optional[int]:
    """Whole minutes for a seconds-based lifetime, rounded up.

    Rounding up keeps the message from promising a window shorter than the
    one the code actually has. Returns None when unknown, which the templates
    render as an unstated expiry rather than a wrong one.
    """
    if expires_in is None:
        return None
    return max(1, -(-int(expires_in) // 60))


def _sanitize_header(value: str, field_name: str) -> str:
    """Reject CR, LF, or NUL characters to prevent SMTP header injection."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"{field_name} contains illegal header characters")
    return value.strip()


def _sender_domain(sender: str) -> Optional[str]:
    """Extract the domain portion from a sender address for Message-ID."""
    if "@" not in sender:
        return None
    domain = sender.rsplit("@", 1)[1].strip().strip(">").strip()
    return domain or None


class EmailService:
    """Render auth email templates and deliver via SMTP or a custom transport."""

    def __init__(
        self,
        smtp_host: str = "localhost",
        smtp_port: int = 25,
        smtp_username: Optional[str] = None,
        smtp_password: Optional[str] = None,
        use_tls: bool = False,
        use_ssl: bool = False,
        default_sender: str = "noreply@example.com",
        templates_dir: Optional[str] = None,
        timeout: int = 30,
        *,
        app_name: str = "SurrealEngine Auth",
        reply_to: Optional[str] = None,
        default_context: Optional[Dict[str, Any]] = None,
        validate_certs: bool = True,
        transport: Optional[Callable[..., Any]] = None,
    ) -> None:
        """Configure the email service.

        Args:
            smtp_host: SMTP server hostname.
            smtp_port: SMTP server port.
            smtp_username: SMTP username, if the server requires one.
            smtp_password: SMTP password.
            use_tls: Issue STARTTLS after connecting.
            use_ssl: Connect with implicit TLS.
            default_sender: Envelope and header sender.
            templates_dir: Optional custom directory holding Jinja templates.
            timeout: Socket timeout in seconds.
            app_name: Application/brand name exposed to all templates as
                ``app_name``.
            reply_to: Optional default ``Reply-To`` address.
            default_context: Optional dict merged into every template's
                context (e.g. ``brand_color``, ``support_email``, ``logo_url``).
            validate_certs: Verify TLS certificates on SMTP connections.
            transport: Optional async or sync callable
                ``(message, *, sender, recipients) -> bool`` that replaces the
                built-in SMTP transport.
        """
        if use_tls and use_ssl:
            raise ValueError(
                "use_tls (STARTTLS) and use_ssl (implicit TLS) are mutually "
                "exclusive"
            )
        if timeout <= 0:
            raise ValueError("timeout must be positive")

        self.smtp_host = smtp_host
        self.smtp_port = smtp_port
        self.smtp_username = smtp_username
        self.smtp_password = smtp_password
        self.use_tls = use_tls
        self.use_ssl = use_ssl
        self.default_sender = _sanitize_header(default_sender, "default_sender")
        self.reply_to = (
            _sanitize_header(reply_to, "reply_to") if reply_to else None
        )
        self.app_name = app_name.strip() if isinstance(app_name, str) and app_name.strip() else "SurrealEngine Auth"
        self.default_context: Dict[str, Any] = dict(default_context or {})
        self.validate_certs = bool(validate_certs)
        self.transport = transport
        self.timeout = timeout
        self.logger = get_logger()

        default_templates_dir = os.path.join(os.path.dirname(__file__), "templates")
        if templates_dir is None:
            loader: Any = FileSystemLoader(default_templates_dir)
        else:
            if not os.path.isdir(templates_dir):
                raise FileNotFoundError(
                    f"templates directory not found: {templates_dir}"
                )
            loader = ChoiceLoader(
                [
                    FileSystemLoader(templates_dir),
                    FileSystemLoader(default_templates_dir),
                ]
            )

        self.env = Environment(
            loader=loader,
            autoescape=select_autoescape(["html", "xml"]),
        )

    # ------------------------------------------------------------------ #
    # Rendering & MIME construction
    # ------------------------------------------------------------------ #

    def _merge_context(self, context: Dict[str, Any]) -> Dict[str, Any]:
        merged: Dict[str, Any] = {
            "app_name": self.app_name,
            "brand_color": "#2563eb",
        }
        merged.update(self.default_context)
        merged.update(context)
        return merged

    def render_template(
        self, template_name: str, context: Dict[str, Any]
    ) -> Dict[str, str]:
        """Render the ``.txt``/``.html`` pair for ``template_name``."""
        full_context = self._merge_context(context)
        html = self.env.get_template(f"{template_name}.html").render(**full_context)
        text = self.env.get_template(f"{template_name}.txt").render(**full_context)
        return {"html": html, "text": text}

    def _render(self, template_name: str, context: Dict[str, Any]) -> Dict[str, str]:
        """Internal alias for :meth:`render_template`."""
        return self.render_template(template_name, context)

    def _build_message(
        self,
        recipient: str,
        subject: str,
        rendered: Dict[str, str],
        sender: str,
        cc: Optional[List[str]],
        bcc: Optional[List[str]],
        reply_to: Optional[str] = None,
    ) -> MIMEMultipart:
        clean_recipient = _sanitize_header(recipient, "recipient")
        clean_subject = _sanitize_header(subject, "subject")
        clean_sender = _sanitize_header(sender, "sender")
        clean_cc = [_sanitize_header(addr, "cc") for addr in (cc or [])]
        clean_bcc = [_sanitize_header(addr, "bcc") for addr in (bcc or [])]
        effective_reply_to = reply_to or self.reply_to
        clean_reply_to = (
            _sanitize_header(effective_reply_to, "reply_to")
            if effective_reply_to
            else None
        )

        message = MIMEMultipart("alternative")
        message["Subject"] = clean_subject
        message["From"] = clean_sender
        message["To"] = clean_recipient
        message["Date"] = formatdate(localtime=True)
        message["Message-ID"] = make_msgid(domain=_sender_domain(clean_sender))
        message["Auto-Submitted"] = "auto-generated"
        if clean_reply_to:
            message["Reply-To"] = clean_reply_to
        if clean_cc:
            message["Cc"] = ", ".join(clean_cc)
        if clean_bcc:
            message["Bcc"] = ", ".join(clean_bcc)
        message.attach(MIMEText(rendered["text"], "plain", "utf-8"))
        message.attach(MIMEText(rendered["html"], "html", "utf-8"))
        return message

    # ------------------------------------------------------------------ #
    # Sending
    # ------------------------------------------------------------------ #

    async def _deliver(
        self,
        message: MIMEMultipart,
        *,
        sender: str,
        recipients: List[str],
    ) -> bool:
        if self.transport is not None:
            outcome = self.transport(message, sender=sender, recipients=recipients)
            if inspect.isawaitable(outcome):
                outcome = await outcome
            return True if outcome is None else bool(outcome)

        # Pass message positionally (aiosmtplib 4+ makes it positional-only).
        await aiosmtplib.send(
            message,
            hostname=self.smtp_host,
            port=self.smtp_port,
            username=self.smtp_username,
            password=self.smtp_password,
            use_tls=self.use_ssl,
            start_tls=self.use_tls,
            validate_certs=self.validate_certs,
            timeout=self.timeout,
            sender=sender,
            recipients=recipients,
        )
        return True

    async def send_email(
        self,
        recipient: str,
        subject: str,
        template_name: str,
        context: Dict[str, Any],
        sender: Optional[str] = None,
        cc: Optional[List[str]] = None,
        bcc: Optional[List[str]] = None,
        *,
        reply_to: Optional[str] = None,
    ) -> bool:
        """Render and send one message.

        Returns True when the transport accepted it. Failures are logged and
        reported as False; the caller decides whether that is fatal.
        """
        effective_sender = sender or self.default_sender

        try:
            rendered = self.render_template(template_name, context)
        except Exception as exc:
            # Keep Jinja errors out of outgoing bodies so template paths never leak.
            self.logger.error(f"Template rendering failed for {template_name}: {exc}")
            return False

        try:
            message = self._build_message(
                recipient,
                subject,
                rendered,
                effective_sender,
                cc,
                bcc,
                reply_to=reply_to,
            )
            recipients = [
                _sanitize_header(addr, "recipient")
                for addr in [recipient, *(cc or []), *(bcc or [])]
            ]
            clean_sender = _sanitize_header(effective_sender, "sender")
        except ValueError as exc:
            self.logger.error(f"Invalid email headers: {exc}")
            return False

        try:
            return await self._deliver(
                message, sender=clean_sender, recipients=recipients
            )
        except Exception as exc:
            self.logger.error(f"Email delivery failed to {recipient}: {exc}")
            return False

    def send_email_sync(
        self,
        recipient: str,
        subject: str,
        template_name: str,
        context: Dict[str, Any],
        sender: Optional[str] = None,
        cc: Optional[List[str]] = None,
        bcc: Optional[List[str]] = None,
        *,
        reply_to: Optional[str] = None,
    ) -> bool:
        """Blocking wrapper around :meth:`send_email`.

        Raises:
            RuntimeError: when called from inside a running event loop, where
                there is no way to block. Use :meth:`send_email` there.
        """
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise RuntimeError(
                "send_email_sync() cannot run inside an event loop; "
                "await EmailService.send_email() instead"
            )

        return asyncio.run(
            self.send_email(
                recipient,
                subject,
                template_name,
                context,
                sender,
                cc,
                bcc,
                reply_to=reply_to,
            )
        )

    # ------------------------------------------------------------------ #
    # Auth-specific messages
    # ------------------------------------------------------------------ #

    async def send_confirmation_email(
        self,
        user: Any,
        confirmation_link: str,
        expires_in: Optional[int] = None,
    ) -> bool:
        """Send the address-confirmation link."""
        return await self.send_email(
            recipient=user.email,
            subject="Confirm Your Account",
            template_name="confirmation",
            context={
                "user": user,
                "confirmation_link": confirmation_link,
                "expires_in": expires_in,
                "expires_minutes": _as_minutes(expires_in),
            },
        )

    async def send_two_factor_code(
        self, user: Any, code: str, expires_in: Optional[int] = None
    ) -> bool:
        """Send a one-time 2FA code by email."""
        return await self.send_email(
            recipient=user.email,
            subject="Your Two-Factor Authentication Code",
            template_name="two_factor",
            context={
                "user": user,
                "code": code,
                "expires_in": expires_in,
                "expires_minutes": _as_minutes(expires_in),
            },
        )

    async def send_passwordless_login_link(
        self, user: Any, login_link: str, expires_in: Optional[int] = None
    ) -> bool:
        """Send a passwordless login link."""
        return await self.send_email(
            recipient=user.email,
            subject="Your Login Link",
            template_name="passwordless_login",
            context={
                "user": user,
                "login_link": login_link,
                "expires_in": expires_in,
                "expires_minutes": _as_minutes(expires_in),
            },
        )

    async def send_password_reset_email(
        self, user: Any, reset_link: str, expires_in: Optional[int] = None
    ) -> bool:
        """Send a password reset link."""
        return await self.send_email(
            recipient=user.email,
            subject="Reset Your Password",
            template_name="password_reset",
            context={
                "user": user,
                "reset_link": reset_link,
                "expires_in": expires_in,
                "expires_minutes": _as_minutes(expires_in),
            },
        )

    async def send_org_invitation_email(
        self,
        recipient_email: str,
        organization_name: str,
        invite_link: str,
        *,
        inviter_name: Optional[str] = None,
        role_name: Optional[str] = None,
        expires_in: Optional[int] = None,
    ) -> bool:
        """Send a multi-tenant organization invitation link."""
        return await self.send_email(
            recipient=recipient_email,
            subject=f"You're invited to join {organization_name}",
            template_name="org_invitation",
            context={
                "organization_name": organization_name,
                "invite_link": invite_link,
                "inviter_name": inviter_name,
                "role_name": role_name,
                "expires_in": expires_in,
                "expires_minutes": _as_minutes(expires_in),
            },
        )

    async def send_security_alert_email(
        self,
        user: Any,
        event_summary: str,
        *,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        action_url: Optional[str] = None,
    ) -> bool:
        """Send a security notification (e.g. password changed, new sign-in)."""
        return await self.send_email(
            recipient=user.email,
            subject=f"Security Alert: {event_summary}",
            template_name="security_alert",
            context={
                "user": user,
                "event_summary": event_summary,
                "ip_address": ip_address,
                "user_agent": user_agent,
                "action_url": action_url,
            },
        )

    def send_confirmation_email_sync(
        self,
        user: Any,
        confirmation_link: str,
        expires_in: Optional[int] = None,
    ) -> bool:
        """Blocking :meth:`send_confirmation_email`."""
        return self.send_email_sync(
            recipient=user.email,
            subject="Confirm Your Account",
            template_name="confirmation",
            context={
                "user": user,
                "confirmation_link": confirmation_link,
                "expires_in": expires_in,
                "expires_minutes": _as_minutes(expires_in),
            },
        )

    def send_two_factor_code_sync(
        self, user: Any, code: str, expires_in: Optional[int] = None
    ) -> bool:
        """Blocking :meth:`send_two_factor_code`."""
        return self.send_email_sync(
            recipient=user.email,
            subject="Your Two-Factor Authentication Code",
            template_name="two_factor",
            context={
                "user": user,
                "code": code,
                "expires_in": expires_in,
                "expires_minutes": _as_minutes(expires_in),
            },
        )

    def send_passwordless_login_link_sync(
        self, user: Any, login_link: str, expires_in: Optional[int] = None
    ) -> bool:
        """Blocking :meth:`send_passwordless_login_link`."""
        return self.send_email_sync(
            recipient=user.email,
            subject="Your Login Link",
            template_name="passwordless_login",
            context={
                "user": user,
                "login_link": login_link,
                "expires_in": expires_in,
                "expires_minutes": _as_minutes(expires_in),
            },
        )

    def send_password_reset_email_sync(
        self, user: Any, reset_link: str, expires_in: Optional[int] = None
    ) -> bool:
        """Blocking :meth:`send_password_reset_email`."""
        return self.send_email_sync(
            recipient=user.email,
            subject="Reset Your Password",
            template_name="password_reset",
            context={
                "user": user,
                "reset_link": reset_link,
                "expires_in": expires_in,
                "expires_minutes": _as_minutes(expires_in),
            },
        )

    def send_org_invitation_email_sync(
        self,
        recipient_email: str,
        organization_name: str,
        invite_link: str,
        *,
        inviter_name: Optional[str] = None,
        role_name: Optional[str] = None,
        expires_in: Optional[int] = None,
    ) -> bool:
        """Blocking :meth:`send_org_invitation_email`."""
        return self.send_email_sync(
            recipient=recipient_email,
            subject=f"You're invited to join {organization_name}",
            template_name="org_invitation",
            context={
                "organization_name": organization_name,
                "invite_link": invite_link,
                "inviter_name": inviter_name,
                "role_name": role_name,
                "expires_in": expires_in,
                "expires_minutes": _as_minutes(expires_in),
            },
        )

    def send_security_alert_email_sync(
        self,
        user: Any,
        event_summary: str,
        *,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        action_url: Optional[str] = None,
    ) -> bool:
        """Blocking :meth:`send_security_alert_email`."""
        return self.send_email_sync(
            recipient=user.email,
            subject=f"Security Alert: {event_summary}",
            template_name="security_alert",
            context={
                "user": user,
                "event_summary": event_summary,
                "ip_address": ip_address,
                "user_agent": user_agent,
                "action_url": action_url,
            },
        )
