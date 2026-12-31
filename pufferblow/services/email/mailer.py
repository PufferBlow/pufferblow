"""Sending mail through the operator's SMTP server (``[email]`` in ``config.toml``). Plain text, standard library."""

from __future__ import annotations

import smtplib
import ssl
from dataclasses import dataclass
from email.message import EmailMessage

from loguru import logger

_TIMEOUT_SECONDS = 15


@dataclass(frozen=True)
class Mail:
    to: str
    subject: str
    body: str


def configured(config) -> bool:
    """Whether this server can send mail at all."""
    return bool(config.SMTP_HOST and config.SMTP_FROM)


def send(config, mail: Mail) -> bool:
    """Send one message. A failure is logged, without the address, and reported as ``False``."""
    message = EmailMessage()
    message["From"] = config.SMTP_FROM
    message["To"] = mail.to
    message["Subject"] = mail.subject
    message.set_content(mail.body)
    try:
        if config.SMTP_SECURITY == "tls":
            server = smtplib.SMTP_SSL(
                config.SMTP_HOST,
                config.SMTP_PORT,
                timeout=_TIMEOUT_SECONDS,
                context=ssl.create_default_context(),
            )
        else:
            server = smtplib.SMTP(
                config.SMTP_HOST, config.SMTP_PORT, timeout=_TIMEOUT_SECONDS
            )
        with server:
            if config.SMTP_SECURITY == "starttls":
                server.starttls(context=ssl.create_default_context())
            if config.SMTP_USERNAME:
                server.login(config.SMTP_USERNAME, config.SMTP_PASSWORD or "")
            server.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        logger.warning("Could not send mail: {}", type(exc).__name__)
        return False
    return True
