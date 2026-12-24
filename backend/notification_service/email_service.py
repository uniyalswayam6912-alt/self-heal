import logging
import os
import smtplib
from email.message import EmailMessage

logger = logging.getLogger(__name__)


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def get_smtp_config() -> dict:
    host = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
    port = int(os.getenv("SMTP_PORT", "587"))
    user = os.getenv("SMTP_USER", "").strip()
    password = os.getenv("SMTP_PASSWORD", "")
    sender = os.getenv("SMTP_FROM", "").strip() or user
    use_ssl = _parse_bool(os.getenv("SMTP_USE_SSL"), default=(port == 465))
    use_tls = _parse_bool(os.getenv("SMTP_USE_TLS"), default=(not use_ssl))
    timeout = float(os.getenv("SMTP_TIMEOUT_SECONDS", "10"))
    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "sender": sender,
        "use_ssl": use_ssl,
        "use_tls": use_tls,
        "timeout": timeout,
    }


def send_email(recipient: str, subject: str, body: str) -> None:
    cfg = get_smtp_config()

    if not cfg["user"] or not cfg["password"]:
        raise ValueError("SMTP credentials are not configured")

    email = EmailMessage()
    email["From"] = cfg["sender"]
    email["To"] = recipient
    email["Subject"] = subject
    email.set_content(body)

    try:
        smtp_cls = smtplib.SMTP_SSL if cfg["use_ssl"] else smtplib.SMTP
        with smtp_cls(cfg["host"], cfg["port"], timeout=cfg["timeout"]) as server:
            if not cfg["use_ssl"] and cfg["use_tls"]:
                server.starttls()
            server.login(cfg["user"], cfg["password"])
            server.send_message(email)

        logger.info("Email delivered to %s via %s:%s", recipient, cfg["host"], cfg["port"])

    except smtplib.SMTPAuthenticationError as exc:
        logger.error("SMTP authentication failed for host %s:%s", cfg["host"], cfg["port"])
        raise RuntimeError("SMTP authentication failed") from exc

    except smtplib.SMTPConnectError as exc:
        logger.error("SMTP connection failed for host %s:%s", cfg["host"], cfg["port"])
        raise RuntimeError("SMTP connection failed") from exc

    except (smtplib.SMTPException, OSError) as exc:
        logger.error("SMTP delivery error (%s) for host %s:%s", type(exc).__name__, cfg["host"], cfg["port"])
        raise RuntimeError(f"SMTP delivery failed: {type(exc).__name__}") from exc
