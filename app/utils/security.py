"""
app/utils/security.py
---------------------
Security utility functions used across the application.
Audit logging, IP extraction, secure redirects.
"""

from flask  import request, current_app
from app.extensions import db
from app.models.user import AuditLog


def log_event(user_id: int, event: str, details: str = None) -> None:
    """
    Records a security event to the audit log.

    Events: login_success, login_failure, logout, register,
            password_change, 2fa_enabled, 2fa_disabled,
            account_locked, password_reset
    """
    try:
        log = AuditLog(
            user_id    = user_id,
            event      = event,
            ip_address = get_client_ip(),
            user_agent = request.headers.get("User-Agent", "")[:256],
            details    = details,
        )
        db.session.add(log)
        db.session.commit()
    except Exception as e:
        current_app.logger.error(f"Audit log error: {e}")
        db.session.rollback()


def get_client_ip() -> str:
    """
    Returns the real client IP address.
    Handles proxies via X-Forwarded-For header.
    """
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def is_safe_url(target: str) -> bool:
    """
    Validates that a redirect target URL is safe (same host).
    Prevents open redirect attacks.
    """
    from urllib.parse import urlparse, urljoin
    from flask import request

    ref_url  = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))

    return (
        test_url.scheme in ("http", "https") and
        ref_url.netloc == test_url.netloc
    )
