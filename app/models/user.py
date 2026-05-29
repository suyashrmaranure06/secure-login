"""
app/models/user.py
------------------
User database model with security-focused design.

Security features:
- Passwords stored as bcrypt hashes only
- Login attempt tracking (brute force mitigation)
- Account lockout after failed attempts
- TOTP secret for 2FA
- Audit timestamps
"""

import bcrypt
import pyotp
import secrets
from datetime import datetime, timedelta
from flask_login import UserMixin
from app.extensions import db


class User(UserMixin, db.Model):
    """
    User model. Inherits UserMixin for Flask-Login compatibility.

    UserMixin provides:
        is_authenticated, is_active, is_anonymous, get_id()
    """

    __tablename__ = "users"

    # ── Primary Fields ────────────────────────────────────────────────────────
    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(64),  unique=True, nullable=False, index=True)
    email         = db.Column(db.String(120), unique=True, nullable=False, index=True)

    # Password stored as bcrypt hash — NEVER plain text
    password_hash = db.Column(db.String(256), nullable=False)

    # ── Account Status ────────────────────────────────────────────────────────
    is_active      = db.Column(db.Boolean, default=True, nullable=False)
    is_verified    = db.Column(db.Boolean, default=False, nullable=False)
    role           = db.Column(db.String(20), default="user", nullable=False)

    # ── 2FA ───────────────────────────────────────────────────────────────────
    totp_secret    = db.Column(db.String(32), nullable=True)
    two_fa_enabled = db.Column(db.Boolean, default=False, nullable=False)

    # ── Brute Force Protection ────────────────────────────────────────────────
    failed_login_attempts = db.Column(db.Integer, default=0, nullable=False)
    locked_until          = db.Column(db.DateTime, nullable=True)

    # ── Audit Timestamps ──────────────────────────────────────────────────────
    created_at    = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    last_login_at = db.Column(db.DateTime, nullable=True)
    last_login_ip = db.Column(db.String(45), nullable=True)  # IPv6 max = 45 chars

    # ── Password Reset ────────────────────────────────────────────────────────
    reset_token         = db.Column(db.String(100), nullable=True)
    reset_token_expires = db.Column(db.DateTime, nullable=True)

    # ── Relationships ─────────────────────────────────────────────────────────
    audit_logs = db.relationship("AuditLog", backref="user",
                                  lazy="dynamic", cascade="all, delete-orphan")

    # ════════════════════════════════════════════════════════════════════════
    #  PASSWORD METHODS
    # ════════════════════════════════════════════════════════════════════════

    def set_password(self, plain_password: str) -> None:
        """
        Hashes password using bcrypt and stores the hash.

        Why bcrypt?
            - Deliberately slow (cost factor) — brute force is expensive
            - Automatically salted — rainbow tables don't work
            - Industry standard for password storage
        """
        salt = bcrypt.gensalt(rounds=12)   # cost factor 12 = good balance
        self.password_hash = bcrypt.hashpw(
            plain_password.encode("utf-8"), salt
        ).decode("utf-8")

    def check_password(self, plain_password: str) -> bool:
        """
        Verifies a plain password against the stored hash.
        Returns True if match, False otherwise.
        Uses constant-time comparison to prevent timing attacks.
        """
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            self.password_hash.encode("utf-8")
        )

    # ════════════════════════════════════════════════════════════════════════
    #  ACCOUNT LOCKOUT
    # ════════════════════════════════════════════════════════════════════════

    def is_locked(self) -> bool:
        """Returns True if account is temporarily locked."""
        if self.locked_until and datetime.utcnow() < self.locked_until:
            return True
        return False

    def increment_failed_attempts(self, max_attempts: int = 5) -> None:
        """Increments failed attempts and locks account if threshold reached."""
        self.failed_login_attempts += 1
        if self.failed_login_attempts >= max_attempts:
            # Lock for 15 minutes
            self.locked_until = datetime.utcnow() + timedelta(minutes=15)

    def reset_failed_attempts(self) -> None:
        """Resets failed attempts on successful login."""
        self.failed_login_attempts = 0
        self.locked_until          = None

    # ════════════════════════════════════════════════════════════════════════
    #  TWO-FACTOR AUTHENTICATION
    # ════════════════════════════════════════════════════════════════════════

    def generate_totp_secret(self) -> str:
        """Generates and stores a new TOTP secret."""
        self.totp_secret = pyotp.random_base32()
        return self.totp_secret

    def get_totp_uri(self, issuer: str = "SecureLoginApp") -> str:
        """Returns the otpauth URI for QR code generation."""
        return pyotp.totp.TOTP(self.totp_secret).provisioning_uri(
            name=self.email, issuer_name=issuer
        )

    def verify_totp(self, token: str) -> bool:
        """Verifies a TOTP token. Allows 1 window of drift (30s tolerance)."""
        totp = pyotp.TOTP(self.totp_secret)
        return totp.verify(token, valid_window=1)

    # ════════════════════════════════════════════════════════════════════════
    #  PASSWORD RESET
    # ════════════════════════════════════════════════════════════════════════

    def generate_reset_token(self) -> str:
        """Generates a secure password reset token valid for 1 hour."""
        token = secrets.token_urlsafe(48)
        self.reset_token         = token
        self.reset_token_expires = datetime.utcnow() + timedelta(hours=1)
        return token

    def verify_reset_token(self, token: str) -> bool:
        """Verifies the reset token is valid and not expired."""
        if not self.reset_token or not self.reset_token_expires:
            return False
        if datetime.utcnow() > self.reset_token_expires:
            return False
        return secrets.compare_digest(self.reset_token, token)

    def __repr__(self):
        return f"<User {self.username}>"


# ════════════════════════════════════════════════════════════════════════════
#  AUDIT LOG MODEL
# ════════════════════════════════════════════════════════════════════════════

class AuditLog(db.Model):
    """
    Records security-relevant events for each user.
    Login, logout, password change, 2FA enable/disable, etc.
    """

    __tablename__ = "audit_logs"

    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    event      = db.Column(db.String(64),  nullable=False)   # e.g. "login_success"
    ip_address = db.Column(db.String(45),  nullable=True)
    user_agent = db.Column(db.String(256), nullable=True)
    details    = db.Column(db.String(512), nullable=True)
    timestamp  = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    def __repr__(self):
        return f"<AuditLog {self.event} user={self.user_id}>"
