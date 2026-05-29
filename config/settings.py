"""
config/settings.py
------------------
Application configuration classes.
Uses environment variables for all sensitive values.
Separate configs for development and production.
"""

import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()


class BaseConfig:
    """Base configuration shared across all environments."""

    # ── Core ──────────────────────────────────────────────────────────────────
    SECRET_KEY = os.environ.get("SECRET_KEY", "fallback-dev-key-change-this")
    BASE_DIR   = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    # ── Database ──────────────────────────────────────────────────────────────
    SQLALCHEMY_DATABASE_URI     = os.environ.get("DATABASE_URL",
                                  f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'secure_login.db')}")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    # NOTE: pool_pre_ping and pool_recycle are not supported by SQLite
    # (SQLite uses NullPool / StaticPool, not a connection pool).
    # For PostgreSQL/MySQL in production, uncomment the block below:
    # SQLALCHEMY_ENGINE_OPTIONS = {
    #     "pool_pre_ping": True,
    #     "pool_recycle": 300,
    # }

    # ── Session Security ──────────────────────────────────────────────────────
    SESSION_COOKIE_NAME      = "secure_session"
    SESSION_COOKIE_HTTPONLY  = True    # JS cannot access session cookie
    SESSION_COOKIE_SAMESITE  = "Lax"  # CSRF protection
    PERMANENT_SESSION_LIFETIME = timedelta(
        seconds=int(os.environ.get("PERMANENT_SESSION_LIFETIME", 1800))
    )

    # ── CSRF Protection ───────────────────────────────────────────────────────
    WTF_CSRF_ENABLED     = True
    WTF_CSRF_TIME_LIMIT  = 3600      # CSRF token expires in 1 hour

    # ── Rate Limiting ─────────────────────────────────────────────────────────
    RATELIMIT_DEFAULT        = "200 per day;50 per hour"
    RATELIMIT_STORAGE_URL    = "memory://"
    LOGIN_MAX_ATTEMPTS       = int(os.environ.get("LOGIN_MAX_ATTEMPTS", 5))

    # ── 2FA ───────────────────────────────────────────────────────────────────
    TOTP_ISSUER = os.environ.get("TOTP_ISSUER", "SecureLoginApp")


class DevelopmentConfig(BaseConfig):
    """Development-specific configuration."""
    DEBUG                   = True
    SESSION_COOKIE_SECURE   = False   # Allow HTTP in development
    SQLALCHEMY_ECHO         = False   # Set True to log SQL queries


class ProductionConfig(BaseConfig):
    """Production-specific configuration — stricter security."""
    DEBUG                   = False
    SESSION_COOKIE_SECURE   = True    # HTTPS only
    SESSION_COOKIE_SAMESITE = "Strict"
    WTF_CSRF_SSL_STRICT     = True


config_map = {
    "development": DevelopmentConfig,
    "production":  ProductionConfig,
    "default":     DevelopmentConfig,
}


def get_config():
    env = os.environ.get("FLASK_ENV", "development")
    return config_map.get(env, DevelopmentConfig)
