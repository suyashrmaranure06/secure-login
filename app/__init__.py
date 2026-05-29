"""
app/__init__.py
---------------
Flask application factory.

Using the factory pattern:
- Allows multiple app instances (testing, production)
- Prevents circular imports
- Clean extension initialization
"""

from flask import Flask
from config.settings import get_config
from app.extensions  import db, login_manager, csrf, limiter


def create_app():
    """Creates and configures the Flask application."""

    app = Flask(__name__,
                template_folder="templates",
                static_folder="static")

    # Load configuration
    app.config.from_object(get_config())

    # ── Initialize extensions ─────────────────────────────────────────────────
    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    # ── User loader for Flask-Login ────────────────────────────────────────────
    from app.models.user import User

    @login_manager.user_loader
    def load_user(user_id: str):
        """Loads user from DB by ID stored in session."""
        return User.query.get(int(user_id))

    # ── Register blueprints ───────────────────────────────────────────────────
    from app.auth.routes      import auth_bp
    from app.routes.dashboard import dashboard_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)

    # ── Security headers middleware ────────────────────────────────────────────
    @app.after_request
    def set_security_headers(response):
        """
        Adds HTTP security headers to every response.
        These protect against XSS, clickjacking, MIME sniffing, etc.
        """
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"]         = "DENY"
        response.headers["X-XSS-Protection"]        = "1; mode=block"
        response.headers["Referrer-Policy"]          = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"]  = (
            "default-src 'self'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com "
            "https://cdn.jsdelivr.net; "
            "font-src 'self' https://fonts.gstatic.com; "
            "script-src 'self' 'unsafe-inline';"
        )
        return response

    # ── Create database tables ─────────────────────────────────────────────────
    with app.app_context():
        # Models must be imported before create_all() so SQLAlchemy
        # knows which tables to create.
        from app.models import User, AuditLog  # noqa: F401
        db.create_all()

    return app
