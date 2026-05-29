"""
app/extensions.py
-----------------
Flask extension instances.
Initialized here, registered in app factory (create_app).
This pattern prevents circular imports.
"""

from flask_sqlalchemy import SQLAlchemy
from flask_login      import LoginManager
from flask_wtf.csrf   import CSRFProtect
from flask_limiter    import Limiter
from flask_limiter.util import get_remote_address

# Database ORM
db = SQLAlchemy()

# Authentication manager
login_manager = LoginManager()
login_manager.login_view        = "auth.login"
login_manager.login_message     = "Please log in to access this page."
login_manager.login_message_category = "warning"
login_manager.session_protection = "strong"   # regenerate session on IP change

# CSRF protection
csrf = CSRFProtect()

# Rate limiter — uses client IP address as key.
# storage_uri is set via RATELIMIT_STORAGE_URL in config,
# or passed explicitly here. Using memory:// for dev.
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://",
)
