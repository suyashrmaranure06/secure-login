"""
app/models/__init__.py
----------------------
Import all models here so SQLAlchemy can discover them
when db.create_all() is called in the app factory.
Without this, tables may not be created and relationships break.
"""
from app.models.user import User, AuditLog  # noqa: F401
