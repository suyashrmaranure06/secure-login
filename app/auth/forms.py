"""
app/auth/forms.py
-----------------
WTForms form classes for registration and login.

WHY WTFORMS?
    - Automatic CSRF token injection and validation
    - Server-side input validation
    - Prevents raw form data from reaching the database
"""

import re
from flask_wtf   import FlaskForm
from wtforms     import StringField, PasswordField, BooleanField, SubmitField
from wtforms.validators import (
    DataRequired, Email, Length, EqualTo, ValidationError, Regexp
)


class RegistrationForm(FlaskForm):
    """Registration form with strong validation."""

    username = StringField("Username", validators=[
        DataRequired(),
        Length(min=3, max=64, message="Username must be 3-64 characters."),
        Regexp(r"^[A-Za-z0-9_.-]+$",
               message="Username may only contain letters, numbers, _, ., -"),
    ])

    email = StringField("Email", validators=[
        DataRequired(),
        Email(message="Enter a valid email address."),
        Length(max=120),
    ])

    password = PasswordField("Password", validators=[
        DataRequired(),
        Length(min=8, message="Password must be at least 8 characters."),
    ])

    confirm_password = PasswordField("Confirm Password", validators=[
        DataRequired(),
        EqualTo("password", message="Passwords must match."),
    ])

    submit = SubmitField("Create Account")

    def validate_password(self, field):
        """
        Custom password validator — enforces complexity rules.
        Must contain: uppercase, lowercase, digit, special character.
        """
        pw = field.data
        errors = []
        if not re.search(r"[A-Z]", pw):
            errors.append("one uppercase letter")
        if not re.search(r"[a-z]", pw):
            errors.append("one lowercase letter")
        if not re.search(r"\d", pw):
            errors.append("one number")
        if not re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]", pw):
            errors.append("one special character")
        if errors:
            raise ValidationError(
                f"Password must contain: {', '.join(errors)}."
            )


class LoginForm(FlaskForm):
    """Login form."""

    username = StringField("Username or Email", validators=[
        DataRequired(),
        Length(max=120),
    ])

    password = PasswordField("Password", validators=[
        DataRequired(),
    ])

    remember_me = BooleanField("Remember Me")
    submit      = SubmitField("Sign In")


class TwoFactorForm(FlaskForm):
    """2FA TOTP token verification form."""

    token = StringField("Authentication Code", validators=[
        DataRequired(),
        Length(min=6, max=6, message="Code must be exactly 6 digits."),
        Regexp(r"^\d{6}$", message="Code must be 6 digits only."),
    ])

    submit = SubmitField("Verify")


class PasswordResetRequestForm(FlaskForm):
    """Request password reset by email."""

    email = StringField("Email", validators=[
        DataRequired(),
        Email(),
        Length(max=120),
    ])

    submit = SubmitField("Send Reset Link")


class PasswordResetForm(FlaskForm):
    """Set new password via reset token."""

    password = PasswordField("New Password", validators=[
        DataRequired(),
        Length(min=8),
    ])

    confirm_password = PasswordField("Confirm New Password", validators=[
        DataRequired(),
        EqualTo("password", message="Passwords must match."),
    ])

    submit = SubmitField("Reset Password")

    def validate_password(self, field):
        pw = field.data
        errors = []
        if not re.search(r"[A-Z]", pw): errors.append("one uppercase letter")
        if not re.search(r"[a-z]", pw): errors.append("one lowercase letter")
        if not re.search(r"\d",    pw): errors.append("one number")
        if not re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]", pw):
            errors.append("one special character")
        if errors:
            raise ValidationError(f"Password must contain: {', '.join(errors)}.")
