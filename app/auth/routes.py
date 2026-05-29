"""
app/auth/routes.py
------------------
Authentication blueprint — handles all auth routes.

Routes:
    GET/POST /auth/register  — new account creation
    GET/POST /auth/login     — login with brute force protection
    GET/POST /auth/2fa       — TOTP verification
    GET      /auth/logout    — session termination
    GET/POST /auth/setup-2fa — enable 2FA for account
    GET/POST /auth/reset-password — password reset flow
"""

import io
import base64
import qrcode
from datetime import datetime
from flask       import (Blueprint, render_template, redirect, url_for,
                          flash, request, session, current_app)
from flask_login import login_user, logout_user, login_required, current_user
from app.extensions     import db, limiter
from app.models.user    import User
from app.auth.forms     import (RegistrationForm, LoginForm,
                                 TwoFactorForm, PasswordResetForm,
                                 PasswordResetRequestForm)
from app.utils.security import log_event, get_client_ip, is_safe_url

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")


# ════════════════════════════════════════════════════════════════════════════
#  REGISTRATION
# ════════════════════════════════════════════════════════════════════════════

@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    form = RegistrationForm()

    if form.validate_on_submit():
        # Check for duplicate username or email
        existing = User.query.filter(
            (User.username == form.username.data) |
            (User.email    == form.email.data.lower())
        ).first()

        if existing:
            # Generic message — don't reveal which field exists
            flash("An account with that username or email already exists.", "danger")
            return render_template("auth/register.html", form=form)

        # Create user with hashed password
        user = User(
            username = form.username.data,
            email    = form.email.data.lower(),
        )
        user.set_password(form.password.data)

        db.session.add(user)
        db.session.commit()

        log_event(user.id, "register", f"New account created from {get_client_ip()}")
        flash("Account created successfully! Please log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form=form)


# ════════════════════════════════════════════════════════════════════════════
#  LOGIN  (with rate limiting + brute force protection)
# ════════════════════════════════════════════════════════════════════════════

@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")   # max 10 login attempts per minute per IP
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    form = LoginForm()

    if form.validate_on_submit():
        identifier = form.username.data.strip()

        # Support login by username OR email
        user = User.query.filter(
            (User.username == identifier) |
            (User.email    == identifier.lower())
        ).first()

        # ── Account locked check ─────────────────────────────────────────────
        if user and user.is_locked():
            flash("Account temporarily locked due to too many failed attempts. "
                  "Try again in 15 minutes.", "danger")
            log_event(user.id, "login_blocked", "Account locked")
            return render_template("auth/login.html", form=form)

        # ── Password verification ─────────────────────────────────────────────
        if user and user.check_password(form.password.data):

            # ── 2FA check ─────────────────────────────────────────────────────
            if user.two_fa_enabled:
                # Store user ID in session temporarily for 2FA step
                session["2fa_user_id"]    = user.id
                session["2fa_remember"]   = form.remember_me.data
                return redirect(url_for("auth.two_factor"))

            # ── Successful login ──────────────────────────────────────────────
            user.reset_failed_attempts()
            user.last_login_at = datetime.utcnow()
            user.last_login_ip = get_client_ip()
            db.session.commit()

            login_user(user, remember=form.remember_me.data)
            log_event(user.id, "login_success")

            # Safe redirect
            next_page = request.args.get("next")
            if next_page and is_safe_url(next_page):
                return redirect(next_page)
            return redirect(url_for("dashboard.index"))

        else:
            # ── Failed login ──────────────────────────────────────────────────
            if user:
                user.increment_failed_attempts(
                    current_app.config["LOGIN_MAX_ATTEMPTS"]
                )
                db.session.commit()
                log_event(user.id, "login_failure",
                          f"Failed attempt #{user.failed_login_attempts}")

            # Generic error message — don't reveal if user exists
            flash("Invalid username or password.", "danger")

    return render_template("auth/login.html", form=form)


# ════════════════════════════════════════════════════════════════════════════
#  TWO-FACTOR AUTHENTICATION
# ════════════════════════════════════════════════════════════════════════════

@auth_bp.route("/2fa", methods=["GET", "POST"])
def two_factor():
    user_id = session.get("2fa_user_id")
    if not user_id:
        return redirect(url_for("auth.login"))

    user = User.query.get(user_id)
    if not user:
        return redirect(url_for("auth.login"))

    form = TwoFactorForm()

    if form.validate_on_submit():
        if user.verify_totp(form.token.data):
            # Clear 2FA session data
            remember = session.pop("2fa_remember", False)
            session.pop("2fa_user_id", None)

            user.reset_failed_attempts()
            user.last_login_at = datetime.utcnow()
            user.last_login_ip = get_client_ip()
            db.session.commit()

            login_user(user, remember=remember)
            log_event(user.id, "login_2fa_success")
            flash("Logged in successfully.", "success")
            return redirect(url_for("dashboard.index"))
        else:
            log_event(user.id, "login_2fa_failure", "Invalid TOTP token")
            flash("Invalid authentication code. Please try again.", "danger")

    return render_template("auth/two_factor.html", form=form)


# ════════════════════════════════════════════════════════════════════════════
#  SETUP 2FA
# ════════════════════════════════════════════════════════════════════════════

@auth_bp.route("/setup-2fa", methods=["GET", "POST"])
@login_required
def setup_2fa():
    user = current_user

    if request.method == "GET":
        # Generate a new TOTP secret
        secret = user.generate_totp_secret()
        db.session.commit()

        # Generate QR code as base64 image
        uri    = user.get_totp_uri(current_app.config["TOTP_ISSUER"])
        qr_img = qrcode.make(uri)
        buffer = io.BytesIO()
        qr_img.save(buffer, format="PNG")
        qr_b64 = base64.b64encode(buffer.getvalue()).decode("utf-8")

        return render_template("auth/setup_2fa.html",
                                qr_code=qr_b64, secret=secret)

    # POST — verify TOTP token before enabling
    token = request.form.get("token", "").strip()
    if user.verify_totp(token):
        user.two_fa_enabled = True
        db.session.commit()
        log_event(user.id, "2fa_enabled")
        flash("Two-factor authentication enabled successfully!", "success")
        return redirect(url_for("dashboard.index"))
    else:
        flash("Invalid code. Please scan the QR code again and retry.", "danger")
        return redirect(url_for("auth.setup_2fa"))


# ════════════════════════════════════════════════════════════════════════════
#  DISABLE 2FA
# ════════════════════════════════════════════════════════════════════════════

@auth_bp.route("/disable-2fa", methods=["POST"])
@login_required
def disable_2fa():
    current_user.two_fa_enabled = False
    current_user.totp_secret    = None
    db.session.commit()
    log_event(current_user.id, "2fa_disabled")
    flash("Two-factor authentication has been disabled.", "warning")
    return redirect(url_for("dashboard.index"))


# ════════════════════════════════════════════════════════════════════════════
#  LOGOUT
# ════════════════════════════════════════════════════════════════════════════

@auth_bp.route("/logout")
@login_required
def logout():
    log_event(current_user.id, "logout")
    logout_user()
    session.clear()    # destroy entire session
    flash("You have been logged out securely.", "info")
    return redirect(url_for("auth.login"))


# ════════════════════════════════════════════════════════════════════════════
#  PASSWORD RESET
# ════════════════════════════════════════════════════════════════════════════

@auth_bp.route("/reset-password", methods=["GET", "POST"])
def reset_password_request():
    """Step 1: Request reset link by email."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    form = PasswordResetRequestForm()

    if form.validate_on_submit():
        user = User.query.filter_by(
            email=form.email.data.lower()
        ).first()

        if user:
            token = user.generate_reset_token()
            db.session.commit()
            # In production: send email with reset link
            # For demo: show token in flash message
            reset_url = url_for("auth.reset_password_confirm",
                                 token=token, _external=True)
            flash(f"[DEMO] Reset link: {reset_url}", "info")
            log_event(user.id, "password_reset_request")
        else:
            # Don't reveal if email exists
            flash("If that email is registered, a reset link has been sent.", "info")

    return render_template("auth/reset_request.html", form=form)


@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password_confirm(token):
    """Step 2: Set new password via token."""
    if current_user.is_authenticated:
        return redirect(url_for("dashboard.index"))

    user = User.query.filter_by(reset_token=token).first()

    if not user or not user.verify_reset_token(token):
        flash("Invalid or expired reset link.", "danger")
        return redirect(url_for("auth.reset_password_request"))

    form = PasswordResetForm()

    if form.validate_on_submit():
        user.set_password(form.password.data)
        user.reset_token         = None
        user.reset_token_expires = None
        db.session.commit()
        log_event(user.id, "password_reset_success")
        flash("Password reset successfully. Please log in.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/reset_confirm.html", form=form)
