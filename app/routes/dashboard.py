"""
app/routes/dashboard.py
------------------------
Dashboard blueprint — protected routes requiring authentication.
"""

from flask       import Blueprint, render_template, redirect, url_for
from flask_login import login_required, current_user
from app.models.user import AuditLog

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
@dashboard_bp.route("/dashboard")
@login_required
def index():
    """
    Main dashboard — only accessible to authenticated users.
    @login_required redirects to login page if not authenticated.
    """
    # Fetch last 10 audit events for this user
    recent_logs = (AuditLog.query
                   .filter_by(user_id=current_user.id)
                   .order_by(AuditLog.timestamp.desc())
                   .limit(10)
                   .all())

    return render_template("dashboard/index.html",
                            user=current_user,
                            logs=recent_logs)
