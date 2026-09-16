"""
VSTD Security Operations Platform — Flask Web Frontend App
Clean, modular frontend connected to unified database & FastAPI backend services.
"""

import os
from datetime import datetime, timezone, timedelta
import httpx

from flask import (
    Flask, render_template, jsonify, request, session, redirect, url_for
)
from flask_cors import CORS
from flask_socketio import SocketIO, emit
from flask_login import (
    LoginManager, login_user as flask_login_user, logout_user as flask_logout,
    login_required, current_user
)

from backend.config import settings
from backend.database import SessionLocal
from backend.models import User, Finding, Incident, Asset, AuditLog, UserRole
from backend.auth import verify_password, hash_password, validate_password_strength, create_access_token
from backend.utils import log_audit_event

app = Flask(
    __name__,
    static_folder="static",
    static_url_path="/static",
    template_folder="templates",
)

app.config["SECRET_KEY"] = settings.SECRET_KEY
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

CORS(app, origins=settings.CORS_ORIGINS)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

login_manager = LoginManager(app)
login_manager.login_view = "login"


@login_manager.user_loader
def load_user(user_id: str):
    db = SessionLocal()
    try:
        return db.query(User).filter(User.id == int(user_id)).first()
    finally:
        db.close()


# ── Auth Routes ──

@app.route("/")
def index():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        data = request.get_json() or request.form
        email = data.get("email", "").strip().lower()
        password = data.get("password", "")

        db = SessionLocal()
        try:
            user = db.query(User).filter(User.email == email).first()
            if not user or not verify_password(password, user.password_hash):
                log_audit_event(db, "LOGIN_FAILURE", user_email=email, source_ip=request.remote_addr, success=False)
                return jsonify({"success": False, "message": "Invalid email or password"})

            if not user.is_active:
                return jsonify({"success": False, "message": "Account is deactivated"})

            user.last_login = datetime.now(timezone.utc)
            user.last_login_ip = request.remote_addr
            db.commit()

            flask_login_user(user, remember=False)
            session["user_id"] = user.id

            log_audit_event(db, "LOGIN_SUCCESS", user_id=user.id, user_email=user.email, source_ip=request.remote_addr, success=True)
            return jsonify({"success": True, "message": "Login successful", "redirect": "/dashboard"})
        finally:
            db.close()

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        data = request.get_json() or request.form
        email = data.get("email", "").strip().lower()
        name = data.get("name", "").strip()
        password = data.get("password", "")
        confirm_password = data.get("confirm_password", "")

        if password != confirm_password:
            return jsonify({"success": False, "message": "Passwords do not match"})

        valid, msg = validate_password_strength(password)
        if not valid:
            return jsonify({"success": False, "message": msg})

        db = SessionLocal()
        try:
            if db.query(User).filter(User.email == email).first():
                return jsonify({"success": False, "message": "Email already registered"})

            user_count = db.query(User).count()
            initial_role = UserRole.ADMIN if user_count == 0 else UserRole.ANALYST

            user = User(
                email=email,
                name=name,
                password_hash=hash_password(password),
                role=initial_role,
            )
            db.add(user)
            db.commit()

            log_audit_event(db, "USER_REGISTER", user_id=user.id, user_email=user.email, source_ip=request.remote_addr)
            return jsonify({"success": True, "message": "Registration successful", "redirect": "/login"})
        finally:
            db.close()

    return render_template("register.html")


@app.route("/logout")
@login_required
def logout():
    db = SessionLocal()
    try:
        log_audit_event(db, "LOGOUT", user_id=current_user.id, user_email=current_user.email, source_ip=request.remote_addr)
    finally:
        db.close()
    flask_logout()
    session.clear()
    return redirect(url_for("login"))


# ── Dashboard & SOC Views ──

@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=current_user)


@app.route("/assets")
@login_required
def assets():
    return render_template("assets.html", user=current_user)


@app.route("/scan-tools")
@login_required
def scan_tools():
    return render_template("scan_tools.html", user=current_user)


@app.route("/vulnerabilities")
@login_required
def vulnerabilities():
    return render_template("vulnerabilities.html", user=current_user)


@app.route("/incidents")
@login_required
def incidents():
    return render_template("incidents.html", user=current_user)


@app.route("/global-threats")
@login_required
def global_threats():
    return render_template("global_threats.html", user=current_user)


@app.route("/audit")
@login_required
def audit():
    return render_template("audit.html", user=current_user)


@app.route("/settings")
@login_required
def settings_page():
    return render_template("settings.html", user=current_user)


# Fallback alias routes
@app.route("/traffic-analysis")
@app.route("/alerts-center")
@app.route("/threat-hunting")
@app.route("/reports")
@login_required
def placeholder_modules():
    return render_template("dashboard.html", user=current_user)


# ── BFF API Proxy ──
@app.route("/api/v1/<path:path>", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
@login_required
def api_proxy(path):
    token_data = {
        "user_id": current_user.id,
        "email": current_user.email,
        "role": current_user.role.value
    }
    # Create short-lived token for internal API communication (5 mins)
    access_token = create_access_token(token_data, expires_delta=timedelta(minutes=5))
    
    backend_url = f"http://127.0.0.1:8000/api/v1/{path}"
    headers = {
        "Authorization": f"Bearer {access_token}",
        "Content-Type": request.headers.get("Content-Type", "application/json")
    }
    
    params = request.args
    data = request.get_data()
    
    try:
        with httpx.Client(timeout=30.0) as client:
            resp = client.request(
                method=request.method,
                url=backend_url,
                headers=headers,
                params=params,
                content=data
            )
        # Handle cases where backend response is not JSON
        try:
            resp_data = resp.json()
        except ValueError:
            resp_data = {"raw_response": resp.text}
            
        return jsonify(resp_data), resp.status_code
    except Exception as e:
        return jsonify({"success": False, "detail": f"Backend proxy connection error: {str(e)}"}), 502


# ── WebSockets ──

@socketio.on("connect")
def handle_connect():
    if current_user.is_authenticated:
        emit("connected", {"status": "connected", "user_id": current_user.id})


if __name__ == "__main__":
    print("==========================================")
    print(f"  {settings.APP_NAME} Frontend")
    print("  Access at: http://localhost:5000")
    print("==========================================")
    socketio.run(app, host="0.0.0.0", port=5000, debug=settings.DEBUG, use_reloader=False, allow_unsafe_werkzeug=True)