"""
VSTD Security Operations Platform — Flask Web Frontend App
Clean, modular frontend connected to unified database & FastAPI backend services.
"""

import os
import time
from datetime import timedelta
from types import SimpleNamespace
import httpx

from flask import (
    Flask, render_template, jsonify, request, session, redirect, url_for, Response
)
from flask_cors import CORS
from flask_socketio import SocketIO, emit
from flask_login import (
    LoginManager, login_user as flask_login_user, logout_user as flask_logout,
    login_required, current_user
)

from backend.config import settings
from backend.database import SessionLocal
from backend.models import (
    User, Finding, Incident, Asset, AuditLog, UserRole,
    SecurityEvent, ThreatActor, ThreatIndicator,
)
from backend.auth import (
    hash_password, validate_password_strength,
    create_access_token, login_user_service,
)
from backend.threat_intel import ingest_all
from backend.utils import log_audit_event

# Base URL of the internal FastAPI backend. Overridable so the frontend can
# reach the backend by its Compose service name (e.g. http://backend:8000).
BACKEND_API_URL = os.getenv("BACKEND_API_URL", "http://127.0.0.1:8000").rstrip("/")

app = Flask(
    __name__,
    static_folder="static",
    static_url_path="/static",
    template_folder="templates",
)

# ── Session / cookie hardening ──
# The session cookie is opaque, HTTP-only, SameSite-scoped and (when TLS is
# enabled) marked Secure so it is never exposed to scripts or plain HTTP.
app.config["SECRET_KEY"] = settings.SECRET_KEY
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = settings.SESSION_COOKIE_SECURE
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(
    minutes=settings.JWT_ACCESS_TOKEN_EXPIRE_MINUTES
)
app.config["SESSION_REFRESH_EACH_REQUEST"] = True

CORS(app, origins=settings.CORS_ORIGINS)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

login_manager = LoginManager(app)
login_manager.login_view = "login"


def _is_https_request() -> bool:
    """True when the request reached us over TLS (directly or via a proxy)."""
    forwarded = request.headers.get("X-Forwarded-Proto", "")
    return request.is_secure or forwarded.split(",")[0].strip().lower() == "https"


@app.after_request
def _apply_security_headers(response):
    """Apply transport and content hardening to every frontend response."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")

    if settings.ENV == "production":
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )

    # Never let credentials or auth responses sit in a shared/browser cache.
    if request.endpoint in ("login", "register"):
        response.headers["Cache-Control"] = "no-store"

    return response


@app.before_request
def _enforce_https():
    """Redirect plaintext auth traffic to HTTPS when TLS enforcement is enabled."""
    if not settings.FORCE_HTTPS or _is_https_request():
        return None
    return redirect(request.url.replace("http://", "https://", 1), code=301)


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
        payload = request.get_json(silent=True) or request.form
        credentials = SimpleNamespace(
            email=(payload.get("email") or "").strip().lower(),
            password=payload.get("password") or "",
        )

        db = SessionLocal()
        try:
            # Centralised authentication service — salted hash verification,
            # account lockout throttling and last-login persistence.
            ok, message, result = login_user_service(
                credentials, request.remote_addr, db
            )
            if not ok:
                log_audit_event(
                    db, "LOGIN_FAILURE",
                    user_email=credentials.email,
                    source_ip=request.remote_addr,
                    success=False,
                )
                return jsonify({"success": False, "message": message}), 401

            user = result["user"]
            flask_login_user(user, remember=False)
            session["user_id"] = user.id

            log_audit_event(
                db, "LOGIN_SUCCESS",
                user_id=user.id, user_email=user.email,
                source_ip=request.remote_addr, success=True,
            )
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


# ── URL Security Scanner console ──
#
# These pages are thin shells; all data is fetched client-side from the
# FastAPI scanner API through the authenticated BFF proxy below.

@app.route("/security")
@login_required
def security_index():
    return redirect(url_for("security_dashboard"))


@app.route("/security/dashboard")
@login_required
def security_dashboard():
    return render_template("security/dashboard.html", user=current_user)


@app.route("/security/new-scan")
@login_required
def security_new_scan():
    return render_template("security/new_scan.html", user=current_user)


@app.route("/security/scans/<int:scan_id>/progress")
@login_required
def security_scan_progress(scan_id):
    return render_template("security/progress.html", user=current_user, scan_id=scan_id)


@app.route("/security/scans/<int:scan_id>")
@login_required
def security_scan_report(scan_id):
    return render_template("security/report.html", user=current_user, scan_id=scan_id)


@app.route("/security/urls")
@login_required
def security_urls():
    return render_template("security/urls.html", user=current_user)


@app.route("/security/history")
@login_required
def security_history():
    return render_template("security/history.html", user=current_user)


@app.route("/security/vulnerabilities")
@login_required
def security_vulnerabilities():
    return render_template("security/vulnerabilities.html", user=current_user)


@app.route("/security/tools")
@login_required
def security_tools():
    return render_template("security/tools.html", user=current_user)


@app.route("/security/reports")
@login_required
def security_reports():
    return render_template("security/reports.html", user=current_user)


@app.route("/security/profile")
@login_required
def security_profile():
    return render_template("security/profile.html", user=current_user)


@app.route("/security/admin")
@login_required
def security_admin():
    if current_user.role != UserRole.ADMIN:
        return redirect(url_for("security_dashboard"))
    db = SessionLocal()
    try:
        user_count = db.query(User).count()
    finally:
        db.close()
    return render_template("security/admin.html", user=current_user, user_count=user_count)


# ── Binary-safe download bridge (reports + CSV) ──
#
# The generic JSON proxy cannot carry binary bodies, so these routes stream the
# artifact from the backend while keeping the response a browser download.

_REPORT_MEDIA = {
    "json": "application/json",
    "html": "text/html",
    "pdf": "application/pdf",
}


def _bff_token() -> str:
    """Mint a short-lived token representing the signed-in Flask session user."""
    return create_access_token(
        {"user_id": current_user.id, "email": current_user.email, "role": current_user.role.value},
        expires_delta=timedelta(minutes=5),
    )


@app.route("/security/download/scan/<int:scan_id>/<fmt>")
@login_required
def security_download_report(scan_id, fmt):
    """Stream a generated PDF/JSON/HTML report as a file download."""
    fmt = fmt.lower()
    if fmt not in _REPORT_MEDIA:
        return jsonify({"detail": "Unsupported report format."}), 400
    url = f"{BACKEND_API_URL}/api/v1/url-scans/{scan_id}/report/{fmt}"
    try:
        with httpx.Client(timeout=60.0) as client:
            resp = client.get(url, headers={"Authorization": f"Bearer {_bff_token()}"})
    except Exception as exc:
        return jsonify({"detail": f"Report proxy error: {exc}"}), 502

    if resp.status_code != 200:
        return Response(resp.content, status=resp.status_code,
                        content_type=resp.headers.get("content-type", "application/json"))

    return Response(
        resp.content,
        status=200,
        content_type=_REPORT_MEDIA[fmt],
        headers={"Content-Disposition": f'attachment; filename="vstd_scan_{scan_id}.{fmt}"'},
    )


@app.route("/security/download/inventory.csv")
@login_required
def security_download_inventory_csv():
    """Stream the URL inventory CSV export as a file download."""
    url = f"{BACKEND_API_URL}/api/v1/url-inventory/export"
    try:
        with httpx.Client(timeout=60.0) as client:
            resp = client.get(url, headers={"Authorization": f"Bearer {_bff_token()}"})
    except Exception as exc:
        return jsonify({"detail": f"Export proxy error: {exc}"}), 502

    if resp.status_code != 200:
        return Response(resp.content, status=resp.status_code,
                        content_type=resp.headers.get("content-type", "application/json"))

    return Response(
        resp.content,
        status=200,
        content_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="vstd_url_inventory.csv"'},
    )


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
    
    backend_url = f"{BACKEND_API_URL}/api/v1/{path}"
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
        if resp.status_code == 204:
            return "", 204

        # Handle cases where backend response is not JSON
        try:
            resp_data = resp.json()
        except ValueError:
            resp_data = {"raw_response": resp.text}
            
        return jsonify(resp_data), resp.status_code
    except Exception as e:
        return jsonify({"success": False, "detail": f"Backend proxy connection error: {str(e)}"}), 502


# ── WebSockets ──

# Tracks the last row id broadcast, so only new rows are pushed.
_feed_cursor = {"event_id": 0, "incident_id": 0}


def _serialize_threat_event(ev: SecurityEvent, actor_map: dict, ioc_map: dict = None) -> dict:
    """Build a JSON-safe payload for a single security event."""
    raw = ev.raw_event or {}
    actor = actor_map.get((ev.destination_ip or "").lower())
    payload = {
        "id": ev.id,
        "event_type": ev.event_type,
        "severity": ev.severity,
        "description": ev.description,
        "destination_ip": ev.destination_ip,
        "mitre_technique_id": ev.mitre_technique_id,
        "timestamp": ev.timestamp.isoformat() if ev.timestamp else None,
        "attack_count": (raw.get("threat_actor") or {}).get("attack_count")
        or (actor.attack_count if actor else 0),
        "threat_level": (raw.get("threat_actor") or {}).get("threat_level")
        or (actor.threat_level if actor else "Low"),
        "is_known_attacker": (raw.get("threat_actor") or {}).get("is_known_attacker")
        if raw.get("threat_actor") is not None
        else bool(actor.is_known_attacker if actor else False),
    }

    ioc = (ioc_map or {}).get((ev.destination_ip or "").lower())
    if ioc:
        payload["ioc"] = {
            "indicator_value": ioc.indicator_value,
            "indicator_type": ioc.indicator_type,
            "verdict": ioc.verdict,
            "confidence": ioc.confidence,
            "provider": ioc.provider,
        }
    return payload


def broadcast_threat_feed():
    """Background task: stream new security events & incidents to all clients.

    This is what makes the SOC dashboard 'real-time' — instead of waiting for the
    next HTTP poll, connected browsers receive freshly learned detections
    instantly over a WebSocket channel.
    """
    while True:
        db = SessionLocal()
        try:
            events = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.id > _feed_cursor["event_id"])
                .order_by(SecurityEvent.id.asc())
                .limit(50)
                .all()
            )
            if events:
                ips = {(e.destination_ip or "").lower() for e in events if e.destination_ip}
                actor_map = {}
                ioc_map = {}
                if ips:
                    for actor in db.query(ThreatActor).filter(ThreatActor.identifier.in_(ips)).all():
                        actor_map[actor.identifier.lower()] = actor
                    for ind in db.query(ThreatIndicator).filter(ThreatIndicator.indicator_value.in_(ips)).all():
                        ioc_map[ind.indicator_value.lower()] = ind

                payload = [_serialize_threat_event(e, actor_map, ioc_map) for e in events]
                socketio.emit("threat_feed", {"events": payload})
                _feed_cursor["event_id"] = max(e.id for e in events)

            incidents = (
                db.query(Incident)
                .filter(Incident.id > _feed_cursor["incident_id"])
                .order_by(Incident.id.asc())
                .limit(20)
                .all()
            )
            if incidents:
                socketio.emit(
                    "incident_feed",
                    {
                        "incidents": [
                            {
                                "id": inc.id,
                                "title": inc.title,
                                "severity": inc.severity,
                                "status": inc.status,
                            }
                            for inc in incidents
                        ]
                    },
                )
                _feed_cursor["incident_id"] = max(i.id for i in incidents)
        except Exception as exc:  # keep the stream alive across transient DB errors
            print(f"[REALTIME] feed error: {exc}")
        finally:
            db.close()

        time.sleep(2)


def _init_feed_cursor():
    """Start the real-time feed from the current DB head so we only stream new rows."""
    db = SessionLocal()
    try:
        last_event = db.query(SecurityEvent).order_by(SecurityEvent.id.desc()).first()
        last_incident = db.query(Incident).order_by(Incident.id.desc()).first()
        _feed_cursor["event_id"] = last_event.id if last_event else 0
        _feed_cursor["incident_id"] = last_incident.id if last_incident else 0
    except Exception as exc:
        print(f"[REALTIME] cursor init skipped: {exc}")
    finally:
        db.close()


@socketio.on("connect")
def handle_connect():
    if current_user.is_authenticated:
        emit("connected", {"status": "connected", "user_id": current_user.id})


# ── External threat-intelligence poller ──

def run_threat_intel_cycle(db) -> dict:
    """Run one full ingestion cycle and broadcast the result.

    Fetches every enabled source, validates/false-positive filters the payload
    and stores accepted indicators through the shared IOC write path. Only the
    newly created indicators are pushed, so connected browsers reflect real
    threat activity in near real-time. Returns a summary dict.
    """
    outcome = ingest_all(db)
    summaries = [r.to_dict() for r in outcome["results"]]
    new_indicators = outcome["new_indicators"]

    # Batch the push so a large first sync never floods a single socket frame.
    for i in range(0, len(new_indicators), 100):
        batch = new_indicators[i : i + 100]
        socketio.emit(
            "threat_intel_feed",
            {
                "indicators": batch,
                "sources": summaries,
                "count": len(new_indicators),
            },
        )
    # Always emit a heartbeat so the source-health panel refreshes each cycle.
    if not new_indicators:
        socketio.emit("threat_intel_status", {"sources": summaries})

    return {"sources": summaries, "count": len(new_indicators)}


def poll_threat_intel_feed():
    """Background task: continuously pull verified external threat-intelligence."""
    if not settings.THREAT_FEED_ENABLED:
        print("[THREAT-FEED] disabled (THREAT_FEED_ENABLED=false)")
        return

    interval = max(30, int(settings.THREAT_FEED_INTERVAL_SECONDS))
    print(f"[THREAT-FEED] poller started — sources={settings.THREAT_FEED_SOURCES} interval={interval}s")

    if not settings.THREAT_FEED_SYNC_ON_START:
        time.sleep(interval)

    while True:
        db = SessionLocal()
        try:
            summary = run_threat_intel_cycle(db)
            errors = [s["source"] for s in summary["sources"] if s["status"] == "error"]
            accepted = sum(s["accepted"] for s in summary["sources"])
            print(
                f"[THREAT-FEED] cycle: {len(summary['sources'])} sources, "
                f"{accepted} accepted, {summary['count']} new"
                + (f", errors={errors}" if errors else "")
            )
        except Exception as exc:  # keep the poller alive across transient failures
            print(f"[THREAT-FEED] cycle error: {exc}")
        finally:
            db.close()

        time.sleep(interval)


if __name__ == "__main__":
    print("==========================================")
    print(f"  {settings.APP_NAME} Frontend")
    print("  Access at: http://localhost:5000")
    print("==========================================")
    _init_feed_cursor()
    socketio.start_background_task(broadcast_threat_feed)
    if settings.THREAT_FEED_ENABLED:
        socketio.start_background_task(poll_threat_intel_feed)
    socketio.run(app, host="0.0.0.0", port=5000, debug=settings.DEBUG, use_reloader=False, allow_unsafe_werkzeug=True)