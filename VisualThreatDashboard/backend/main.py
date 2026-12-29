"""
FastAPI Application Entry Point — VSTD Security Operations API v2.0
"""

import os
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.orm import Session

from .config import settings
from .database import engine, Base, get_db, SessionLocal
from .models import User, Tool, UserRole
from .schemas import UserRegister, UserLogin, TokenOut, UserOut, ToolOut, RefreshTokenRequest
from .auth import (
    register_user_service,
    login_user_service,
    get_current_user,
    create_access_token,
    hash_password,
    validate_password_strength,
)
from .security import SecurityHeadersMiddleware, check_rate_limit, rate_limiter

# Routers
from .routers.scans import router as scans_router
from .routers.api_keys import router as api_keys_router
from .routers.assets import router as assets_router
from .routers.findings import router as findings_router
from .routers.incidents import router as incidents_router
from .routers.events import router as events_router
from .routers.audit import router as audit_router
from .routers.threat_actors import router as threat_actors_router
from .routers.threat_intel import router as threat_intel_router
from .routers.url_scans import router as url_scans_router
from .routers.network_scans import router as network_scans_router
from .services import scan_orchestrator


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Ensure tables exist
    Base.metadata.create_all(bind=engine)

    # Seed default scanning tools and default admin if missing
    db = SessionLocal()
    try:
        if db.query(Tool).count() == 0:
            default_tools = [
                Tool(name="nmap", description="Port scanning & service detection"),
                Tool(name="zap", description="OWASP ZAP web vulnerability scanner"),
                Tool(name="virustotal", description="VirusTotal threat intelligence API"),
                Tool(name="custom", description="Custom Python threat analyzer"),
                Tool(name="dns", description="DNS security analyzer"),
                Tool(name="tls", description="TLS/SSL certificate & cipher analyzer"),
                Tool(name="port", description="TCP port banner scanner"),
                Tool(name="host", description="Host security & process inspector"),
            ]
            db.add_all(default_tools)
            db.commit()

        # Provision the initial administrator from environment-supplied
        # credentials. Credentials are NEVER hardcoded in source: either set
        # INITIAL_ADMIN_EMAIL / INITIAL_ADMIN_PASSWORD, or register the first
        # account through /register (which is granted the ADMIN role).
        if db.query(User).count() == 0:
            admin_email = settings.INITIAL_ADMIN_EMAIL
            admin_password = settings.INITIAL_ADMIN_PASSWORD

            if admin_email and admin_password:
                valid, msg = validate_password_strength(admin_password)
                if not valid:
                    print(
                        f"[SEED] INITIAL_ADMIN_PASSWORD rejected by password policy: {msg}"
                    )
                else:
                    admin = User(
                        email=admin_email.strip().lower(),
                        name="Security Administrator",
                        password_hash=hash_password(admin_password),
                        role=UserRole.ADMIN,
                    )
                    db.add(admin)
                    db.commit()
                    # Log only the identifier — never the password.
                    print(f"[SEED] Initial administrator provisioned: {admin_email}")
            else:
                print(
                    "[SEED] No user accounts exist. Register the first account at "
                    "/register (granted ADMIN), or set INITIAL_ADMIN_EMAIL and "
                    "INITIAL_ADMIN_PASSWORD to provision one non-interactively."
                )

    finally:
        db.close()

    # Resume any scans that were queued or interrupted by a previous process.
    resumed = scan_orchestrator.resume_pending_scans()
    if resumed:
        print(f"[SCAN] Resumed {resumed} pending URL scan(s).")

    # Start the authorized network-scan worker (inert unless explicitly enabled
    # with a configured target scope; always a no-op under testing).
    from .workers.network_scan_worker import network_scan_worker
    network_scan_worker.start()

    yield

    await network_scan_worker.stop()


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Enterprise Security Operations Center (SOC) & Visual Threat Detection API",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# ── Middleware ──

# Security Headers
app.add_middleware(SecurityHeadersMiddleware)

# Restricted CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_request_id_and_audit(request: Request, call_next):
    request_id = str(uuid.uuid4())
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response


# ── Global Exception Handler ──

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    req_id = getattr(request.state, "request_id", "unknown")
    msg = str(exc) if settings.DEBUG else "An internal server error occurred."
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "success": False,
            "error": {"code": "INTERNAL_SERVER_ERROR", "message": msg},
            "meta": {"request_id": req_id},
        },
    )


# ── Auth Endpoints (v1) ──

@app.post("/api/v1/auth/register", status_code=201)
def api_register(req: Request, data: UserRegister, db: Session = Depends(get_db)):
    check_rate_limit(req, "auth_reg", max_requests=5, window_seconds=60)
    success, message, user = register_user_service(data, db)
    if not success:
        raise HTTPException(status_code=400, detail=message)
    return {"success": True, "message": message, "user_id": user.id if user else None}


@app.post("/api/v1/auth/login", response_model=TokenOut)
def api_login(req: Request, data: UserLogin, db: Session = Depends(get_db)):
    check_rate_limit(req, "auth_login", max_requests=settings.RATE_LIMIT_LOGIN, window_seconds=60)
    client_ip = req.client.host if req.client else "unknown"
    success, message, token_data = login_user_service(data, client_ip, db)
    if not success:
        raise HTTPException(status_code=401, detail=message)
    return token_data


@app.get("/api/v1/auth/me", response_model=UserOut)
def api_me(current_user: User = Depends(get_current_user)):
    return current_user


# Legacy alias for backward compatibility
@app.post("/auth/register", include_in_schema=False)
def legacy_register(req: Request, data: UserRegister, db: Session = Depends(get_db)):
    return api_register(req, data, db)


@app.post("/auth/login", include_in_schema=False)
def legacy_login(req: Request, data: UserLogin, db: Session = Depends(get_db)):
    return api_login(req, data, db)


@app.get("/auth/me", include_in_schema=False)
def legacy_me(current_user: User = Depends(get_current_user)):
    return current_user


# ── Include Versioned API Routers ──

v1_prefix = "/api/v1"
app.include_router(scans_router, prefix=v1_prefix)
app.include_router(api_keys_router, prefix=v1_prefix)
app.include_router(assets_router, prefix=v1_prefix)
app.include_router(findings_router, prefix=v1_prefix)
app.include_router(incidents_router, prefix=v1_prefix)
app.include_router(events_router, prefix=v1_prefix)
app.include_router(audit_router, prefix=v1_prefix)
app.include_router(threat_actors_router, prefix=v1_prefix)
app.include_router(threat_intel_router, prefix=v1_prefix)
app.include_router(url_scans_router, prefix=v1_prefix)
app.include_router(network_scans_router, prefix=v1_prefix)

# Unversioned route compatibility aliases
app.include_router(scans_router, include_in_schema=False)
app.include_router(api_keys_router, include_in_schema=False)


# ── Tools Listing ──

@app.get("/api/v1/tools", response_model=list[ToolOut])
def list_tools(db: Session = Depends(get_db)):
    return db.query(Tool).filter(Tool.is_active == True).all()


@app.get("/tools", response_model=list[ToolOut], include_in_schema=False)
def legacy_tools(db: Session = Depends(get_db)):
    return list_tools(db)


# ── Health & Observability ──

@app.get("/health")
@app.get("/health/live")
def health_liveness():
    return {"status": "ok", "service": settings.APP_NAME, "version": settings.APP_VERSION}


@app.get("/health/ready")
def health_readiness(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
        db_status = "connected"
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Database connection failed: {str(e)}")

    return {
        "status": "ready",
        "database": db_status,
        "environment": settings.ENV,
    }
