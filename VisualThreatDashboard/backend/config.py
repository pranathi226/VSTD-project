"""
Application configuration — environment-based with startup validation.

Three profiles: development, testing, production.
Critical secrets are validated at startup; defaults are rejected in production.
"""

import os
import secrets
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

# Load .env from project root (VisualThreatDashboard/)
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(_PROJECT_ROOT / ".env")


class _Defaults:
    """Insecure defaults — only acceptable in development."""
    SECRET_KEY = "INSECURE-DEV-ONLY-CHANGE-ME"
    JWT_SECRET = "INSECURE-DEV-ONLY-JWT-SECRET"
    ENCRYPTION_KEY = "INSECURE-DEV-ONLY-ENCRYPTION-KEY"


def _is_insecure(value: str) -> bool:
    """Check whether a secret is still set to an insecure default."""
    insecure_prefixes = (
        "INSECURE-",
        "your-",
        "changeme",
        "enterprise-threat-detection-secret",
        "jwt-secret-key-vstd",
        "your-32-byte-encryption",
    )
    return any(value.lower().startswith(p.lower()) for p in insecure_prefixes)


class BaseConfig:
    """Base configuration shared by all environments."""

    # ── Paths ──
    PROJECT_ROOT: Path = _PROJECT_ROOT
    INSTANCE_DIR: Path = _PROJECT_ROOT / "instance"

    # ── Application ──
    APP_NAME: str = "VSTD — Visual Threat Detection"
    APP_VERSION: str = "2.0.0"
    DEBUG: bool = False
    TESTING: bool = False
    ENV: str = os.getenv("VSTD_ENV", "development")

    # ── Secrets ──
    SECRET_KEY: str = os.getenv("SECRET_KEY", _Defaults.SECRET_KEY)
    JWT_SECRET: str = os.getenv("JWT_SECRET", _Defaults.JWT_SECRET)
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = int(
        os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "30")
    )
    JWT_REFRESH_TOKEN_EXPIRE_DAYS: int = int(
        os.getenv("JWT_REFRESH_TOKEN_EXPIRE_DAYS", "7")
    )
    ENCRYPTION_KEY: str = os.getenv("ENCRYPTION_KEY", _Defaults.ENCRYPTION_KEY)

    # ── Database ──
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        f"sqlite:///{_PROJECT_ROOT / 'instance' / 'vstd.db'}",
    )

    # ── CORS ──
    CORS_ORIGINS: list[str] = [
        o.strip()
        for o in os.getenv(
            "CORS_ORIGINS",
            "http://localhost:5000,http://127.0.0.1:5000",
        ).split(",")
        if o.strip()
    ]

    # ── Session & Transport Security ──
    # Ensures the auth session cookie is only ever sent over HTTPS.
    SESSION_COOKIE_SECURE: bool = (
        os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
    )
    # Redirect any non-TLS request to HTTPS (honours X-Forwarded-Proto behind a proxy).
    FORCE_HTTPS: bool = os.getenv("FORCE_HTTPS", "false").lower() == "true"

    # ── Initial Administrator Bootstrap ──
    # Credentials are NEVER hardcoded: provision the first administrator from
    # these environment variables, or register the first account via /register.
    INITIAL_ADMIN_EMAIL: Optional[str] = os.getenv("INITIAL_ADMIN_EMAIL") or None
    INITIAL_ADMIN_PASSWORD: Optional[str] = os.getenv("INITIAL_ADMIN_PASSWORD") or None

    # ── Rate Limiting ──
    RATE_LIMIT_LOGIN: int = int(os.getenv("RATE_LIMIT_LOGIN", "5"))  # per minute
    RATE_LIMIT_API: int = int(os.getenv("RATE_LIMIT_API", "60"))  # per minute
    ACCOUNT_LOCKOUT_ATTEMPTS: int = int(os.getenv("ACCOUNT_LOCKOUT_ATTEMPTS", "5"))
    ACCOUNT_LOCKOUT_MINUTES: int = int(os.getenv("ACCOUNT_LOCKOUT_MINUTES", "15"))

    # ── Password Policy ──
    PASSWORD_MIN_LENGTH: int = 8
    PASSWORD_REQUIRE_UPPERCASE: bool = True
    PASSWORD_REQUIRE_LOWERCASE: bool = True
    PASSWORD_REQUIRE_DIGIT: bool = True
    PASSWORD_REQUIRE_SPECIAL: bool = True

    # ── Scanning ──
    MAX_CONCURRENT_SCANS: int = int(os.getenv("MAX_CONCURRENT_SCANS", "5"))
    SCAN_TIMEOUT_SECONDS: int = int(os.getenv("SCAN_TIMEOUT_SECONDS", "300"))
    REQUIRE_TARGET_AUTHORIZATION: bool = (
        os.getenv("REQUIRE_TARGET_AUTHORIZATION", "false").lower() == "true"
    )

    # ── External APIs ──
    VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    GOOGLE_SAFE_BROWSING_API_KEY: str = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
    URLHAUS_API_URL: str = os.getenv("URLHAUS_API_URL", "https://urlhaus-api.abuse.ch/v1")
    ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
    # Per-request timeout for reputation / threat-intelligence API calls.
    REPUTATION_API_TIMEOUT_SECONDS: float = float(
        os.getenv("REPUTATION_API_TIMEOUT_SECONDS", "15")
    )

    # ── URL Security Scanner ──
    # Directory (relative to project root unless absolute) holding large raw
    # tool outputs and generated reports. Only references are stored in the DB.
    ARTIFACT_DIR: str = os.getenv("ARTIFACT_DIR", "instance/artifacts")
    # Maximum number of scans executed concurrently by the worker pool.
    URL_SCAN_MAX_CONCURRENT: int = int(os.getenv("URL_SCAN_MAX_CONCURRENT", "4"))
    # Wall-clock timeout applied to individual external scanning tools.
    URL_SCAN_TOOL_TIMEOUT_SECONDS: int = int(
        os.getenv("URL_SCAN_TOOL_TIMEOUT_SECONDS", os.getenv("SCAN_TIMEOUT_SECONDS", "300"))
    )
    # Active (intrusive) scanning is disabled unless explicitly enabled AND the
    # request carries an authorization acknowledgement.
    ALLOW_ACTIVE_SCANNING: bool = (
        os.getenv("ALLOW_ACTIVE_SCANNING", "false").lower() == "true"
    )
    # Optional allowlist of domains permitted for ACTIVE scanning (empty = any
    # authorized host is allowed). Comma-separated, e.g. "example.com,test.org".
    ACTIVE_SCAN_ALLOWLIST: list[str] = [
        d.strip().lower()
        for d in os.getenv("ACTIVE_SCAN_ALLOWLIST", "").split(",")
        if d.strip()
    ]
    # Object-storage backend for artifacts: "local" (default) or "s3".
    STORAGE_BACKEND: str = os.getenv("STORAGE_BACKEND", "local")
    # Retention for auto-generated reports/tool artifacts, in days (0 = keep).
    RETENTION_REPORTS_DAYS: int = int(os.getenv("RETENTION_REPORTS_DAYS", "0"))

    # ── AI-Assisted Risk Assessment (Google Gemini) ──
    # When a key is configured, detected findings are enriched with an
    # AI-generated prioritisation, rationale and remediation narrative. If the
    # key is missing or the API is unreachable the platform degrades gracefully
    # to a deterministic heuristic assessment — AI output is never fabricated.
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "")
    GEMINI_API_URL: str = os.getenv(
        "GEMINI_API_URL", "https://generativelanguage.googleapis.com/v1beta"
    )
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-flash-lite-latest")
    AI_ASSESSMENT_ENABLED: bool = (
        os.getenv("AI_ASSESSMENT_ENABLED", "true").lower() == "true"
    )
    AI_ASSESSMENT_TIMEOUT_SECONDS: float = float(
        os.getenv("AI_ASSESSMENT_TIMEOUT_SECONDS", "30")
    )
    # Maximum number of findings submitted to the model in a single assessment.
    AI_ASSESSMENT_MAX_FINDINGS: int = int(
        os.getenv("AI_ASSESSMENT_MAX_FINDINGS", "40")
    )

    # ── Authorized Network Scanning ──
    # Active network scanning is OFF by default and may only ever probe targets
    # an operator has explicitly authorized via NETWORK_SCAN_TARGET_ALLOWLIST.
    # The host's ambient/connected network is never discovered or swept on its
    # own, and every manual scan requires an explicit authorization
    # acknowledgement (see the /network-scans/run API).
    NETWORK_SCAN_ENABLED: bool = (
        os.getenv("NETWORK_SCAN_ENABLED", "false").lower() == "true"
    )
    # Authoritative scan scope: comma-separated PRIVATE CIDRs/hosts the operator
    # has confirmed they are authorized to test, e.g. "10.0.0.0/24,192.168.1.10".
    # Empty (the default) means nothing is scannable. Non-private or invalid
    # entries are rejected when the scope is resolved.
    NETWORK_SCAN_TARGET_ALLOWLIST: list[str] = [
        c.strip()
        for c in os.getenv("NETWORK_SCAN_TARGET_ALLOWLIST", "").split(",")
        if c.strip()
    ]
    # Seconds between authorized scan cycles (only runs when explicitly enabled
    # AND a target allowlist is configured).
    NETWORK_SCAN_INTERVAL_SECONDS: int = int(
        os.getenv("NETWORK_SCAN_INTERVAL_SECONDS", "900")
    )
    # Run one scan cycle at startup (only when explicitly enabled AND a target
    # allowlist is configured). Defaults off so nothing scans unattended.
    NETWORK_SCAN_SYNC_ON_START: bool = (
        os.getenv("NETWORK_SCAN_SYNC_ON_START", "false").lower() == "true"
    )
    # Upper bound on hosts probed per cycle, to keep a cycle bounded in time.
    NETWORK_SCAN_MAX_HOSTS: int = int(os.getenv("NETWORK_SCAN_MAX_HOSTS", "256"))
    # Per-host TCP connect timeout (seconds) used by the discovery sweep.
    NETWORK_SCAN_DISCOVERY_TIMEOUT_SECONDS: float = float(
        os.getenv("NETWORK_SCAN_DISCOVERY_TIMEOUT_SECONDS", "0.6")
    )
    # Per-port banner/connect timeout (seconds) used by the service probe.
    NETWORK_SCAN_PORT_TIMEOUT_SECONDS: float = float(
        os.getenv("NETWORK_SCAN_PORT_TIMEOUT_SECONDS", "1.5")
    )
    # Comma-separated TCP ports probed on every authorized host.
    NETWORK_SCAN_PORTS: list[int] = [
        int(p.strip())
        for p in os.getenv(
            "NETWORK_SCAN_PORTS",
            "21,22,23,25,53,80,110,135,139,143,443,445,1433,1521,3306,3389,"
            "5432,5900,6379,8080,8443,9200,27017",
        ).split(",")
        if p.strip().isdigit()
    ]

    # ── Live Threat Intelligence Feed ──
    # Continuously pulls verified public threat-intelligence sources.
    THREAT_FEED_ENABLED: bool = (
        os.getenv("THREAT_FEED_ENABLED", "true").lower() == "true"
    )
    # Seconds between full polling cycles of every enabled source.
    THREAT_FEED_INTERVAL_SECONDS: int = int(
        os.getenv("THREAT_FEED_INTERVAL_SECONDS", "300")
    )
    # Per-request timeout, in seconds, for every upstream feed fetch.
    THREAT_FEED_TIMEOUT_SECONDS: float = float(
        os.getenv("THREAT_FEED_TIMEOUT_SECONDS", "20")
    )
    # Comma-separated source names to enable (default: all verified sources).
    THREAT_FEED_SOURCES: list[str] = [
        s.strip()
        for s in os.getenv(
            "THREAT_FEED_SOURCES",
            "cisa-kev,feodo,ipsum,openphish",
        ).split(",")
        if s.strip()
    ]
    # Drop indicators whose computed confidence is below this floor.
    THREAT_FEED_MIN_CONFIDENCE: float = float(
        os.getenv("THREAT_FEED_MIN_CONFIDENCE", "0.40")
    )
    # Aggregated feeds (e.g. IPsum): minimum number of contributing blocklists
    # before an indicator is trusted — the primary false-positive filter.
    THREAT_FEED_MIN_SOURCES: int = int(os.getenv("THREAT_FEED_MIN_SOURCES", "2"))
    # Comma-separated indicator values explicitly trusted and never ingested.
    THREAT_FEED_ALLOWLIST: list[str] = [
        a.strip().lower()
        for a in os.getenv("THREAT_FEED_ALLOWLIST", "").split(",")
        if a.strip()
    ]
    # Perform one full sync immediately at startup so the feed is never empty.
    THREAT_FEED_SYNC_ON_START: bool = (
        os.getenv("THREAT_FEED_SYNC_ON_START", "true").lower() == "true"
    )

    # ── Logging ──
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    LOG_FORMAT: str = "structured"  # "structured" or "plain"

    # ── Data Retention (days, 0 = keep forever) ──
    RETENTION_SCAN_RESULTS_DAYS: int = int(
        os.getenv("RETENTION_SCAN_RESULTS_DAYS", "0")
    )
    RETENTION_AUDIT_LOGS_DAYS: int = int(
        os.getenv("RETENTION_AUDIT_LOGS_DAYS", "0")
    )
    RETENTION_SECURITY_EVENTS_DAYS: int = int(
        os.getenv("RETENTION_SECURITY_EVENTS_DAYS", "0")
    )

    def validate(self) -> list[str]:
        """Return a list of validation warnings/errors."""
        issues: list[str] = []

        if self.ENV == "production":
            if _is_insecure(self.SECRET_KEY):
                issues.append(
                    "CRITICAL: SECRET_KEY is set to an insecure default. "
                    "Set a strong random value via the SECRET_KEY env var."
                )
            if _is_insecure(self.JWT_SECRET):
                issues.append(
                    "CRITICAL: JWT_SECRET is set to an insecure default. "
                    "Set a strong random value via the JWT_SECRET env var."
                )
            if _is_insecure(self.ENCRYPTION_KEY):
                issues.append(
                    "CRITICAL: ENCRYPTION_KEY is set to an insecure default. "
                    "Set a strong random value via the ENCRYPTION_KEY env var."
                )
            if self.DEBUG:
                issues.append(
                    "WARNING: DEBUG=True in production. This is insecure."
                )
            if "*" in self.CORS_ORIGINS:
                issues.append(
                    "WARNING: CORS allows all origins ('*') in production."
                )

        return issues


class DevelopmentConfig(BaseConfig):
    """Development configuration — relaxed security for local dev."""
    DEBUG: bool = True
    ENV: str = "development"
    LOG_LEVEL: str = "DEBUG"


class TestingConfig(BaseConfig):
    """Testing configuration — isolated test database."""
    TESTING: bool = True
    ENV: str = "testing"
    DATABASE_URL: str = "sqlite:///:memory:"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 5
    RATE_LIMIT_LOGIN: int = 100
    RATE_LIMIT_API: int = 1000
    SESSION_COOKIE_SECURE: bool = False
    FORCE_HTTPS: bool = False


class ProductionConfig(BaseConfig):
    """Production configuration — strict security."""
    ENV: str = "production"
    DEBUG: bool = False
    LOG_LEVEL: str = "WARNING"
    SESSION_COOKIE_SECURE: bool = True
    FORCE_HTTPS: bool = True


# ── Config factory ──

_CONFIGS = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config() -> BaseConfig:
    """Return the configuration for the current environment."""
    env = os.getenv("VSTD_ENV", "development").lower()
    config_cls = _CONFIGS.get(env, DevelopmentConfig)
    config = config_cls()

    # Validate and report issues
    issues = config.validate()
    if issues:
        for issue in issues:
            if issue.startswith("CRITICAL") and env == "production":
                raise RuntimeError(
                    f"Startup blocked — insecure configuration:\n"
                    + "\n".join(i for i in issues if i.startswith("CRITICAL"))
                )
            # Non-critical issues are printed as warnings
            import sys
            print(f"[CONFIG] {issue}", file=sys.stderr)

    return config


# Singleton — import this everywhere
settings = get_config()
