# ─────────────────────────────────────────────────────────────────────────────
# Production Multi-Stage Dockerfile for the VSTD SOC Platform
# (includes the Advanced Multi-Tool URL Security Scanner)
#
# Image layers:
#   builder ── compiles Python wheels
#   runtime ── Python app + scanning engines (nmap, nikto, whatweb, testssl.sh,
#              sslyze, wapiti, dnsrecon, nuclei, subfinder, httpx)
#
# Tools that cannot be bundled cheaply (OWASP ZAP) are optional: if the binary
# is not present the scan reports the tool as "unavailable" instead of faking
# results. See docs/URL_SCANNER.md for installing ZAP separately.
# ─────────────────────────────────────────────────────────────────────────────
FROM python:3.11-slim AS builder

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    python3-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
# Build wheels for the app's Python dependencies (incl. sslyze / wapiti3 below).
RUN pip install --upgrade pip wheel && \
    pip wheel --wheel-dir /wheels -r requirements.txt && \
    pip wheel --wheel-dir /wheels sslyze wapiti3


# ─────────────────────────────────────────────────────────────────────────────
FROM python:3.11-slim AS runtime

WORKDIR /app

# Pinned versions for the downloaded reconnaissance/vulnerability tools.
ARG NUCLEI_VERSION=v3.3.7
ARG SUBFINDER_VERSION=v2.6.6
ARG HTTPX_VERSION=v1.6.9

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    ARTIFACT_DIR=/app/instance/artifacts

# ── OS packages + distro-packaged scanner tools ──
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    nikto \
    whatweb \
    dnsrecon \
    testssl.sh \
    ca-certificates \
    curl \
    openssl \
    perl \
    libxml2 \
    && rm -rf /var/lib/apt/lists/*

# ── Python scanner engines (sslyze, wapiti) + application deps from wheels ──
COPY --from=builder /wheels /wheels
RUN pip install --no-index --find-links=/wheels -r requirements.txt && \
    pip install --no-index --find-links=/wheels sslyze wapiti3

# ── ProjectDiscovery Go tools (nuclei, subfinder, httpx) ──
# NOTE: only ProjectDiscovery's httpx qualifies as a scan engine (the scanner
# rejects the unrelated Python "httpx" CLI by identity check).
RUN set -eux; \
    arch="$(dpkg --print-architecture)"; \
    case "$arch" in \
      amd64) pd_arch="linux_amd64" ;; \
      arm64) pd_arch="linux_arm64" ;; \
      *) pd_arch="linux_amd64" ;; \
    esac; \
    for tool in nuclei subfinder httpx; do \
      case "$tool" in \
        nuclei) ver="${NUCLEI_VERSION}" ;; \
        subfinder) ver="${SUBFINDER_VERSION}" ;; \
        httpx) ver="${HTTPX_VERSION}" ;; \
      esac; \
      url="https://github.com/projectdiscovery/${tool}/releases/download/${ver}/${tool}_${ver#v}_${pd_arch}.zip"; \
      curl -fsSL "$url" -o "/tmp/${tool}.zip" || echo "WARN: could not fetch ${tool} (${url})"; \
      if [ -f "/tmp/${tool}.zip" ]; then \
        (command -v unzip >/dev/null 2>&1 || apt-get update && apt-get install -y --no-install-recommends unzip); \
        unzip -o "/tmp/${tool}.zip" -d /usr/local/bin >/dev/null; \
        chmod +x "/usr/local/bin/${tool}"; \
        rm -f "/tmp/${tool}.zip"; \
        apt-get purge -y unzip >/dev/null 2>&1 || true; \
      fi; \
    done

COPY . .

# Artifact storage for large raw tool outputs & generated reports (only
# references are stored in PostgreSQL) plus a writable cache for nuclei.
RUN mkdir -p /app/instance/artifacts /app/instance/nuclei-templates && \
    useradd -m -u 1000 socuser && \
    chown -R socuser:socuser /app

USER socuser

EXPOSE 8000 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://localhost:8000/health/ready').status==200 else 1)"

CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
