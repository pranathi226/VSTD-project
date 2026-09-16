# Production Deployment Guide

## Docker Compose Deployment
```bash
# Set production environment variables
cp .env.example .env
# Edit .env and set strong SECRET_KEY, JWT_SECRET, ENCRYPTION_KEY values

# Deploy stack
docker-compose up --build -d
```

## Health Verification
```bash
curl http://localhost:8000/health/ready
```
