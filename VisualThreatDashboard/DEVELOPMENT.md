# Development & Testing Guide

## Running Tests
```bash
# Run full test suite with coverage
pytest --cov=backend tests/

# Run unit tests only
pytest tests/unit/

# Run integration tests only
pytest tests/integration/
```

## Static Security Analysis
```bash
# Security check with Bandit
bandit -r backend/ -ll

# Dependency audit
pip-audit -r requirements.txt
```
