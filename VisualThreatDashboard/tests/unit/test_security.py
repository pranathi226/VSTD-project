"""
Unit tests for target validation, SSRF protection, and crypto.
"""

import pytest
from backend.security.target_validation import (
    sanitize_and_validate_target,
    is_ip_private_or_restricted,
)
from backend.services.crypto import encrypt_api_key, decrypt_api_key, mask_api_key
from backend.auth import validate_password_strength


def test_ssrf_private_ip_detection():
    """Verify private/loopback/metadata IPs are flagged as restricted."""
    assert is_ip_private_or_restricted("127.0.0.1") is True
    assert is_ip_private_or_restricted("10.0.0.1") is True
    assert is_ip_private_or_restricted("192.168.1.1") is True
    assert is_ip_private_or_restricted("169.254.169.254") is True
    assert is_ip_private_or_restricted("8.8.8.8") is False


def test_target_sanitization_valid_domain():
    """Verify valid public targets pass sanitization."""
    assert sanitize_and_validate_target("scanme.nmap.org") == "scanme.nmap.org"
    assert sanitize_and_validate_target("https://example.com/path") == "example.com"


def test_target_sanitization_invalid():
    """Verify invalid targets raise ValueError."""
    with pytest.raises(ValueError):
        sanitize_and_validate_target("invalid_target_string_$$$")


def test_cloud_metadata_always_blocked():
    """Cloud metadata IPs must be rejected even when private targets are allowed in development."""
    with pytest.raises(ValueError, match="cloud metadata"):
        sanitize_and_validate_target("169.254.169.254", allow_private_in_dev=True)
    with pytest.raises(ValueError, match="cloud metadata"):
        sanitize_and_validate_target("100.100.100.200", allow_private_in_dev=True)


def test_crypto_fernet_encryption():
    """Verify API key encryption, decryption, and masking."""
    plain = "vt_api_key_secret_123456789"
    encrypted = encrypt_api_key(plain)

    assert encrypted != plain
    assert decrypt_api_key(encrypted) == plain
    assert mask_api_key(plain) == "vt_a" + "*" * (len(plain) - 8) + "6789"


def test_password_complexity_policy():
    """Verify password policy rules."""
    valid, _ = validate_password_strength("Short1!")
    assert valid is False  # too short

    valid, _ = validate_password_strength("nouppercase1!")
    assert valid is False

    valid, _ = validate_password_strength("ValidPass123!")
    assert valid is True
