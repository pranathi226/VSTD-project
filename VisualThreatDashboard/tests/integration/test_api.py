"""
Integration tests for FastAPI endpoints.
"""

def test_health_endpoints(client):
    """Test /health/live and /health/ready endpoints."""
    res1 = client.get("/health/live")
    assert res1.status_code == 200
    assert res1.json()["status"] == "ok"

    res2 = client.get("/health/ready")
    assert res2.status_code == 200
    assert res2.json()["status"] == "ready"


def test_tools_endpoint(client):
    """Test listing available scanning tools."""
    res = client.get("/api/v1/tools")
    assert res.status_code == 200
    assert isinstance(res.json(), list)


def test_unauthenticated_protected_endpoint(client):
    """Verify protected endpoints return 401 when unauthenticated."""
    res = client.get("/api/v1/assets")
    assert res.status_code == 401


def test_authenticated_asset_listing(client, admin_headers):
    """Verify authenticated user can access asset list."""
    res = client.get("/api/v1/assets", headers=admin_headers)
    assert res.status_code == 200
    assert isinstance(res.json(), list)


def test_threat_actors_endpoint(client, admin_headers):
    """Verify the learned-attacker memory endpoint is available and authenticated."""
    res = client.get("/api/v1/threat-actors", headers=admin_headers)
    assert res.status_code == 200
    assert isinstance(res.json(), list)
