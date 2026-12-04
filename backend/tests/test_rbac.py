
from tests.conftest import login


async def test_viewer_cannot_create_investigation(client, seed_users):
    tokens = await login(client, "viewer@example.org", "ViewerPassw0rd!")
    response = await client.post(
        "/api/v1/investigations",
        json={"title": "Test investigation"},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert response.status_code == 403


async def test_analyst_creates_investigation(client, seed_users):
    tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    response = await client.post(
        "/api/v1/investigations",
        json={"title": "Domain recon", "objective": "Map public footprint"},
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert response.status_code == 201
    assert response.json()["status"] == "active"


async def test_non_member_cannot_read_investigation(client, seed_users):
    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    created = await client.post(
        "/api/v1/investigations",
        json={"title": "Secret case"},
        headers={"Authorization": f"Bearer {admin_tokens['access_token']}"},
    )
    inv_id = created.json()["id"]

    analyst_tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    response = await client.get(
        f"/api/v1/investigations/{inv_id}",
        headers={"Authorization": f"Bearer {analyst_tokens['access_token']}"},
    )
    assert response.status_code == 403


async def test_admin_can_read_any_investigation(client, seed_users):
    analyst_tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    created = await client.post(
        "/api/v1/investigations",
        json={"title": "Analyst case"},
        headers={"Authorization": f"Bearer {analyst_tokens['access_token']}"},
    )
    inv_id = created.json()["id"]

    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    response = await client.get(
        f"/api/v1/investigations/{inv_id}",
        headers={"Authorization": f"Bearer {admin_tokens['access_token']}"},
    )
    assert response.status_code == 200


async def test_only_admin_creates_users(client, seed_users):
    analyst_tokens = await login(client, "analyst@example.org", "AnalystPassw0rd!")
    response = await client.post(
        "/api/v1/users",
        json={"email": "x@example.org", "password": "LongPassword123!", "role": "viewer"},
        headers={"Authorization": f"Bearer {analyst_tokens['access_token']}"},
    )
    assert response.status_code == 403

    admin_tokens = await login(client, "admin@example.org", "AdminPassw0rd!")
    response = await client.post(
        "/api/v1/users",
        json={"email": "new@example.org", "password": "LongPassword123!", "role": "viewer"},
        headers={"Authorization": f"Bearer {admin_tokens['access_token']}"},
    )
    assert response.status_code == 201
