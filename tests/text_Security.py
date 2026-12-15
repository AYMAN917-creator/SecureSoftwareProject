
def test_player_cannot_promote_self(client):

    # Login as player
    client.post("/login", data={
        "identity": "maya",
        "password": "MayaPass!2026"
    })

    # Attempt privilege escalation
    client.post("/profile", data={
        "role": "admin",
        "email": "maya@example.com"
    })

    # Verify role was not changed
    response = client.get("/profile")
    assert b"player" in response.data

    # Verify admin access is denied
    response = client.get("/manage")
    assert response.status_code in (302, 403)