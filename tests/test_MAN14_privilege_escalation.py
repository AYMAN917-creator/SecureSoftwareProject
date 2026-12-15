from tests.helpers import login

def test_player_cannot_promote_self_through_profile(client):
    login(client)
    response = client.post("/profile", data={"email": "maya-regression@example.com", "role": "admin"})
    assert response.status_code == 302
    me = client.get("/api/me")
    assert me.status_code == 200
    assert me.get_json()["role"] == "player"
