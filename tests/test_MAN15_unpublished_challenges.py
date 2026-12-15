from tests.helpers import login

def test_unpublished_challenge_is_not_visible_or_submittable(client):
    login(client)
    assert client.get("/challenge/3").status_code == 404
    assert client.get("/api/challenge/3").status_code == 404
    assert client.post("/submit/3", data={"flag": "flag{teams_need_boundaries}"}).status_code == 404

def test_challenge_api_omits_secret_fields(client):
    login(client)
    response = client.get("/api/challenge/1")
    assert response.status_code == 200
    assert set(response.get_json()) == {"id", "title", "category", "description", "points"}
