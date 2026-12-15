from tests.helpers import login

def test_non_member_cannot_read_team_page_or_activity(client):
    login(client, "omar", "OmarPass!2026")
    assert client.get("/team/1").status_code == 403
    assert client.get("/api/team/1/activity").status_code == 403

def test_team_activity_does_not_return_submitted_flag(client):
    login(client)
    response = client.get("/api/team/1/activity")
    assert response.status_code == 200
    for item in response.get_json():
        assert "submitted_flag" not in item
