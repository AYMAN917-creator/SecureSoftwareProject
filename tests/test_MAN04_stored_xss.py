from tests.helpers import login


def test_dashboard_escapes_stored_announcement_html(client):
    login(client, "sara", "SaraPass!2026")
    payload = "<script>alert('stored')</script>"
    client.post("/manage/announcement", data={"title": "xss", "body": payload})
    login(client)
    response = client.get("/dashboard")
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert payload not in body
    assert "&lt;script&gt;" in body
