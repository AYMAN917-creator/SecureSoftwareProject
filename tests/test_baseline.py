def test_login_page_is_available(client):
    response = client.get("/login")
    assert response.status_code == 200
