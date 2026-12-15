from app import app

def test_login_page_loads(client):
    response = client.get("/login")
    assert response.status_code == 200
