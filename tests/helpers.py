def login(client, username="maya", password="MayaPass!2026"):
    response = client.post("/login", data={"identity": username, "password": password})
    assert response.status_code == 302
    return response
