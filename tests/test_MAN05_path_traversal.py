from tests.helpers import login

def test_challenge_file_blocks_path_traversal(client):
    login(client)
    response = client.get("/challenge-file/%2e%2e%2f%2e%2e%2fapp.py")
    assert response.status_code in (403, 404)
    assert b"SECRET_KEY" not in response.data
