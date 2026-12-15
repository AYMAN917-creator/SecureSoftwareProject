import pytest
from tests.helpers import login

@pytest.mark.parametrize("payload", ["admin' --", "admin' OR '1'='1", "' OR 1=1 --", "' OR '1'='1' OR username='admin", "nonexistent' UNION SELECT 1,2,3,4,5 --"])
def test_login_sql_injection_does_not_bypass_auth(client, payload):
    response = client.post("/login", data={"identity": payload, "password": "wrong-password"})
    assert not (response.status_code == 302 and response.headers.get("Location") == "/dashboard")

def test_legitimate_login_still_works(client):
    login(client)
