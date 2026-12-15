from tests.helpers import login

def test_search_sql_injection_is_treated_as_literal_text(client):
    login(client)
    response = client.get("/search", query_string={"q": "' OR '1'='1"})
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert '<li><a href=/challenge/' not in body


def test_search_wildcards_are_literal_and_query_length_is_bounded(client):
    login(client)
    for wildcard in ("%", "_"):
        response = client.get("/search", query_string={"q": wildcard})
        assert response.status_code == 200
        assert "href=/challenge/" not in response.get_data(as_text=True)
    assert client.get("/search", query_string={"q": "A" * 101}).status_code == 400
