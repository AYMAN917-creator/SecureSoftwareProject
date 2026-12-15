from tests.helpers import login

def test_search_reflected_script_is_html_escaped(client):
    login(client)
    marker = "<script>alert(1)</script>"
    response = client.get("/search", query_string={"q": marker})
    body = response.get_data(as_text=True)
    assert response.status_code == 200
    assert marker not in body
    assert "&lt;script&gt;" in body
