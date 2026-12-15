"""
Regression tests for the SQL Injection / XSS / template-injection (SSTI)
review of app.py.

Run with:  pytest test_security.py -v

These tests exercise the exact functions named in the review scope:
login(), search(), dashboard(), page(), challenge(), register().
Each test documents the vulnerability it guards against so a future
regression (e.g. someone re-introducing string-concatenated HTML into
`page()`) fails loudly instead of silently reopening the hole.
"""
import os
import tempfile
import pytest
import io
import re
import pytest
import app as app_module
import app as app_module


@pytest.fixture()
def client(tmp_path, monkeypatch):
    db_path = tmp_path / "test.sqlite"
    upload_path = tmp_path / "uploads"
    monkeypatch.setitem(app_module.app.config, "DATABASE", str(db_path))
    monkeypatch.setitem(app_module.app.config, "UPLOAD_FOLDER", str(upload_path))
    monkeypatch.setitem(app_module.app.config, "TESTING", True)
    monkeypatch.setitem(app_module.app.config, "SECRET_KEY", "test-secret-key")
    from werkzeug.security import generate_password_hash as _real_generate_password_hash
    monkeypatch.setattr(
        app_module,
        "generate_password_hash",
        lambda password: _real_generate_password_hash(password, method="pbkdf2:sha256:1000"),
    )
    with app_module.app.test_client() as test_client:
        yield test_client


def login(client, identity, password):
    return client.post(
        "/login",
        data={"identity": identity, "password": password},
        follow_redirects=False,
    )
    
def _execute(query, params=()):
    with app_module.app.app_context():
        app_module.setup()
        conn = app_module.db()
        conn.execute(query, params)
        conn.commit()


def _fetchone(query, params=()):
    with app_module.app.app_context():
        app_module.setup()
        conn = app_module.db()
        return conn.execute(query, params).fetchone()


def _user_id(username):
    row = _fetchone("SELECT id FROM users WHERE username = ?", (username,))
    assert row is not None, f"test user {username!r} does not exist"
    return row["id"]



# login()  -  SQL Injection
@pytest.mark.parametrize(
    "payload",
    [
        "admin' --",
        "admin' OR '1'='1",
        "' OR 1=1 --",
        "' OR '1'='1' OR username='admin",
        "nonexistent' UNION SELECT 1,2,3,4,5 --",
    ],
)
def test_login_sql_injection_does_not_bypass_auth(client, payload):
    r = login(client, payload, "whatever-wrong-password")
    # A successful bypass would 302 straight to /dashboard.
    assert not (r.status_code == 302 and r.headers.get("Location") == "/dashboard")


def test_login_legit_credentials_still_work(client):
    r = login(client, "admin", "AdminPass!2026")
    assert r.status_code == 302
    assert r.headers["Location"] == "/dashboard"

# register()  -  input validation

@pytest.mark.parametrize(
    "username,email,password",
    [
        ("ab", "a@b.com", "longenough1"),                 # username too short
        ("validuser1", "not-an-email", "longenough1"),     # bad email
        ("validuser2", "a@b.com", "short"),                 # password too short
        ("robert'); DROP TABLE users;--", "a@b.com", "longenough1"),  # SQLi-shaped username
        ("<script>alert(1)</script>", "a@b.com", "longenough1"),      # XSS-shaped username
    ],
)
def test_register_rejects_invalid_input(client, username, email, password):
    r = client.post(
        "/register",
        data={"username": username, "email": email, "password": password},
        follow_redirects=False,
    )
    assert r.status_code == 302 and r.headers["Location"] == "/register"


def test_register_accepts_valid_input(client):
    r = client.post(
        "/register",
        data={"username": "gooduser1", "email": "good@example.com", "password": "longenough1"},
        follow_redirects=False,
    )
    assert r.status_code == 302
    assert r.headers["Location"] == "/dashboard"

# search()  -  SQL Injection and template injection (SSTI) / XSS

@pytest.mark.parametrize(
    "payload",
    ["' OR '1'='1", "x' UNION SELECT 1,2,3,4 --", "'; DROP TABLE challenges; --"],
)
def test_search_sql_injection_does_not_error_or_leak(client, payload):
    login(client, "maya", "MayaPass!2026")
    r = client.get("/search", query_string={"q": payload})
    assert r.status_code == 200  # no SQL error (would be a 500)


def test_search_reflected_query_is_not_evaluated_as_template(client):
    """
    Regression test for the SSTI found in search(): the old code built
    the page body with string concatenation, so `{{7*7}}` in `q` was
    evaluated by Jinja and rendered as 49 instead of literal text.
    """
    login(client, "maya", "MayaPass!2026")
    r = client.get("/search", query_string={"q": "{{7*7}}"})
    body = r.get_data(as_text=True)
    assert "{{7*7}}" in body
    assert "value=\"49\"" not in body and ">49<" not in body


def test_search_reflected_query_escapes_script_tags(client):
    login(client, "maya", "MayaPass!2026")
    marker = "<script>alert('xss')</script>"
    r = client.get("/search", query_string={"q": marker})
    body = r.get_data(as_text=True)
    assert marker not in body
    assert "&lt;script&gt;" in body

# dashboard()  -  stored XSS / stored SSTI via announcements

def _create_author_announcement(client, title, body_text):
    login(client, "sara", "SaraPass!2026")  # seeded "author" role account
    r = client.post("/manage/announcement", data={"title": title, "body": body_text})
    assert r.status_code == 302


def test_dashboard_does_not_execute_template_syntax_in_announcements(client):
    """
    Regression test for the stored SSTI in dashboard(): an author-role
    user could previously plant `{{config.SECRET_KEY}}` (or any Jinja
    expression) in an announcement body and have it evaluated for
    every visitor, leaking the Flask SECRET_KEY.
    """
    marker = "ANNPROBE123"
    _create_author_announcement(client, "note", "{{config.SECRET_KEY}}" + marker)
    login(client, "maya", "MayaPass!2026")
    r = client.get("/dashboard")
    body = r.get_data(as_text=True)
    assert ("{{config.SECRET_KEY}}" + marker) in body
    assert app_module.app.config["SECRET_KEY"] not in body


def test_dashboard_escapes_script_tags_in_announcements(client):
    marker = "XSSPROBE456"
    payload = f"<script>alert('{marker}')</script>"
    _create_author_announcement(client, "note", payload)
    login(client, "maya", "MayaPass!2026")
    r = client.get("/dashboard")
    body = r.get_data(as_text=True)
    assert payload not in body
    assert marker in body  # text still shows up, just HTML-escaped
    assert "&lt;script&gt;" in body

# page() / challenge()  -  template rendering contract

def _create_challenge(client, title, category, description, hint):
    login(client, "sara", "SaraPass!2026")
    r = client.post(
        "/manage/new",
        data={
            "title": title,
            "category": category,
            "description": description,
            "points": 10,
            "flag": "flag{x}",
            "hint": hint,
        },
    )
    assert r.status_code == 302


def _find_challenge_id(client, search_term):
    r = client.get("/search", query_string={"q": search_term})
    body = r.get_data(as_text=True)
    import re
    m = re.search(r"/challenge/(\d+)", body)
    assert m, f"could not find challenge link for {search_term!r} in {body!r}"
    return m.group(1)


def test_challenge_page_does_not_execute_template_syntax_in_stored_fields(client):
    marker = "DESCPROBE1"
    _create_challenge(client, f"Title{marker}", "Web", "{{7*9}}" + marker, "{{7*9}}HINTPROBE")
    login(client, "maya", "MayaPass!2026")
    cid = _find_challenge_id(client, f"Title{marker}")
    r = client.get(f"/challenge/{cid}")
    body = r.get_data(as_text=True)
    assert ("{{7*9}}" + marker) in body
    assert "63" + marker not in body  # 7*9 == 63; must NOT have been evaluated


def test_challenge_page_escapes_script_tags_in_stored_fields(client):
    marker = "DESCPROBE2"
    payload = f"<script>alert('{marker}')</script>"
    _create_challenge(client, f"Title{marker}", "Web", payload, "no hint")
    login(client, "maya", "MayaPass!2026")
    cid = _find_challenge_id(client, f"Title{marker}")
    r = client.get(f"/challenge/{cid}")
    body = r.get_data(as_text=True)
    assert payload not in body
    assert "&lt;script&gt;" in body

# Stored SSTI via challenge title, visible on /search and /competition
# (same `page()` pattern dashboard()/search() shared; fixed identically)
def test_search_results_do_not_execute_stored_challenge_titles(client):
    marker = "TITLEPROBE1"
    _create_challenge(client, "{{7*7}}" + marker, "Web", "desc", "hint")
    login(client, "maya", "MayaPass!2026")
    r = client.get("/search", query_string={"q": marker})
    body = r.get_data(as_text=True)
    assert ("{{7*7}}" + marker) in body
    assert ("49" + marker) not in body


def test_competition_page_does_not_execute_stored_challenge_titles(client):
    marker = "TITLEPROBE2"
    _create_challenge(client, "{{7*7}}" + marker, "Web", "desc", "hint")
    login(client, "maya", "MayaPass!2026")
    r = client.get("/competition/1")
    body = r.get_data(as_text=True)
    assert ("49" + marker) not in body
    
    
# api_challenge() - return public challenge fields only

def test_api_challenge_does_not_expose_sensitive_challenge_fields(client):
    login(client, "maya", "MayaPass!2026")

    response = client.get("/api/challenge/1")

    assert response.status_code == 200
    body = response.get_json()
    assert set(body) == {"id", "title", "category", "description", "points"}
    assert "flag_hash" not in body
    assert "hint" not in body
    assert "file_name" not in body


def test_api_challenge_hides_unpublished_challenge(client):
    login(client, "maya", "MayaPass!2026")
    response = client.get("/api/challenge/3")
    assert response.status_code == 404


# api_team_activity() - enforce team authorization and avoid leaking submitted flags
def test_api_team_activity_allows_member_but_does_not_return_submitted_flag(client):
    login(client, "maya", "MayaPass!2026")
    _execute(
        """INSERT INTO submissions(user_id, team_id, challenge_id, submitted_flag, is_correct)
           VALUES(?, ?, ?, ?, ?)""",
        (_fetchone("SELECT id FROM users WHERE username = ?", ("maya",))["id"], 1, 1, "SENSITIVE-SUBMITTED-FLAG", 0),
    )

    response = client.get("/api/team/1/activity")

    assert response.status_code == 200
    body = response.get_json()
    assert len(body) == 1
    assert body[0]["username"] == "maya"
    assert "is_correct" in body[0]
    assert "submitted_at" in body[0]
    assert "submitted_flag" not in body[0]
    assert "SENSITIVE-SUBMITTED-FLAG" not in response.get_data(as_text=True)


def test_api_team_activity_denies_non_member(client):
    login(client, "omar", "OmarPass!2026")
    response = client.get("/api/team/1/activity")
    assert response.status_code == 403


def test_api_team_activity_returns_404_for_missing_team(client):
    login(client, "maya", "MayaPass!2026")
    response = client.get("/api/team/9999/activity")
    assert response.status_code == 404


# submit() - one successful solve must award points only once

def test_submit_does_not_award_points_twice_for_same_team_and_challenge(client):
    login(client, "maya", "MayaPass!2026")
    payload = {"flag": "flag{cookie_crumbs}"}

    first = client.post("/submit/1", data=payload, follow_redirects=False)
    second = client.post("/submit/1", data=payload, follow_redirects=False)

    assert first.status_code == 302
    assert second.status_code == 302

    solve = _fetchone(
        "SELECT COUNT(*) AS total, COALESCE(SUM(points_awarded), 0) AS points "
        "FROM solves WHERE team_id=? AND challenge_id=?",
        (1, 1),
    )
    assert solve["total"] == 1
    assert solve["points"] == 100

    submissions = _fetchone(
        "SELECT COUNT(*) AS total FROM submissions WHERE team_id=? AND challenge_id=?",
        (1, 1),
    )["total"]
    assert submissions == 2  # both attempts are recorded; points are awarded once


def test_submit_incorrect_flag_does_not_create_solve_or_award_points(client):
    login(client, "maya", "MayaPass!2026")

    response = client.post(
        "/submit/1", data={"flag": "definitely-wrong"}, follow_redirects=False
    )

    assert response.status_code == 302
    solve = _fetchone(
        "SELECT COUNT(*) AS total FROM solves WHERE team_id=? AND challenge_id=?",
        (1, 1),
    )
    assert solve["total"] == 0


def test_submit_rejects_unpublished_challenge(client):
    login(client, "maya", "MayaPass!2026")
    response = client.post("/submit/3", data={"flag": "flag{teams_need_boundaries}"})
    assert response.status_code == 404


# challenge() - unpublished challenges must not be accessible

def test_challenge_page_allows_published_challenge(client):
    login(client, "maya", "MayaPass!2026")
    response = client.get("/challenge/1")
    assert response.status_code == 200
    assert b"Cookie Crumbs" in response.data


def test_challenge_page_hides_unpublished_challenge(client):
    login(client, "maya", "MayaPass!2026")
    response = client.get("/challenge/3")
    assert response.status_code == 404

