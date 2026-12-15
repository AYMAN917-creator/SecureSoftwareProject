from app import app, db
from tests.helpers import login

def test_team_receives_points_for_a_challenge_only_once(client):
    login(client)
    for _ in range(2):
        response = client.post("/submit/1", data={"flag": "flag{cookie_crumbs}"})
        assert response.status_code == 302
    with app.app_context():
        row = db().execute("SELECT COUNT(*) AS n, COALESCE(SUM(points_awarded),0) AS points FROM solves WHERE team_id=1 AND challenge_id=1").fetchone()
    assert row["n"] == 1
    assert row["points"] == 100
