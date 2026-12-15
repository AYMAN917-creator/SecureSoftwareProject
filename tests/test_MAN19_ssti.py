from app import app, db, setup
from tests.helpers import login

def test_competition_page_does_not_evaluate_stored_template_expressions(client):
    with app.app_context():
        setup()
        db().execute("INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,is_published) VALUES(1,?,?,?,?,?,?,1)", ("{{7*7}}-ssti-check", "Web", "test", 5, "unused", "hint"))
        db().commit()
    login(client)
    response = client.get("/competition/1")
    body = response.get_data(as_text=True)
    assert "{{7*7}}-ssti-check" in body
    assert "49-ssti-check" not in body

def test_manage_page_does_not_evaluate_stored_template_expressions(client):
    with app.app_context():
        setup()
        db().execute("INSERT INTO challenges(competition_id,title,category,description,points,flag_hash,hint,is_published) VALUES(1,?,?,?,?,?,?,1)", ("{{8*8}}-manage-check", "Web", "test", 5, "unused", "hint"))
        db().commit()
    login(client, "sara", "SaraPass!2026")
    response = client.get("/manage")
    body = response.get_data(as_text=True)
    assert "{{8*8}}-manage-check" in body
    assert "64-manage-check" not in body
