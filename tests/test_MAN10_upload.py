import io
import re
from app import app, db
from tests.helpers import login

def _challenge_form(file_tuple):
    return {"title": "upload-regression", "category": "Forensics", "description": "test", "points": "10", "flag": "flag{upload}", "hint": "test", "file": file_tuple}

def test_upload_rejects_disallowed_extension(client):
    login(client, "sara", "SaraPass!2026")
    response = client.post("/manage/new", data=_challenge_form((io.BytesIO(b"bad"), "payload.html")), content_type="multipart/form-data")
    assert response.status_code == 400

def test_upload_stores_file_under_random_name(client, tmp_path):
    login(client, "sara", "SaraPass!2026")
    response = client.post("/manage/new", data=_challenge_form((io.BytesIO(b"evidence"), "../../evidence.txt")), content_type="multipart/form-data")
    assert response.status_code == 302
    with app.app_context():
        row = db().execute("SELECT file_name FROM challenges WHERE title=?", ("upload-regression",)).fetchone()
    assert re.fullmatch(r"[0-9a-f]{32}\.txt", row["file_name"])
    assert (tmp_path / "uploads" / row["file_name"]).is_file()


def test_upload_rejects_files_larger_than_ten_mib(client):
    import io
    from tests.helpers import login
    login(client, "sara", "SaraPass!2026")
    too_large = io.BytesIO(b"x" * (10 * 1024 * 1024 + 1))
    response = client.post("/manage/new", data={
        "title": "too-large", "category": "Forensics", "description": "test",
        "points": "10", "flag": "flag{large}", "hint": "test",
        "file": (too_large, "large.txt"),
    }, content_type="multipart/form-data")
    assert response.status_code == 413
