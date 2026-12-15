import pytest
import app as app_module
from app import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    """Use isolated SQLite and upload paths for every regression test."""
    monkeypatch.setitem(app.config, "DATABASE", str(tmp_path / "cyberrange-test.sqlite"))
    monkeypatch.setitem(app.config, "UPLOAD_FOLDER", str(tmp_path / "uploads"))
    monkeypatch.setitem(app.config, "TESTING", True)
    monkeypatch.setitem(app.config, "SECRET_KEY", "test-only-secret-not-for-production")
    from werkzeug.security import generate_password_hash as _real_generate_password_hash
    monkeypatch.setattr(
        app_module,
        "generate_password_hash",
        lambda password: _real_generate_password_hash(password, method="pbkdf2:sha256:1000"),
    )
    with app.test_client() as test_client:
        yield test_client
