import pytest
from app import app

@pytest.fixture
def client():
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret"
    )

    with app.test_client() as client:
        yield client