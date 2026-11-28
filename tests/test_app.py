import pytest
from app import create_app


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True

    with app.test_client() as client:
        yield client


def test_dashboard_loads(client):
    response = client.get("/")
    assert response.status_code == 200


def test_health_endpoint(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"


def test_phishing_scan_rejects_empty_data(client):
    response = client.post("/api/scan", json={})
    assert response.status_code == 400


def test_fraud_upload_rejects_missing_file(client):
    response = client.post("/api/fraud/upload")
    assert response.status_code == 400


def test_history_endpoint(client):
    response = client.get("/api/history")
    assert response.status_code == 200


def test_statistics_endpoint(client):
    response = client.get("/api/statistics")
    assert response.status_code == 200
