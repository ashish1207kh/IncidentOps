from fastapi.testclient import TestClient
from app.main import app
client = TestClient(app)

def test_incident_lifecycle():
    assert client.get("/api/health").status_code == 200
    r = client.post("/api/incidents", json={"incident_code": "INC-TEST-1", "title": "Simulated Phishing Triage", "severity": "high"})
    assert r.status_code == 201
    iid = r.json()["id"]
    assert client.patch(f"/api/incidents/{iid}", json={"status": "contained"}).status_code == 200
    assert "INC-TEST-1" in client.get("/api/reports/incidents.csv").text
