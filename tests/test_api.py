import io
import zipfile

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    from api import database

    monkeypatch.setattr(database, "DB_PATH", tmp_path / "test.db")
    from api.main import app

    with TestClient(app) as c:
        yield c


def make_zip(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def upload(client, data: bytes, name="project.zip"):
    return client.post("/api/scans/upload", files={"file": (name, data, "application/zip")})


def test_health(client):
    assert client.get("/api/health").json()["status"] == "ok"


def test_upload_scan_and_reports(client):
    data = make_zip({"app/db.php": "<?php $r = mysqli_query($c, \"SELECT * FROM t WHERE id=\" . $_GET['id']);"})
    res = upload(client, data)
    assert res.status_code == 201
    scan = res.json()
    assert scan["critical"] == 1 and scan["findings"][0]["rule_id"] == "CG-SQLI-PHP"

    assert client.get(f"/api/scans/{scan['id']}").status_code == 200
    assert "CodeGuard Security Report" in client.get(f"/api/scans/{scan['id']}/report.html").text
    assert client.get(f"/api/scans/{scan['id']}/report.sarif").json()["version"] == "2.1.0"
    assert client.get("/api/stats").json()["totals"]["scans"] == 1
    assert len(client.get("/api/scans").json()) == 1

    assert client.delete(f"/api/scans/{scan['id']}").status_code == 204
    assert client.get(f"/api/scans/{scan['id']}").status_code == 404


def test_zip_slip_is_blocked(client):
    res = upload(client, make_zip({"../../etc/evil.py": "print('pwned')"}))
    assert res.status_code == 400
    assert "Unsafe path" in res.json()["detail"]


def test_non_zip_rejected(client):
    assert upload(client, b"hello", name="notes.txt").status_code == 400
    assert upload(client, b"not really a zip", name="fake.zip").status_code == 400


@pytest.mark.parametrize("url", [
    "https://github.com/a/b; rm -rf /",
    "https://evil.com/a/b",
    "file:///etc/passwd",
    "--upload-pack=touch /tmp/x",
])
def test_github_url_validation(client, url):
    res = client.post("/api/scans/github", json={"repo_url": url})
    assert res.status_code == 400


def test_branch_injection_rejected(client):
    res = client.post("/api/scans/github", json={"repo_url": "https://github.com/a/b", "branch": "--upload-pack=x"})
    assert res.status_code == 400


def test_security_headers(client):
    res = client.get("/")
    assert res.status_code == 200
    assert res.headers["X-Frame-Options"] == "DENY"
    assert "default-src 'self'" in res.headers["Content-Security-Policy"]
