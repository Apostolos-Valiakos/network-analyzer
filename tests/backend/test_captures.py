"""
On-demand capture routes (server/blueprints/captures.py). The sensor is faked
by patching blueprints.captures.requests.request.
"""
from unittest.mock import MagicMock

import pytest
import requests

import blueprints.captures as captures
from conftest import FIXTURE_PCAP

RUNNING = {"id": "20261216-101500", "name": "t", "status": "running", "started": 1.0,
           "ends_at": 601.0, "max_bytes": 10, "size_bytes": 0, "files": 0}


def _response(status=200, body=None, content=None, headers=None):
    res = MagicMock()
    res.status_code = status
    res.json.return_value = body if body is not None else {}
    res.headers = headers or {}
    res.iter_content.return_value = [content] if content else []
    return res


@pytest.fixture()
def sensor(monkeypatch):
    calls = []
    answers = {}

    def fake(method, url, **kwargs):
        calls.append((method, url, kwargs))
        for key, value in answers.items():
            if url.endswith(key):
                if isinstance(value, Exception):
                    raise value
                return value
        raise AssertionError(f"unexpected sensor call {method} {url}")

    monkeypatch.setattr(captures.requests, "request", fake)
    return calls, answers


def test_routes_need_a_login(client):
    assert client.get("/v1/captures/status").status_code == 401
    assert client.post("/v1/captures/start").status_code == 401
    assert client.get("/v1/captures").status_code == 401


def test_status_is_proxied(client, user_headers, sensor):
    calls, answers = sensor
    answers["/capture/status"] = _response(body={"mode": "on-demand", "capturing": False, "current": None})
    res = client.get("/v1/captures/status", headers=user_headers)
    assert res.status_code == 200 and res.get_json()["mode"] == "on-demand"
    assert calls[0][2]["headers"]["X-Internal-Token"]


def test_start_converts_minutes_and_is_admin_only(client, admin_headers, user_headers, sensor):
    calls, answers = sensor
    answers["/capture/start"] = _response(201, RUNNING)
    assert client.post("/v1/captures/start", json={"duration_minutes": 5}, headers=user_headers).status_code == 403
    res = client.post("/v1/captures/start", json={"name": "t", "duration_minutes": 2.5}, headers=admin_headers)
    assert res.status_code == 201 and res.get_json()["id"] == RUNNING["id"]
    assert calls[-1][2]["json"] == {"name": "t", "duration_seconds": 150}


@pytest.mark.parametrize("body", [{"duration_minutes": "ten"}, {"duration_minutes": 0},
                                  {"duration_minutes": True}, {"name": 5}, [1]])
def test_start_rejects_bad_input(client, admin_headers, sensor, body):
    assert client.post("/v1/captures/start", json=body, headers=admin_headers).status_code == 400
    assert sensor[0] == []


def test_sensor_refusals_pass_through(client, admin_headers, sensor):
    _, answers = sensor
    answers["/capture/start"] = _response(409, {"error": "A capture is already running"})
    res = client.post("/v1/captures/start", json={}, headers=admin_headers)
    assert res.status_code == 409 and res.get_json()["error"] == "A capture is already running"


def test_stop_is_admin_only(client, admin_headers, user_headers, sensor):
    _, answers = sensor
    answers["/capture/stop"] = _response(200, dict(RUNNING, status="finished"))
    assert client.post("/v1/captures/stop", headers=user_headers).status_code == 403
    assert client.post("/v1/captures/stop", headers=admin_headers).get_json()["status"] == "finished"


def test_unreachable_sensor(client, user_headers, sensor):
    _, answers = sensor
    answers["/capture/list"] = requests.exceptions.ConnectionError("refused")
    assert client.get("/v1/captures", headers=user_headers).status_code == 503
    answers["/capture/list"] = requests.exceptions.Timeout("slow")
    assert client.get("/v1/captures", headers=user_headers).status_code == 504


def test_old_sensor_without_capture_status(client, user_headers, sensor):
    _, answers = sensor
    answers["/capture/status"] = _response(404, {"error": "Not Found"})
    res = client.get("/v1/captures/status", headers=user_headers)
    assert res.status_code == 502 and "update the sensor" in res.get_json()["error"]


def test_download_streams_the_file(client, user_headers, sensor):
    _, answers = sensor
    answers[f"/capture/{RUNNING['id']}/download"] = _response(
        content=b"pcapdata",
        headers={"Content-Disposition": f"attachment; filename=t_{RUNNING['id']}.pcap", "Content-Length": "8"})
    res = client.get(f"/v1/captures/{RUNNING['id']}/download", headers=user_headers)
    assert res.status_code == 200 and res.data == b"pcapdata"
    assert res.headers["Content-Disposition"].endswith(f"t_{RUNNING['id']}.pcap")


def test_ids_are_checked(client, user_headers, sensor):
    assert client.get("/v1/captures/..%2Fx/download", headers=user_headers).status_code in (400, 404)
    assert client.get("/v1/captures/abc/download", headers=user_headers).status_code == 400
    assert client.post("/v1/captures/abc/analyze", headers=user_headers).status_code == 400
    assert sensor[0] == []


def test_analyze_copies_and_runs_the_upload_analysis(client, user_headers, sensor, monkeypatch, tmp_path):
    _, answers = sensor
    data = open(FIXTURE_PCAP, "rb").read()
    answers[f"/capture/{RUNNING['id']}/download"] = _response(
        content=data, headers={"Content-Disposition": f"attachment; filename=t_{RUNNING['id']}.pcap"})
    monkeypatch.setattr(captures, "PCAP_GEN_OUTPUT_DIR", str(tmp_path))
    monkeypatch.setattr(captures, "cleanup_packet_caches", lambda: None)
    seen = {}

    def fake_analysis(path, original, source, model_name="rule_based"):
        seen.update(path=path, original=original, source=source)
        return {"filename": path.name}, 200

    monkeypatch.setattr(captures.pcaps, "analyze_stored_pcap", fake_analysis)
    res = client.post(f"/v1/captures/{RUNNING['id']}/analyze", headers=user_headers)
    assert res.status_code == 200
    assert seen["source"] == "capture" and seen["original"] == f"t_{RUNNING['id']}.pcap"
    assert seen["path"].read_bytes() == data
    assert [p.name for p in tmp_path.iterdir()] == [seen["path"].name]   # no .part left


def test_analyze_unknown_capture(client, user_headers, sensor):
    _, answers = sensor
    answers["/download"] = _response(404, {"error": "Capture not found"})
    res = client.post("/v1/captures/20990101-000000/analyze", headers=user_headers)
    assert res.status_code == 404 and res.get_json()["error"] == "Capture not found"
