"""
Profile, then scan (server/profile_scan.py, /v1/profile-scan): roles from a
capture or the live network, Nmap on the IPs that have one, one result.
The sensor is faked; jobs run in their real background thread.
"""
import time
from unittest.mock import MagicMock

import pytest
import requests

import profile_scan
from models import ProfileScanJob, RoleSnapshot, db, utc_now

URL = "/v1/profile-scan"

NMAP_RESULTS = [
    {"host": "10.244.0.31", "hostname": None, "state": "up",
     "ports": [{"port": 7777, "protocol": "tcp", "state": "open", "service": "http",
                "version": "nginx 1.24", "cves": ["CVE-2023-44487"]},
               {"port": 22, "protocol": "tcp", "state": "open", "service": "ssh",
                "version": "", "cves": []}]},
    {"host": "10.45.0.2", "hostname": "ue", "state": "up", "ports": []},
]


def response(status, body):
    r = MagicMock(status_code=status)
    r.json.return_value = body
    return r


class FakeSensor:
    """Answers /get-nmap-results with idle, then running, then the results."""

    def __init__(self, idle_status="idle", results=None, start_status=202, final="completed",
                 unreachable=False):
        self.calls = []
        self.idle_status = idle_status
        self.results = NMAP_RESULTS if results is None else results
        self.start_status = start_status
        self.final = final
        self.unreachable = unreachable
        self.polls = 0

    def __call__(self, method, url, headers=None, timeout=None, json=None):
        self.calls.append((method, url.rsplit("/", 1)[-1], json))
        if self.unreachable:
            raise requests.exceptions.ConnectionError("down")
        if method == "POST":
            return response(self.start_status, {"status": "accepted", "message": "bad target"})
        if not any(c[0] == "POST" for c in self.calls):
            return response(200, {"status": self.idle_status, "results": []})
        self.polls += 1
        if self.polls < 2:
            return response(200, {"status": "running", "results": []})
        if self.final == "error":
            return response(200, {"status": "error", "message": "Scan timed out.", "results": []})
        return response(200, {"status": "completed", "results": self.results})


@pytest.fixture()
def sensor(monkeypatch):
    fake = FakeSensor()
    monkeypatch.setattr(profile_scan.requests, "request", fake)
    monkeypatch.setenv("PROFILE_SCAN_POLL_SECONDS", "0")
    return fake


@pytest.fixture(autouse=True)
def _no_jobs_left():
    yield
    wait_done()
    profile_scan._active.clear()


def wait_done(timeout=15.0):
    end = time.time() + timeout
    while profile_scan.job_running() and time.time() < end:
        time.sleep(0.02)


def live_roles(app, rows):
    ts = time.time()
    with app.app_context():
        for ip, role in rows.items():
            db.session.add(RoleSnapshot(ts=ts, ip_address=ip, role=role, confidence=0.9,
                                        reasoning=f"{role} evidence", source="pcap"))
        db.session.commit()
    return ts


ROLES = {"10.244.0.31": "AMF", "10.45.0.2": "UE", "8.8.8.8": "External/DN",
         "10.244.0.99": "Unidentified"}


def run(client, headers, body):
    res = client.post(URL, json=body, headers=headers)
    assert res.status_code == 202, res.get_json()
    job_id = res.get_json()["job_id"]
    wait_done()
    return client.get(f"{URL}/{job_id}", headers=headers).get_json()


class TestRequest:
    @pytest.mark.parametrize("body, message", [
        (None, "JSON object"),
        ({"source": "disk"}, "source"),
        ({"source": "live", "profile": "aggressive"}, "profile"),
        ({"source": "pcap"}, "pcap_file_path"),
        ({"source": "live", "snapshot_source": "zeek"}, "snapshot_source"),
        ({"source": "live", "snapshot_source": "dpi"}, "live DPI snapshots no longer exist"),
        ({"source": "live", "roles": "AMF"}, "roles"),
        ({"source": "live", "ips": ["10.0.0.1", "not-an-ip"]}, "not an IP"),
    ])
    def test_bad_bodies(self, body, message):
        with pytest.raises(profile_scan.BadRequest, match=message):
            profile_scan.parse_request(body)

    def test_defaults(self):
        assert profile_scan.parse_request({"source": "live"}) == {
            "source": "live", "profile": "deep", "roles": None, "ips": None}

    def test_requires_auth(self, client):
        assert client.post(URL, json={"source": "live"}).status_code == 401
        assert client.get(URL).status_code == 401

    def test_bad_body_is_400(self, client, admin_headers):
        assert client.post(URL, json={"source": "x"}, headers=admin_headers).status_code == 400

    def test_unknown_capture_is_404(self, client, admin_headers):
        res = client.post(URL, json={"source": "pcap", "pcap_file_path": "nope.pcap"},
                          headers=admin_headers)
        assert res.status_code == 404


class TestLiveJob:
    def test_profiles_scans_and_unifies(self, client, app, admin_headers, sensor):
        live_roles(app, ROLES)
        job = run(client, admin_headers, {"source": "live"})
        assert job["status"] == "completed", job
        # Every role except Unidentified is scanned, in address order.
        assert job["targets"] == ["8.8.8.8", "10.45.0.2", "10.244.0.31"]
        start = [c for c in sensor.calls if c[0] == "POST"][0]
        assert start[2] == {"targets": job["targets"], "profile": "deep"}
        result = job["result"]
        hosts = {h["ip"]: h for h in result["hosts"]}
        amf = hosts["10.244.0.31"]
        assert (amf["role"], amf["confidence"], amf["scanned"]) == ("AMF", 0.9, True)
        assert amf["scan"]["state"] == "up" and len(amf["scan"]["ports"]) == 2
        assert hosts["8.8.8.8"]["scan"] == {"state": "no response", "hostname": None, "ports": []}
        assert hosts["10.244.0.99"]["scanned"] is False and "scan" not in hosts["10.244.0.99"]
        assert result["summary"] == {"profiled": 4, "scanned": 3, "responding": 2,
                                     "open_ports": 2, "cves": 1}
        assert result["roles_from"]["source"] == "live"
        assert result["roles_from"]["snapshot_source"] == "pcap"
        assert "warnings" not in job

    def test_roles_and_ips_narrow_the_targets(self, client, app, admin_headers, sensor):
        live_roles(app, ROLES)
        job = run(client, admin_headers, {"source": "live", "roles": ["AMF", "UE"],
                                          "ips": ["10.244.0.31", "10.9.9.9"], "profile": "fast"})
        assert job["targets"] == ["10.244.0.31"]
        assert [c[2]["profile"] for c in sensor.calls if c[0] == "POST"] == ["fast"]
        assert any("10.9.9.9" in w for w in job["warnings"])

    def test_ipv6_addresses_are_not_scanned(self, client, app, admin_headers, sensor):
        live_roles(app, {"10.244.0.31": "AMF", "fd00::5": "SMF"})
        job = run(client, admin_headers, {"source": "live"})
        assert job["targets"] == ["10.244.0.31"]
        assert any("IPv4 only" in w and "fd00::5" in w for w in job["warnings"])

    def test_nothing_to_scan_completes_with_the_profiling(self, client, app, admin_headers, sensor):
        live_roles(app, {"10.244.0.99": "Unidentified"})
        job = run(client, admin_headers, {"source": "live"})
        assert job["status"] == "completed" and job["targets"] == []
        assert not any(c[0] == "POST" for c in sensor.calls)
        assert job["result"]["summary"]["scanned"] == 0
        assert "No IP has a role" in job["warnings"][0]

    def test_no_snapshot_fails(self, client, admin_headers, sensor):
        job = run(client, admin_headers, {"source": "live"})
        assert job["status"] == "failed" and "No live role snapshot" in job["error"]

    def test_too_many_targets_fails(self, client, app, admin_headers, sensor, monkeypatch):
        monkeypatch.setenv("PROFILE_SCAN_MAX_TARGETS", "1")
        live_roles(app, ROLES)
        job = run(client, admin_headers, {"source": "live"})
        assert job["status"] == "failed" and "narrow the job" in job["error"]


class TestSensorProblems:
    @pytest.mark.parametrize("fake, message", [
        (FakeSensor(idle_status="running"), "already running a scan"),
        (FakeSensor(unreachable=True), "Could not reach the sensor"),
        (FakeSensor(start_status=400), "did not start the scan: bad target"),
        (FakeSensor(final="error"), "Nmap failed on the sensor: Scan timed out."),
    ])
    def test_job_fails_with_a_readable_error(self, client, app, admin_headers, monkeypatch,
                                             fake, message):
        monkeypatch.setattr(profile_scan.requests, "request", fake)
        monkeypatch.setenv("PROFILE_SCAN_POLL_SECONDS", "0")
        live_roles(app, ROLES)
        job = run(client, admin_headers, {"source": "live"})
        assert job["status"] == "failed"
        assert message in job["error"]
        assert "result" not in job

    def test_foreign_hosts_in_the_results_are_a_warning(self, client, app, admin_headers, monkeypatch):
        fake = FakeSensor(results=NMAP_RESULTS + [{"host": "10.1.1.1", "state": "up", "ports": []}])
        monkeypatch.setattr(profile_scan.requests, "request", fake)
        monkeypatch.setenv("PROFILE_SCAN_POLL_SECONDS", "0")
        live_roles(app, ROLES)
        job = run(client, admin_headers, {"source": "live"})
        assert any("another scan may have run" in w for w in job["warnings"])


class TestPcapJob:
    def test_capture_roles_are_scanned(self, client, app, admin_headers, pcap_in_db, sensor,
                                       monkeypatch):
        sensor.results = NMAP_RESULTS[:1]
        report = {"status": "success", "ip_roles": {"10.244.0.31": "AMF"},
                  "ip_role_details": {
                      "10.244.0.31": {"role": "AMF", "confidence": 0.95, "reasoning": "NGAP"},
                      "10.244.0.99": {"role": "Unidentified", "confidence": 0.0, "reasoning": "-"}},
                  "warnings": ["Role detection timed out reading the capture."]}
        pipeline = MagicMock(return_value=report)
        monkeypatch.setattr(profile_scan, "run_ip_role_pipeline", pipeline)
        job = run(client, admin_headers, {"source": "pcap",
                                          "pcap_file_path": pcap_in_db["filename"]})
        assert job["status"] == "completed", job
        assert pipeline.call_args.args[0].endswith(pcap_in_db["filename"])
        assert job["targets"] == ["10.244.0.31"]
        assert job["pcap_id"] == pcap_in_db["id"]
        assert job["result"]["roles_from"] == {"source": "pcap", "pcap_file": pcap_in_db["filename"]}
        assert job["warnings"] == ["Role detection timed out reading the capture."]

    def test_failed_profiling_fails_the_job(self, client, app, admin_headers, pcap_in_db, sensor,
                                            monkeypatch):
        monkeypatch.setattr(profile_scan, "run_ip_role_pipeline",
                            MagicMock(return_value={"status": "failed", "message": "tshark died"}))
        job = run(client, admin_headers, {"source": "pcap",
                                          "pcap_file_path": pcap_in_db["filename"]})
        assert job["status"] == "failed" and "tshark died" in job["error"]
        assert not sensor.calls


class TestResults:
    def test_csv_has_one_row_per_ip(self, client, app, admin_headers, sensor):
        live_roles(app, ROLES)
        job = run(client, admin_headers, {"source": "live"})
        res = client.get(f"{URL}/{job['job_id']}?format=csv", headers=admin_headers)
        assert res.status_code == 200 and "text/csv" in res.content_type
        lines = res.get_data(as_text=True).strip().splitlines()
        assert lines[0] == ",".join(profile_scan.CSV_COLUMNS)
        assert len(lines) == 5
        amf = [l for l in lines if l.startswith("10.244.0.31,")][0]
        assert "7777/tcp http (nginx 1.24); 22/tcp ssh" in amf
        assert "CVE-2023-44487" in amf and ",yes,up," in amf

    def test_csv_before_completion_is_409(self, client, app, admin_user, admin_headers):
        with app.app_context():
            db.session.add(ProfileScanJob(id="j1", user_id=admin_user["id"], status="scanning",
                                          source="live", profile="deep",
                                          created_at=utc_now(), updated_at=utc_now()))
            db.session.commit()
        profile_scan._active.add("j1")
        res = client.get(f"{URL}/j1?format=csv", headers=admin_headers)
        assert res.status_code == 409 and res.get_json()["status"] == "scanning"
        profile_scan._active.clear()

    def test_an_orphaned_job_is_reported_failed(self, client, app, admin_user, admin_headers):
        with app.app_context():
            db.session.add(ProfileScanJob(id="j2", user_id=admin_user["id"], status="scanning",
                                          source="live", profile="deep",
                                          created_at=utc_now(), updated_at=utc_now()))
            db.session.commit()
        job = client.get(f"{URL}/j2", headers=admin_headers).get_json()
        assert job["status"] == "failed" and "restarted" in job["error"]

    def test_bad_format_and_unknown_job(self, client, admin_headers):
        assert client.get(f"{URL}/x?format=xml", headers=admin_headers).status_code == 400
        assert client.get(f"{URL}/nope", headers=admin_headers).status_code == 404

    def test_jobs_are_private(self, client, app, admin_headers, user_headers, sensor):
        live_roles(app, ROLES)
        job = run(client, admin_headers, {"source": "live"})
        assert client.get(f"{URL}/{job['job_id']}", headers=user_headers).status_code == 403
        assert client.get(URL, headers=user_headers).get_json() == []

    def test_list_has_summaries_not_results(self, client, app, admin_headers, sensor):
        live_roles(app, ROLES)
        run(client, admin_headers, {"source": "live"})
        [item] = client.get(URL, headers=admin_headers).get_json()
        assert item["status"] == "completed" and "result" not in item
        assert item["summary"]["scanned"] == 3


class TestOneScanAtATime:
    def test_second_job_is_refused_while_one_runs(self, client, app, admin_headers):
        profile_scan._active.add("running-job")
        res = client.post(URL, json={"source": "live"}, headers=admin_headers)
        profile_scan._active.discard("running-job")
        assert res.status_code == 409

    def test_manual_scan_is_refused_while_a_job_runs(self, client, admin_headers):
        profile_scan._active.add("running-job")
        res = client.post("/v1/scan/start", json={"target": "10.0.0.1"}, headers=admin_headers)
        profile_scan._active.discard("running-job")
        assert res.status_code == 409
