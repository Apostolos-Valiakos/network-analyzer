"""
On-demand capture on the sensor (Host Files/capture_manager.py and its
endpoints in pcap_server.py). dumpcap, Zeek and zeek_agent.py are replaced by
fake processes; no packets are captured.
"""

import importlib.util
import json
import os
import shutil
import sys

import pytest

_HOST_FILES = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "Host Files")
)
SAMPLE = os.path.join(os.path.dirname(__file__), "fixtures", "sample.pcap")
TOKEN = {"X-Internal-Token": "sensor-test-token"}


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HOST_FILES, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cm = _load("sensor_capture_manager", "capture_manager.py")


class FakeProc:
    def __init__(self, cmd):
        self.cmd = cmd
        self.returncode = None
        self.signals = []

    def poll(self):
        return self.returncode

    def send_signal(self, sig):
        self.signals.append(sig)
        self.returncode = 0

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.returncode = -9


class Clock:
    def __init__(self, now=1_790_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


@pytest.fixture()
def env(monkeypatch, tmp_path):
    for key in ("CAPTURE_MODE", "CAPTURE_FILTER", "CAPTURE_DEFAULT_MINUTES", "CAPTURE_MAX_MINUTES",
                "CAPTURE_MAX_BYTES", "RETENTION_MINUTES", "RING_SECONDS", "ZEEK_RESTART_SECONDS",
                "ZEEK_BIN", "DUMPCAP_BIN", "CAPTURE_INTERFACE"):
        monkeypatch.delenv(key, raising=False)
    filter_file = tmp_path / "filter"
    filter_file.write_text("not port 22\n")
    monkeypatch.setenv("CAPTURE_FILTER_FILE", str(filter_file))
    monkeypatch.setenv("ZEEK_DIR", str(tmp_path / "zeek"))
    return tmp_path


def make_manager(tmp_path, clock=None, module=cm):
    procs = []

    def popen(cmd, **kwargs):
        proc = FakeProc(cmd)
        procs.append(proc)
        return proc

    pcap_dir = tmp_path / "pcaps"
    pcap_dir.mkdir(exist_ok=True)
    m = module.CaptureManager(str(pcap_dir), str(tmp_path), popen=popen, clock=clock or Clock())
    m.shipper_grace_seconds = 0
    return m, procs


def by_name(procs, word):
    return [p for p in procs if any(word in str(part) for part in p.cmd)]


def add_part(m, capture_id, index, size=None, mtime=None):
    folder = m._dir(capture_id)
    path = os.path.join(folder, f"capture_{index:05d}_20261216100000.pcap")
    if size is None:
        shutil.copy(SAMPLE, path)
    else:
        with open(path, "wb") as f:
            f.write(b"\0" * size)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


class TestStartStop:
    def test_start_launches_dumpcap_zeek_and_the_shipper_with_the_filter(self, env):
        m, procs = make_manager(env)
        meta = m.start("gNB test", 600)
        assert meta["status"] == "running" and meta["name"] == "gNB test"
        assert meta["ends_at"] - meta["started"] == 600
        dumpcap = by_name(procs, "dumpcap")[0].cmd
        assert dumpcap[:3] == ["dumpcap", "-i", "any"]
        assert dumpcap[-2:] == ["-f", "not port 22"]
        assert "duration:3600" in dumpcap
        zeek = by_name(procs, "tuning.zeek")[0].cmd
        assert zeek[0] == "zeek" and zeek[-2:] == ["-f", "not port 22"]
        assert by_name(procs, "zeek_agent.py")
        status = m.status()
        assert status["capturing"] and status["current"]["id"] == meta["id"]
        assert status["mode"] == "on-demand"

    def test_defaults_and_limits(self, env, monkeypatch):
        monkeypatch.setenv("CAPTURE_DEFAULT_MINUTES", "5")
        monkeypatch.setenv("CAPTURE_MAX_MINUTES", "30")
        m, _ = make_manager(env)
        meta = m.start()
        assert meta["ends_at"] - meta["started"] == 300
        assert meta["name"].startswith("Capture ")
        m.stop()
        with pytest.raises(cm.CaptureError) as err:
            m.start("x", 31 * 60)
        assert err.value.status == 400
        with pytest.raises(cm.CaptureError):
            m.start("x", 59)
        with pytest.raises(cm.CaptureError):
            m.start("x", "ten")
        with pytest.raises(cm.CaptureError):
            m.start("x" * 81, 600)

    def test_one_capture_at_a_time(self, env):
        m, _ = make_manager(env)
        m.start("a", 600)
        with pytest.raises(cm.CaptureError) as err:
            m.start("b", 600)
        assert err.value.status == 409

    def test_stop_ends_the_processes_and_records_why(self, env):
        m, procs = make_manager(env)
        meta = m.start("a", 600)
        stopped = m.stop()
        assert stopped["status"] == "finished" and stopped["stop_reason"] == "stopped by user"
        assert all(p.poll() is not None for p in procs)
        assert not m.status()["capturing"]
        assert m.get(meta["id"])["stopped_at"] is not None
        with pytest.raises(cm.CaptureError) as err:
            m.stop()
        assert err.value.status == 409

    def test_continuous_mode_refuses_start_and_stop(self, env, monkeypatch):
        monkeypatch.setenv("CAPTURE_MODE", "continuous")
        m, procs = make_manager(env)
        m.recover()
        assert m.status()["capturing"] and m.status()["current"]["ends_at"] is None
        assert by_name(procs, "dumpcap")
        for call in (lambda: m.start("a", 600), m.stop):
            with pytest.raises(cm.CaptureError) as err:
                call()
            assert err.value.status == 409


class TestChecks:
    def test_duration_reached(self, env):
        clock = Clock()
        m, procs = make_manager(env, clock)
        meta = m.start("a", 120)
        clock.now += 121
        m.check()
        done = m.get(meta["id"])
        assert done["status"] == "finished" and done["stop_reason"] == "duration reached"
        assert done["stopped_at"] == meta["ends_at"]
        assert all(p.poll() is not None for p in procs)

    def test_size_limit_reached(self, env, monkeypatch):
        monkeypatch.setenv("CAPTURE_MAX_BYTES", "1000")
        m, _ = make_manager(env)
        meta = m.start("a", 600)
        add_part(m, meta["id"], 1, size=1200)
        m.check()
        assert m.get(meta["id"])["stop_reason"] == "size limit reached"
        assert m.get(meta["id"])["size_bytes"] == 1200

    def test_dumpcap_exit_fails_the_capture_with_its_log(self, env):
        m, procs = make_manager(env)
        meta = m.start("a", 600)
        with open(os.path.join(m._dir(meta["id"]), "dumpcap.log"), "w") as f:
            f.write("dumpcap: The capture session could not be initiated\n")
        by_name(procs, "dumpcap")[0].returncode = 2
        m.check()
        done = m.get(meta["id"])
        assert done["status"] == "failed"
        assert "could not be initiated" in done["stop_reason"]

    def test_dead_zeek_is_restarted(self, env):
        m, procs = make_manager(env)
        m.start("a", 600)
        by_name(procs, "tuning.zeek")[0].returncode = 1
        m.check()
        assert len(by_name(procs, "tuning.zeek")) == 2
        assert m.status()["capturing"]

    def test_filter_change_restarts_the_processes(self, env):
        m, procs = make_manager(env)
        m.start("a", 600)
        (env / "filter").write_text("not port 23")
        m.check()
        assert by_name(procs, "dumpcap")[-1].cmd[-1] == "not port 23"
        assert len(by_name(procs, "dumpcap")) == 2

    def test_zeek_logs_are_kept_aside_on_restart(self, env):
        m, _ = make_manager(env)
        zeek_dir = env / "zeek"
        zeek_dir.mkdir()
        (zeek_dir / "conn.log").write_text("old")
        m.start("a", 600)
        assert (zeek_dir / "conn.log.previous").read_text() == "old"
        assert not (zeek_dir / "conn.log").exists()


class TestRecoveryAndRetention:
    def _left_running(self, env, ends_in, clock):
        first, _ = make_manager(env, clock)
        meta = first.start("a", 600)
        meta_path = os.path.join(first._dir(meta["id"]), "capture.json")
        data = json.load(open(meta_path))
        data["ends_at"] = clock.now + ends_in
        json.dump(data, open(meta_path, "w"))
        return meta["id"]

    def test_resumes_a_capture_with_time_left(self, env):
        clock = Clock()
        capture_id = self._left_running(env, 300, clock)
        m, procs = make_manager(env, clock)
        m.recover()
        assert m.status()["current"]["id"] == capture_id
        assert by_name(procs, "dumpcap")

    def test_closes_a_capture_whose_time_passed(self, env):
        clock = Clock()
        capture_id = self._left_running(env, -10, clock)
        m, procs = make_manager(env, clock)
        m.recover()
        assert not m.status()["capturing"] and procs == []
        assert m.get(capture_id)["stop_reason"] == "ended while the sensor was down"

    def test_finished_captures_are_deleted_after_retention(self, env, monkeypatch):
        monkeypatch.setenv("RETENTION_MINUTES", "60")
        clock = Clock()
        m, _ = make_manager(env, clock)
        old = m.start("old", 600)
        m.stop()
        clock.now += 1800
        recent = m.start("recent", 600)
        m.stop()
        clock.now += 2000
        m.check()
        assert m.get(old["id"]) is None
        assert m.get(recent["id"]) is not None

    def test_continuous_keeps_the_newest_file(self, env, monkeypatch):
        monkeypatch.setenv("CAPTURE_MODE", "continuous")
        monkeypatch.setenv("RETENTION_MINUTES", "60")
        clock = Clock()
        m, _ = make_manager(env, clock)
        m.recover()
        capture_id = m.status()["current"]["id"]
        old = add_part(m, capture_id, 1, size=10, mtime=clock.now - 7200)
        newest = add_part(m, capture_id, 2, size=10, mtime=clock.now - 7000)
        m.check()
        assert not os.path.exists(old) and os.path.exists(newest)

    def test_ids_are_validated(self, env):
        m, _ = make_manager(env)
        assert m.get("../etc") is None
        assert m.get("20261216-100000") is None


# ── HTTP endpoints in pcap_server.py ─────────────────────────────────────────


@pytest.fixture()
def server(monkeypatch, env):
    monkeypatch.setenv("SECRET_TOKEN", TOKEN["X-Internal-Token"])
    real_makedirs = os.makedirs
    monkeypatch.setattr(os, "makedirs", lambda *a, **k: None)
    module = _load("sensor_pcap_server_capture", "pcap_server.py")
    monkeypatch.setattr(os, "makedirs", real_makedirs)
    # The server's own copy of capture_manager, so its CaptureError is caught.
    m, procs = make_manager(env, module=module.capture_manager)
    monkeypatch.setattr(module, "PCAP_DIR", m.pcap_dir)
    monkeypatch.setattr(module, "_manager", m)
    yield module, m
    sys.modules.pop("sensor_pcap_server_capture", None)


class TestEndpoints:
    def test_token_required(self, server):
        module, _ = server
        assert module.app.test_client().get("/capture/status").status_code == 401

    def test_start_status_stop_list(self, server):
        module, _ = server
        client = module.app.test_client()
        res = client.post("/capture/start", json={"name": "t", "duration_seconds": 120}, headers=TOKEN)
        assert res.status_code == 201
        capture_id = res.get_json()["id"]
        assert client.post("/capture/start", json={}, headers=TOKEN).status_code == 409
        status = client.get("/capture/status", headers=TOKEN).get_json()
        assert status["capturing"] and status["limits"]["max_bytes"] == 2 * 1024 ** 3
        assert client.post("/capture/stop", headers=TOKEN).get_json()["status"] == "finished"
        listed = client.get("/capture/list", headers=TOKEN).get_json()["captures"]
        assert [c["id"] for c in listed] == [capture_id]

    def test_bad_input_is_400(self, server):
        module, _ = server
        res = module.app.test_client().post(
            "/capture/start", json={"duration_seconds": 5}, headers=TOKEN)
        assert res.status_code == 400

    def test_download_single_file(self, server):
        module, m = server
        client = module.app.test_client()
        meta = m.start("my run", 600)
        add_part(m, meta["id"], 1)
        m.stop()
        res = client.get(f"/capture/{meta['id']}/download", headers=TOKEN)
        assert res.status_code == 200
        assert res.data == open(SAMPLE, "rb").read()
        assert res.headers["Content-Disposition"].endswith(f"my_run_{meta['id']}.pcap")

    def test_download_unknown_or_empty(self, server):
        module, m = server
        client = module.app.test_client()
        assert client.get("/capture/20990101-000000/download", headers=TOKEN).status_code == 404
        meta = m.start("empty", 600)
        assert client.get(f"/capture/{meta['id']}/download", headers=TOKEN).status_code == 404

    @pytest.mark.integration
    @pytest.mark.skipif(shutil.which("mergecap") is None, reason="needs mergecap on PATH")
    def test_download_merges_several_files(self, server, tmp_path):
        module, m = server
        meta = m.start("two", 600)
        add_part(m, meta["id"], 1)
        add_part(m, meta["id"], 2)
        m.stop()
        res = module.app.test_client().get(f"/capture/{meta['id']}/download", headers=TOKEN)
        assert res.status_code == 200
        assert len(res.data) > os.path.getsize(SAMPLE)

    def test_get_pcap_sees_capture_files(self, server):
        module, m = server
        meta = m.start("a", 600)
        add_part(m, meta["id"], 1)
        assert module._capture_files() == m.parts(meta["id"])
