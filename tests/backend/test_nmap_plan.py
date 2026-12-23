"""
The sensor's Nmap scans (Host Files/nmap_plan.py and pcap_server.py's
/run-nmap-async): profiles, the custom options, Service addresses scanned with
a connect scan, the size limit and the merging of several runs. Nmap itself
is faked.
"""
import importlib.util
import os
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

_HOST_FILES = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "Host Files")
)
TOKEN = {"X-Internal-Token": "sensor-test-token"}


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HOST_FILES, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, _HOST_FILES)
plan_mod = _load("sensor_nmap_plan", "nmap_plan.py")


@pytest.fixture()
def sensor(monkeypatch, tmp_path):
    monkeypatch.setenv("SECRET_TOKEN", TOKEN["X-Internal-Token"])
    monkeypatch.setattr(os, "makedirs", lambda *a, **k: None)
    module = _load("sensor_pcap_server_nmap", "pcap_server.py")
    monkeypatch.undo()
    module._scan_result.update({"status": "idle", "message": "", "results": []})
    return module


def xml(*hosts):
    """Nmap XML for [(ip, state, [(port, protocol, state, service, version)])]."""
    out = ["<nmaprun>"]
    for ip, state, ports in hosts:
        out.append(f'<host><status state="{state}"/><address addr="{ip}"/><ports>')
        for port, proto, pstate, service, version in ports:
            out.append(
                f'<port protocol="{proto}" portid="{port}"><state state="{pstate}"/>'
                f'<service name="{service}" product="{version}"/></port>'
            )
        out.append("</ports></host>")
    out.append("</nmaprun>")
    return "".join(out)


class FakeNmap:
    def __init__(self, outputs=None, returncode=0, stderr=""):
        self.commands = []
        self.outputs = list(outputs or [])
        self.returncode = returncode
        self.stderr = stderr

    def __call__(self, cmd, capture_output=True, text=True, timeout=None):
        self.commands.append(cmd)
        stdout = self.outputs.pop(0) if self.outputs else xml()
        return SimpleNamespace(stdout=stdout, stderr=self.stderr, returncode=self.returncode)


def start(sensor, monkeypatch, body, fake=None):
    fake = fake or FakeNmap()
    monkeypatch.setattr(sensor.subprocess, "run", fake)
    res = sensor.app.test_client().post("/run-nmap-async", json=body, headers=TOKEN)
    if res.status_code == 202:
        end = time.time() + 5
        while sensor._scan_result["status"] == "running" and time.time() < end:
            time.sleep(0.01)
    return res, fake


class TestPlan:
    @pytest.mark.parametrize("spec, count", [("22", 1), ("22,80", 2), ("1-1024", 1024),
                                             ("7777,30000-32767", 2769)])
    def test_count_ports(self, spec, count):
        assert plan_mod.count_ports(spec) == count

    @pytest.mark.parametrize("spec", ["", "22;rm", "0", "70000", "80-22", "22,", "U:53", "1-2-3"])
    def test_bad_ports(self, spec):
        with pytest.raises(plan_mod.PlanError):
            plan_mod.count_ports(spec)

    def test_hosts_of_a_range(self):
        assert plan_mod.count_hosts("10.0.0.0/24") == 256
        assert plan_mod.count_hosts("10.0.0.1") == 1
        assert plan_mod.count_hosts("amf.local") == 1

    def test_existing_profiles_are_unchanged(self):
        for profile, args in [("fast", ["-F"]), ("deep", ["-sV"]),
                              ("vuln", ["-sV", "--script", "vulners", "-p", "1-10000"])]:
            runs, _ = plan_mod.plan(["10.0.0.1"], [], profile)
            assert [r.command() for r in runs] == [["nmap", "-oX", "-"] + args + ["10.0.0.1"]]

    def test_5g_profile(self):
        runs, skipped = plan_mod.plan(["10.0.0.1"], [], "5g")
        assert [r.args for r in runs] == [
            ["-Pn", "-sV"],
            ["-Pn", "-sV", "-p", "7777,30000-32767"],
            ["-Pn", "-sU", "-sY", "-p", "U:53,2123,2152,8805,S:36421,36422,38412,38472"],
        ]
        assert plan_mod.probes(runs) == 1000 + 2769 + 8
        assert not skipped

    def test_services_get_tcp_connect_runs_only(self):
        runs, skipped = plan_mod.plan(["10.0.0.1"], ["10.96.0.10"], "5g")
        service_runs = [r for r in runs if r.targets == ["10.96.0.10"]]
        assert [r.args for r in service_runs] == [
            ["-sT", "-Pn", "-sV"],
            ["-sT", "-Pn", "-sV", "-p", "7777,30000-32767"],
        ]
        assert skipped

    def test_only_services(self):
        runs, _ = plan_mod.plan([], ["10.96.0.10"], "deep")
        assert [r.command() for r in runs] == [["nmap", "-oX", "-", "-sT", "-Pn", "-sV", "10.96.0.10"]]

    def test_custom(self):
        runs, _ = plan_mod.plan(["10.0.0.1"], [], "custom", {
            "scan_type": "udp", "ports": "53,8805", "skip_discovery": True,
            "version_detection": True})
        assert runs[0].args == ["-sU", "-p", "53,8805", "-Pn", "-sV"]
        assert runs[0].probes() == 2

    def test_custom_defaults_to_a_syn_scan_of_the_top_ports(self):
        runs, _ = plan_mod.plan(["10.0.0.1"], [], "custom", {})
        assert runs[0].args == ["-sS"] and runs[0].ports == 1000

    def test_custom_connect_scan_of_a_service(self):
        runs, _ = plan_mod.plan([], ["10.96.0.10"], "custom", {"scan_type": "tcp-syn", "ports": "80"})
        assert runs[0].args == ["-sT", "-Pn", "-p", "80"]

    def test_udp_custom_on_services_only_is_refused(self):
        with pytest.raises(plan_mod.PlanError, match="Nothing to scan"):
            plan_mod.plan([], ["10.96.0.10"], "custom", {"scan_type": "udp"})

    @pytest.mark.parametrize("profile, options, message", [
        ("deep", {"ports": "22"}, "only for the custom profile"),
        ("custom", {"scan_type": "xmas"}, "scan_type"),
        ("custom", {"skip_discovery": "yes"}, "skip_discovery"),
        ("custom", {"ports": "22;ls"}, "ports"),
        ("aggressive", {}, "Invalid profile"),
    ])
    def test_bad_requests(self, profile, options, message):
        with pytest.raises(plan_mod.PlanError, match=message):
            plan_mod.plan(["10.0.0.1"], [], profile, options)

    def test_size_limit(self, monkeypatch):
        runs, _ = plan_mod.plan(["10.0.0.0/16"], [], "deep")
        with pytest.raises(plan_mod.PlanError, match="65,536,000 host-port probes"):
            plan_mod.check_size(runs)
        monkeypatch.setenv("SCAN_MAX_PROBES", "100000000")
        assert plan_mod.check_size(runs) == 65536000

    def test_256_targets_fit_the_5g_profile(self):
        targets = [f"10.0.{i // 250}.{i % 250 + 1}" for i in range(256)]
        runs, _ = plan_mod.plan(targets, [], "5g")
        assert plan_mod.check_size(runs) < plan_mod.max_probes()

    def test_merge(self):
        tcp = [{"host": "10.0.0.1", "hostname": None, "state": "down", "ports": []},
               {"host": "10.0.0.2", "hostname": "amf", "state": "up",
                "ports": [{"port": 7777, "protocol": "tcp", "state": "open", "version": ""}]}]
        extra = [{"host": "10.0.0.1", "hostname": "upf", "state": "up",
                  "ports": [{"port": 2152, "protocol": "udp", "state": "open|filtered"}]},
                 {"host": "10.0.0.2", "hostname": None, "state": "up",
                  "ports": [{"port": 7777, "protocol": "tcp", "state": "open",
                             "version": "nghttp2"}]}]
        merged = plan_mod.merge([tcp, extra])
        assert merged[0] == {"host": "10.0.0.1", "hostname": "upf", "state": "up",
                             "ports": [{"port": 2152, "protocol": "udp", "state": "open|filtered"}]}
        assert merged[1]["hostname"] == "amf"
        assert merged[1]["ports"] == [{"port": 7777, "protocol": "tcp", "state": "open",
                                       "version": "nghttp2"}]

    @pytest.mark.parametrize("protocol, state, kept", [
        ("tcp", "open", True), ("tcp", "open|filtered", False), ("tcp", "closed", False),
        ("udp", "open|filtered", True), ("sctp", "open|filtered", True), ("udp", "closed", False),
    ])
    def test_keep_port(self, protocol, state, kept):
        assert plan_mod.keep_port(protocol, state) is kept


class TestRoute:
    def test_deep_scan_as_before(self, sensor, monkeypatch):
        res, fake = start(sensor, monkeypatch, {"targets": ["10.0.0.1"]}, FakeNmap([
            xml(("10.0.0.1", "up", [(22, "tcp", "open", "ssh", "OpenSSH")]))]))
        assert res.status_code == 202
        assert fake.commands == [["nmap", "-oX", "-", "-sV", "10.0.0.1"]]
        assert sensor._scan_result["status"] == "completed"
        assert sensor._scan_result["results"][0]["ports"][0]["port"] == 22

    def test_5g_scan_merges_three_runs(self, sensor, monkeypatch):
        res, fake = start(sensor, monkeypatch, {"targets": ["10.0.0.1"], "profile": "5g"}, FakeNmap([
            xml(("10.0.0.1", "up", [(22, "tcp", "open", "ssh", "")])),
            xml(("10.0.0.1", "up", [(7777, "tcp", "open", "http", "nghttp2"),
                                    (30080, "tcp", "filtered", "", "")])),
            xml(("10.0.0.1", "up", [(8805, "udp", "open|filtered", "pfcp", ""),
                                    (38412, "sctp", "open", "ngap", ""),
                                    (53, "udp", "closed", "domain", "")])),
        ]))
        assert res.status_code == 202 and len(fake.commands) == 3
        ports = [(p["port"], p["protocol"], p["state"])
                 for p in sensor._scan_result["results"][0]["ports"]]
        assert ports == [(38412, "sctp", "open"), (22, "tcp", "open"), (7777, "tcp", "open"),
                         (8805, "udp", "open|filtered")]

    def test_services_are_connect_scanned(self, sensor, monkeypatch):
        res, fake = start(sensor, monkeypatch,
                          {"targets": ["10.0.0.1"], "connect_targets": ["10.96.0.10"]})
        assert res.status_code == 202
        assert fake.commands == [["nmap", "-oX", "-", "-sV", "10.0.0.1"],
                                 ["nmap", "-oX", "-", "-sT", "-Pn", "-sV", "10.96.0.10"]]

    def test_udp_skipped_for_services_is_in_the_message(self, sensor, monkeypatch):
        start(sensor, monkeypatch, {"targets": ["10.0.0.1"], "connect_targets": ["10.96.0.10"],
                                    "profile": "5g"})
        assert "not scanned for UDP/SCTP" in sensor._scan_result["message"]

    def test_custom_scan(self, sensor, monkeypatch):
        res, fake = start(sensor, monkeypatch, {
            "target": "10.0.0.0/30", "profile": "custom", "scan_type": "sctp",
            "ports": "38412", "skip_discovery": True})
        assert res.status_code == 202
        assert fake.commands == [["nmap", "-oX", "-", "-sY", "-p", "38412", "-Pn", "10.0.0.0/30"]]

    @pytest.mark.parametrize("body, message", [
        ({}, "must be present"),
        ({"target": "10.0.0.1", "targets": ["10.0.0.2"]}, "not both"),
        ({"targets": []}, "non-empty"),
        ({"targets": ["10.0.0.1;ls"]}, "Invalid target"),
        ({"connect_targets": "10.96.0.10"}, "non-empty array"),
        ({"target": "10.0.0.1", "profile": "deep", "ports": "22"}, "only for the custom profile"),
        ({"target": "10.0.0.0/8"}, "too large"),
    ])
    def test_bad_requests_are_400(self, sensor, monkeypatch, body, message):
        res, fake = start(sensor, monkeypatch, body)
        assert res.status_code == 400
        assert message in res.get_json()["message"]
        assert fake.commands == []

    def test_nmap_error_is_reported(self, sensor, monkeypatch):
        fake = FakeNmap(["", ""], returncode=1,
                        stderr="You requested a scan type which requires root privileges.\nQUITTING!")
        start(sensor, monkeypatch, {"target": "10.0.0.1", "profile": "custom", "scan_type": "udp"},
              fake)
        assert sensor._scan_result["status"] == "error"
        assert sensor._scan_result["message"] == (
            "Nmap failed: You requested a scan type which requires root privileges. QUITTING!")

    def test_timeout_covers_all_runs(self, sensor, monkeypatch):
        monkeypatch.setenv("SCAN_TIMEOUT_MINUTES", "0")
        start(sensor, monkeypatch, {"target": "10.0.0.1", "profile": "5g"})
        assert sensor._scan_result == {"status": "error", "message": "Scan timed out.", "results": []}

    def test_timeout_from_nmap(self, sensor, monkeypatch):
        def slow(cmd, **kwargs):
            raise subprocess.TimeoutExpired(cmd, kwargs.get("timeout"))
        start(sensor, monkeypatch, {"target": "10.0.0.1"}, slow)
        assert sensor._scan_result["message"] == "Scan timed out."
