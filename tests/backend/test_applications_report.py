"""Unit tests for application identification (applications_report.py) on
made-up packet-table rows; the real captures are covered by the
applications__* snapshots in test_characterization.py."""
import json
import os
import sys

import pytest

_SERVER_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "server"))
if _SERVER_DIR not in sys.path:
    sys.path.insert(0, _SERVER_DIR)

import applications_report  # noqa: E402
from applications_report import registrable_domain  # noqa: E402

PC, SERVER, DNS_SERVER = "10.16.0.50", "151.101.1.1", "10.16.0.1"
GNB, UPF, UE = "10.0.0.2", "10.0.0.3", "10.45.0.7"


def frame(t, src, dst, protocols, length=100, **fields):
    values = {name: "" for name in applications_report.FIELDS}
    values.update({"frame.time_epoch": str(t), "frame.len": str(length), "frame.protocols": protocols,
                   "ip.src": src, "ip.dst": dst})
    values.update(fields)
    return values


def tls(t, src, dst, sport, dport, length=100, sni=""):
    return frame(t, src, dst, "eth:ethertype:ip:tcp:tls", length,
                 **{"tcp.srcport": str(sport), "tcp.dstport": str(dport),
                    "tls.handshake.extensions_server_name": sni})


@pytest.fixture
def build(monkeypatch):
    def run(rows, roles=None):
        monkeypatch.setattr(applications_report.packet_table, "row_dicts", lambda pcap, fields: iter(rows))
        return applications_report.build("capture.pcap", roles)
    return run


@pytest.mark.parametrize("name, domain", [
    ("www.some-site.org", "some-site.org"),
    ("news.bbc.co.uk", "bbc.co.uk"),
    ("example.com", "example.com"),
    ("localhost", "localhost"),
])
def test_registrable_domain(name, domain):
    assert registrable_domain(name) == domain


def test_server_name_names_the_flow_and_the_longest_suffix_wins(build):
    report, warnings = build([
        tls(1.0, PC, SERVER, 50000, 443, 300, sni="audio-ak.spotifycdn.com"),
        tls(1.1, SERVER, PC, 443, 50000, 1500),
        tls(2.0, PC, SERVER, 50001, 443, 200, sni="teams.microsoft.com"),
        tls(3.0, PC, SERVER, 50002, 443, 200, sni="www.microsoft.com"),
    ])
    assert warnings == []
    apps = {a["application"]: a for a in report["applications"]}
    assert apps["Spotify"]["category"] == "Music & audio"
    assert apps["Spotify"]["bytes"] == 1800 and apps["Spotify"]["identified_by"] == {"server name": 1}
    assert apps["Microsoft 365"]["category"] == "Collaboration & office"   # teams.microsoft.com
    assert apps["Microsoft"]["category"] == "Cloud & CDN"                  # microsoft.com
    (spotify_flow,) = [f for f in report["flows"] if f.get("application") == "Spotify"]
    assert (spotify_flow["client"], spotify_flow["server"], spotify_flow["server_port"]) == (PC, SERVER, 443)
    assert spotify_flow["server_name"] == "audio-ak.spotifycdn.com"


def test_unknown_name_becomes_its_domain(build):
    report, _ = build([tls(1.0, PC, SERVER, 50000, 443, sni="cdn.some-site.org")])
    (app,) = report["applications"]
    assert (app["application"], app["category"]) == ("some-site.org", "Unknown")


def test_dns_answer_names_a_flow_without_server_name(build):
    report, _ = build([
        frame(0.5, DNS_SERVER, PC, "eth:ethertype:ip:udp:dns",
              **{"udp.srcport": "53", "udp.dstport": "40000", "dns.flags.response": "1",
                 "dns.qry.name": "open.spotify.com", "dns.a": SERVER}),
        tls(1.0, SERVER, PC, 443, 50000, 900),   # mid-session: server packet first
    ])
    apps = {a["application"]: a for a in report["applications"]}
    assert apps["DNS"]["category"] == "Network services"
    assert apps["Spotify"]["identified_by"] == {"dns": 1}
    (flow,) = [f for f in report["flows"] if f.get("application") == "Spotify"]
    assert (flow["client"], flow["server"]) == (PC, SERVER)   # well-known port side is the server


def test_http_host_that_is_an_address_is_not_a_name(build):
    report, _ = build([frame(1.0, PC, SERVER, "eth:ethertype:ip:tcp:http",
                             **{"tcp.srcport": "50000", "tcp.dstport": "5555", "http.host": "10.16.0.81:5555"})])
    assert report["applications"][0]["application"] == "Unknown (HTTP)"


def test_protocols_and_ports(build):
    report, _ = build([
        frame(1.0, PC, "10.16.0.9", "eth:ethertype:ip:tcp:ssh", **{"tcp.srcport": "50000", "tcp.dstport": "22"}),
        frame(2.0, PC, "10.16.0.9", "eth:ethertype:ip:tcp", **{"tcp.srcport": "50001", "tcp.dstport": "7070"}),
        frame(3.0, PC, "10.16.0.9", "eth:ethertype:ip:udp", **{"udp.srcport": "50002", "udp.dstport": "9999"}),
        # An idle SCTP association: the AMF (port 38412) sent the first packet.
        frame(4.0, "10.16.0.82", "10.16.0.83", "eth:ethertype:ip:sctp",
              **{"sctp.srcport": "38412", "sctp.dstport": "48144"}),
    ])
    apps = {a["application"]: a["category"] for a in report["applications"]}
    assert apps == {"SSH": "Remote access", "AnyDesk": "Remote access", "Unknown (UDP)": "Unknown",
                    "NGAP": "5G core & O-RAN"}
    (ngap,) = [f for f in report["flows"] if f.get("application") == "NGAP"]
    assert (ngap["server"], ngap["server_port"], ngap["identified_by"]) == ("10.16.0.82", 38412, "port")
    assert report["totals"]["identified_flows"] == 3


def test_ue_traffic_keeps_only_categories(build):
    """A tunnelled flow is UE traffic: the tunnel is listed as GTP-U, the
    flow inside it only by category, with no name or server address."""
    tunnelled = frame(1.0, f"{GNB},{UE}", f"{UPF},{SERVER}", "eth:ethertype:ip:udp:gtp:ip:tcp:tls", 400,
                      **{"udp.srcport": "2152", "udp.dstport": "2152", "tcp.srcport": "50000",
                         "tcp.dstport": "443", "tls.handshake.extensions_server_name": "www.netflix.com"})
    report, _ = build([tunnelled])
    assert [a["application"] for a in report["applications"]] == ["5G user plane (GTP-U)"]
    categories = {c["category"]: c for c in report["categories"]}
    assert categories["Video streaming"]["ue_flows"] == 1 and categories["Video streaming"]["ue_bytes"] == 400
    ue_flow = next(f for f in report["flows"] if f.get("ue"))
    assert ue_flow["client"] == UE and ue_flow["category"] == "Video streaming" and ue_flow["tunnelled"]
    assert "application" not in ue_flow and "server" not in ue_flow and "server_name" not in ue_flow
    ue_entry = next(e for e in report["ips"] if e["ue"])
    assert ue_entry == {"ip": UE, "ue": True, "flows": 1, "bytes": 400,
                        "categories": [{"category": "Video streaming", "flows": 1, "bytes": 400}]}
    assert SERVER not in {e["ip"] for e in report["ips"]}
    assert "netflix" not in json.dumps(report).lower()
    assert report["totals"]["ue_flows"] == 1


def test_role_ue_outside_a_tunnel_is_ue_traffic(build):
    report, _ = build([tls(1.0, UE, SERVER, 50000, 443, sni="www.youtube.com")], roles={UE: "UE"})
    assert report["applications"] == []
    assert report["ips"][0]["ip"] == UE and report["ips"][0]["ue"] is True
    assert "youtube" not in json.dumps(report).lower()


def test_ipv6_and_non_ip_frames_are_only_counted(build):
    report, _ = build([
        frame(1.0, "", "", "eth:ethertype:ipv6:udp:mdns"),
        frame(2.0, "", "", "eth:llc:stp"),
    ])
    assert report["totals"]["ipv6_frames"] == 1 and report["totals"]["other_frames"] == 1
    assert report["flows"] == []


def test_limits(build, monkeypatch):
    monkeypatch.setattr(applications_report, "MAX_IPS", 2)
    monkeypatch.setattr(applications_report, "MAX_FLOWS", 1)
    report, warnings = build([tls(i, f"10.0.9.{i}", SERVER, 50000, 443, 100 * i, sni="a.org") for i in range(1, 4)])
    assert len(report["ips"]) == 2 and len(report["flows"]) == 1
    assert report["flows"][0]["bytes"] == 300   # the largest flow
    assert report["truncated"] == {"ips": True, "flows": True}
    assert len(warnings) == 2
    assert report["totals"]["flows"] == 3


# ── Rules ──────────────────────────────────────────────────────────────────


def test_the_rules_file_is_consistent():
    with open(applications_report.RULES_PATH, encoding="utf-8") as f:
        rules = json.load(f)
    categories = set(rules["categories"])
    assert len(categories) == 12
    for section in ("domains", "protocols", "ports"):
        for entry in rules[section]:
            assert entry["category"] in categories, entry
    suffixes = [d["suffix"] for d in rules["domains"]]
    assert len(suffixes) == len(set(suffixes))
    warnings = []
    applications_report.load_rules(warnings)
    assert warnings == []


def test_extra_rules_file_wins_and_bad_entries_are_skipped(build, monkeypatch, tmp_path):
    extra = tmp_path / "rules.json"
    extra.write_text(json.dumps({
        "domains": [{"suffix": "spotify.com", "application": "Lab radio", "category": "Video streaming"},
                    {"suffix": "bad.example", "application": "Bad", "category": "No such category"},
                    {"application": "No suffix", "category": "Gaming"}],
        "ports": [{"transport": "tcp", "port": "80", "application": "Port as text", "category": "Gaming"}],
    }), encoding="utf-8")
    monkeypatch.setenv("APP_RULES_FILE", str(extra))
    report, warnings = build([tls(1.0, PC, SERVER, 50000, 443, sni="open.spotify.com")])
    assert report["applications"][0]["application"] == "Lab radio"
    assert warnings == ["3 application rules were skipped (missing fields or an unknown category)."]


def test_unreadable_extra_rules_file_falls_back(build, monkeypatch, tmp_path):
    monkeypatch.setenv("APP_RULES_FILE", str(tmp_path / "missing.json"))
    report, warnings = build([tls(1.0, PC, SERVER, 50000, 443, sni="open.spotify.com")])
    assert report["applications"][0]["application"] == "Spotify"
    assert "could not be read" in warnings[0]
