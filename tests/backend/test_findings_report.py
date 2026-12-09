"""Unit tests for the security findings (findings_report.py), on made-up
packet-table rows run through the signalling pass. The real captures are
covered by the findings__* snapshots in test_characterization.py."""
import os
import sys

import pytest

_SERVER_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "server"))
if _SERVER_DIR not in sys.path:
    sys.path.insert(0, _SERVER_DIR)

import findings_report  # noqa: E402
import signalling_report  # noqa: E402
from test_signalling_report import (  # noqa: E402
    AMF, DL_NAS, ERROR_INDICATION, GNB, INITIAL_UE, NG_SETUP, REGISTRATION_REQUEST, RIC,
    SMF, UL_NAS, http2, mm, ngap, row,
)

SECURITY_MODE_COMMAND, IDENTITY_RESPONSE = "0x5d", "0x5c"
AUTH_REJECT, AUTH_FAILURE = "0x58", "0x59"
NULL_SUCI = {"nas-5gs.mm.suci.supi_fmt": "0", "nas-5gs.mm.suci.scheme_id": "0",
             "nas-5gs.mm.suci.msin": "0000000001", "e212.mcc": "001", "e212.mnc": "1"}


@pytest.fixture
def findings(monkeypatch):
    """findings(rows, roles) runs the signalling pass on rows and returns the findings report."""
    def run(rows, roles=None):
        monkeypatch.setattr(signalling_report.packet_table, "row_dicts",
                            lambda pcap, fields: iter(rows if fields is signalling_report.FIELDS else []))
        monkeypatch.setattr(signalling_report.ueAnalysis, "ue_addresses", lambda rows: {})
        report, warnings = findings_report.build("capture.pcap", roles)
        return report, warnings
    return run


def by_rule(report):
    return {f["rule"]: f for f in report["findings"]}


def security_mode(t, ran_id, enc, ip):
    message = ngap(t, AMF, GNB, DL_NAS, ran_id=ran_id, uplink=False, **mm("0", SECURITY_MODE_COMMAND))
    message.update({"nas-5gs.mm.nas_sec_algo_enc": enc, "nas-5gs.mm.nas_sec_algo_ip": ip})
    return message


def test_null_algorithms_name_the_ue_and_its_imsi(findings):
    registration = ngap(1.0, GNB, AMF, INITIAL_UE, ran_id="7", **mm("0", REGISTRATION_REQUEST))
    registration.update(NULL_SUCI)
    report, warnings = findings([registration, security_mode(1.1, "7", "0", "0")])
    found = by_rule(report)
    assert set(found) == {"imsi_in_clear", "nas_null_integrity", "nas_null_ciphering"}
    assert [f["severity"] for f in report["findings"]] == ["high", "high", "medium"]
    target = {"ue": "UE #1", "gnb": GNB, "amf": AMF, "imsi": "001010000000001"}
    assert all(f["target"] == target for f in report["findings"])
    assert found["nas_null_integrity"]["evidence"] == [
        {"time": 1.1, "message": "Security mode command (5G-EA0, 5G-IA0)"}]
    assert found["imsi_in_clear"]["evidence"][0]["message"] == "Registration request (null-scheme SUCI)"
    assert report["totals"]["by_severity"] == {"high": 2, "medium": 1, "low": 0}
    assert warnings == []


def test_real_algorithms_and_concealed_suci_give_nothing(findings):
    registration = ngap(1.0, GNB, AMF, INITIAL_UE, ran_id="7", **mm("0", REGISTRATION_REQUEST))
    registration.update({**NULL_SUCI, "nas-5gs.mm.suci.scheme_id": "1"})
    report, _ = findings([registration, security_mode(1.1, "7", "2", "2")])
    assert report["findings"] == []
    assert report["totals"]["findings"] == 0


def test_identity_response_reveals_imei_and_imsi(findings):
    imei = ngap(1.0, GNB, AMF, UL_NAS, ran_id="7", **mm("0", IDENTITY_RESPONSE))
    imei.update({"nas-5gs.mm.type_id": "3", "nas-5gs.mm.imei": "356938035643809"})
    imsi = ngap(2.0, GNB, AMF, UL_NAS, ran_id="7", **mm("0", IDENTITY_RESPONSE))
    imsi.update({**NULL_SUCI, "nas-5gs.mm.type_id": "1"})
    concealed = ngap(3.0, GNB, AMF, UL_NAS, ran_id="7", **mm("0", IDENTITY_RESPONSE))
    concealed.update({**NULL_SUCI, "nas-5gs.mm.suci.scheme_id": "2", "nas-5gs.mm.type_id": "1"})
    report, _ = findings([imei, imsi, concealed])
    (finding,) = report["findings"]
    assert finding["rule"] == "identity_in_clear" and finding["severity"] == "medium"
    assert finding["details"] == {"IMEI": 1, "IMSI (null-scheme SUCI)": 1}
    assert "imsi_in_clear" not in by_rule(report)  # an Identity Response is its own rule


def test_authentication_failures_need_three(findings):
    two = [ngap(t, AMF, GNB, DL_NAS, ran_id="7", uplink=False, **mm("0", AUTH_REJECT)) for t in (1.0, 2.0)]
    report, _ = findings(two)
    assert report["findings"] == []
    third = ngap(3.0, GNB, AMF, UL_NAS, ran_id="7", **mm("0", AUTH_FAILURE))
    report, _ = findings(two + [third])
    (finding,) = report["findings"]
    assert (finding["rule"], finding["count"], finding["target"]["ue"]) == ("authentication_failures", 3, "UE #1")


def test_setup_failure_and_error_indications(findings):
    e2 = "eth:ethertype:ip:sctp:e2ap"
    rows = [
        ngap(1.0, GNB, AMF, NG_SETUP),
        ngap(1.1, AMF, GNB, NG_SETUP, pdu="2", uplink=False),
        row(2.0, GNB, RIC, e2, **{"e2ap.procedureCode": "1", "e2ap.E2AP_PDU": "0"}),
        row(2.1, RIC, GNB, e2, **{"e2ap.procedureCode": "1", "e2ap.E2AP_PDU": "2"}),
    ] + [ngap(3.0 + i, AMF, GNB, ERROR_INDICATION, uplink=False) for i in range(9)]
    report, _ = findings(rows)
    setups = [f for f in report["findings"] if f["rule"] == "setup_failure"]
    assert [(f["target"], f["details"]) for f in setups] == [
        ({"src": GNB, "dst": AMF}, {"NG Setup": 1}), ({"src": GNB, "dst": RIC}, {"E2 Setup": 1})]
    assert "ngap_error_indications" not in by_rule(report)  # 9 < 10

    rows.append(ngap(20.0, GNB, AMF, ERROR_INDICATION))
    found = by_rule(findings(rows)[0])
    assert found["ngap_error_indications"]["count"] == 10
    assert found["ngap_error_indications"]["target"] == {"src": GNB, "dst": AMF}


def test_sbi_rules(findings):
    rows = [
        http2(1.0, AMF, SMF, "4", "1", "1", method="GET", path="/nudm-sdm/v2/imsi-001010000000001/am-data"),
        http2(1.1, SMF, AMF, "4", "1", "1", status="403"),
        http2(1.2, AMF, SMF, "4", "3", "1", method="GET", path="/nudm-sdm/v2/imsi-001010000000002/am-data"),
        http2(2.0, GNB, SMF, "5", "1", "1", method="POST", path="/nsmf-pdusession/v1/sm-contexts"),
        http2(3.0, "127.0.0.1", SMF, "6", "1", "1", method="POST", path="/nsmf-pdusession/v1/sm-contexts"),
    ]
    report, _ = findings(rows, roles={AMF: "AMF", SMF: "SMF", GNB: "gNB"})
    found = {}
    for f in report["findings"]:
        found.setdefault(f["rule"], []).append(f)
    assert [f["target"] for f in found["sbi_from_non_nf"]] == [{"src": GNB, "dst": SMF, "src_role": "gNB"}]
    assert found["sbi_from_non_nf"][0]["severity"] == "high"
    (refused,) = found["sbi_refused"]
    assert refused["target"] == {"src": AMF, "dst": SMF} and refused["details"] == {"HTTP 403": 1}
    assert refused["evidence"][0]["message"] == "HTTP 403 to GET /nudm-sdm/v2/{supi}/am-data"
    (subscriber,) = found["sbi_subscriber_id"]
    assert subscriber["count"] == 2 and subscriber["details"] == {"distinct identifiers": 2}
    assert {tuple(f["target"].values()) for f in found["sbi_cleartext"]} == {
        (AMF, SMF), (GNB, SMF), ("127.0.0.1", SMF)}
    assert "001010000000001" not in str(report)  # templated paths only, no identifiers


def test_without_roles_the_caller_rule_is_skipped(findings):
    report, _ = findings([http2(1.0, GNB, SMF, "5", "1", "1", method="POST",
                                path="/nsmf-pdusession/v1/sm-contexts")])
    assert set(by_rule(report)) == {"sbi_cleartext"}


def test_findings_are_capped_most_severe_first(findings, monkeypatch):
    monkeypatch.setattr(findings_report, "MAX_FINDINGS", 2)
    registration = ngap(1.0, GNB, AMF, INITIAL_UE, ran_id="7", **mm("0", REGISTRATION_REQUEST))
    registration.update(NULL_SUCI)
    rows = [registration] + [
        http2(2.0 + i, f"10.0.2.{i}", SMF, str(i), "1", "1", method="GET", path="/nsmf-x/v1/y")
        for i in range(3)]
    report, warnings = findings(rows)
    assert [f["rule"] for f in report["findings"]] == ["imsi_in_clear", "sbi_cleartext"]
    assert report["truncated"] is True and report["totals"]["findings"] == 4
    assert warnings == ["The security findings list the 2 most severe of 4 findings (the counts include all of them)."]
