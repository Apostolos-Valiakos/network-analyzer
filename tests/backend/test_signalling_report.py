"""Unit tests for the 5G signalling report (signalling_report.py), on made-up
packet-table rows. The real captures are covered by the signalling__* snapshots
in test_characterization.py."""
import os
import sys

import pytest

_SERVER_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "server"))
if _SERVER_DIR not in sys.path:
    sys.path.insert(0, _SERVER_DIR)

import signalling_names as names  # noqa: E402
import signalling_report  # noqa: E402
from signalling_report import sbi_template  # noqa: E402

GNB, AMF, RIC = "10.0.0.2", "10.0.0.1", "10.0.0.3"
SMF, UPF = "10.0.1.1", "10.0.1.2"

NG_SETUP, INITIAL_UE, DL_NAS, UL_NAS, ERROR_INDICATION = "21", "15", "4", "46", "9"
REGISTRATION_REQUEST, REGISTRATION_REJECT = "0x41", "0x44"
AUTH_REQUEST, AUTH_RESPONSE = "0x56", "0x57"
UL_NAS_TRANSPORT = "0x67"
PDU_SESSION_REQUEST, PDU_SESSION_REJECT = "0xc1", "0xc3"


def row(t, src, dst, protocols, **fields):
    values = {name: "" for name in signalling_report.FIELDS}
    values.update({"frame.time_epoch": str(t), "frame.protocols": protocols,
                   "ip.src": src, "ip.dst": dst})
    for key, value in fields.items():
        values[key.replace("__", ".").replace("_dash_", "-")] = value
    return values


def ngap(t, src, dst, code, pdu="0", ran_id="", amf_id="", uplink=True, **nas):
    fields = {
        "sctp.srcport": "40000" if uplink else "38412",
        "sctp.dstport": "38412" if uplink else "40000",
        "ngap.procedureCode": code, "ngap.NGAP_PDU": pdu,
        "ngap.RAN_UE_NGAP_ID": ran_id, "ngap.AMF_UE_NGAP_ID": amf_id,
    }
    protocols = "eth:ethertype:ip:sctp:ngap"
    if nas:
        protocols += ":nas-5gs"
        fields.update({f"nas-5gs.{k}": v for k, v in nas.items()})
    values = row(t, src, dst, protocols)
    values.update(fields)
    return values


def mm(header, message_type, **extra):
    """NAS fields of one 5GMM message (security header, message type)."""
    return {"security_header_type": header, "mm.message_type": message_type, **extra}


@pytest.fixture
def build(monkeypatch):
    """build(rows) runs the report on the given rows instead of a capture."""
    def run(rows, addresses=None):
        def row_dicts(pcap, fields):
            if fields is signalling_report.FIELDS:
                return iter(rows)
            return iter([])
        monkeypatch.setattr(signalling_report.packet_table, "row_dicts", row_dicts)
        monkeypatch.setattr(signalling_report.ueAnalysis, "ue_addresses",
                            lambda rows: addresses or {})
        return signalling_report.build("capture.pcap")
    return run


# ── SBI path templates ─────────────────────────────────────────────────────


@pytest.mark.parametrize("path, template", [
    ("/nudm-sdm/v2/imsi-001010000000001/am-data", "/nudm-sdm/v2/{supi}/am-data"),
    ("/nudm-sdm/v2/imsi-001010000000001/am-data?plmn-id=00101", "/nudm-sdm/v2/{supi}/am-data"),
    ("/nnrf-nfm/v1/nf-instances/f0dcec52-a9a7-41f0-886f-6f5a5ce30c68", "/nnrf-nfm/v1/nf-instances/{id}"),
    ("/nnrf-nfm/v1/nf-instances", "/nnrf-nfm/v1/nf-instances"),
    ("/namf-comm/v1/ue-contexts/suci-0-001-01-0000-0-0-0000000001/n1-n2-messages",
     "/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages"),
    ("/nsmf-pdusession/v1/sm-contexts/1/modify", "/nsmf-pdusession/v1/sm-contexts/{id}/modify"),
    ("/npcf-smpolicycontrol/v1/sm-policies/msisdn-306912345678", "/npcf-smpolicycontrol/v1/sm-policies/{gpsi}"),
    ("/nausf-auth/v1/ue-authentications/5g-aka-confirmation", "/nausf-auth/v1/ue-authentications/5g-aka-confirmation"),
    ("/nnrf-nfm/v1/subscriptions/0123456789abcdef0123", "/nnrf-nfm/v1/subscriptions/{id}"),
    ("/nudm-uecm/v1/pei-imei-356938035643809/registrations", "/nudm-uecm/v1/{id}/registrations"),
])
def test_sbi_paths_keep_no_identifiers(path, template):
    assert sbi_template(path) == template


# ── NGAP, NAS and UE timelines ─────────────────────────────────────────────


def test_registration_with_ciphered_answer_ends_unknown(build):
    report, warnings = build([
        ngap(1.0, GNB, AMF, INITIAL_UE, ran_id="7", **mm("0", REGISTRATION_REQUEST)),
        ngap(1.1, AMF, GNB, DL_NAS, ran_id="7", amf_id="3", uplink=False, **mm("0", AUTH_REQUEST)),
        ngap(1.2, GNB, AMF, UL_NAS, ran_id="7", amf_id="3", **mm("0", AUTH_RESPONSE)),
        ngap(1.3, AMF, GNB, DL_NAS, ran_id="7", amf_id="3", uplink=False, security_header_type="2"),
    ])
    assert warnings == []
    results = {p["procedure"]: p for p in report["procedures"]}
    assert results["Authentication"]["result"] == "success"
    assert results["Authentication"]["duration_ms"] == pytest.approx(100.0)
    assert results["UE Registration"]["result"] == "unknown"
    (ue,) = report["ues"]
    assert (ue["label"], ue["gnb"], ue["amf"], ue["ran_ue_ngap_id"], ue["amf_ue_ngap_id"]) == \
        ("UE #1", GNB, AMF, "7", "3")
    assert [(m["direction"], m["ngap"], m.get("nas")) for m in ue["timeline"]] == [
        ("UL", "InitialUEMessage", "Registration request"),
        ("DL", "DownlinkNASTransport", "Authentication request"),
        ("UL", "UplinkNASTransport", "Authentication response"),
        ("DL", "DownlinkNASTransport", "NAS (ciphered)"),
    ]
    assert ue["ciphered_count"] == 1
    assert report["totals"]["ues"] == 1


def test_procedure_without_any_answer_is_incomplete(build):
    report, _ = build([ngap(1.0, GNB, AMF, INITIAL_UE, ran_id="7", **mm("0", REGISTRATION_REQUEST))])
    assert report["procedures"][0]["result"] == "incomplete"


def test_integrity_protected_message_is_readable(build):
    """A protected message is its security header, then header 0 and the plain
    message inside it."""
    report, _ = build([ngap(1.0, AMF, GNB, DL_NAS, ran_id="7", uplink=False,
                            security_header_type="3,0", **{"mm.message_type": "0x5d"})])
    assert report["ues"][0]["timeline"][0]["nas"] == "Security mode command"


def test_registration_reject_is_a_failure_with_its_cause(build):
    cause_code, cause_name = next(iter(names.NAS_MM_CAUSES.items()))
    report, _ = build([
        ngap(1.0, GNB, AMF, INITIAL_UE, ran_id="7", **mm("0", REGISTRATION_REQUEST)),
        ngap(1.5, AMF, GNB, DL_NAS, ran_id="7", uplink=False,
             **mm("0", REGISTRATION_REJECT, **{"mm.5gmm_cause": str(cause_code)})),
    ])
    (procedure,) = report["procedures"]
    assert (procedure["result"], procedure["cause"]) == ("reject", cause_name)
    (failure,) = report["failures"]
    assert failure == {"time": 1.5, "protocol": "NAS-5GS", "message": "Registration reject",
                       "src": AMF, "dst": GNB, "cause": cause_name, "ue": "UE #1"}
    assert report["ues"][0]["timeline"][1]["failure"] is True
    assert report["totals"]["failures"] == 1


def test_pdu_session_reject_inside_nas_transport(build):
    report, _ = build([
        ngap(1.0, GNB, AMF, UL_NAS, ran_id="7",
             **mm("0", UL_NAS_TRANSPORT, **{"sm.message_type": PDU_SESSION_REQUEST})),
        ngap(1.2, AMF, GNB, DL_NAS, ran_id="7", uplink=False,
             **mm("0", "0x68", **{"sm.message_type": PDU_SESSION_REJECT, "sm.5gsm_cause": "27"})),
    ])
    (procedure,) = report["procedures"]
    assert procedure["procedure"] == "PDU Session Establishment"
    assert procedure["result"] == "reject"
    assert procedure["cause"] == names.NAS_SM_CAUSES[27]
    assert report["ues"][0]["timeline"][0]["nas"] == "UL NAS transport / PDU session establishment request"
    counted = {m["message"] for m in report["messages"] if m["protocol"] == "NAS-5GS"}
    assert {"UL NAS transport", "PDU session establishment request"} <= counted


def test_ng_setup_failure_and_error_indication(build):
    report, _ = build([
        ngap(1.0, GNB, AMF, NG_SETUP),
        ngap(1.1, AMF, GNB, NG_SETUP, pdu="2", uplink=False),
        ngap(2.0, AMF, GNB, ERROR_INDICATION, uplink=False),
    ])
    (procedure,) = report["procedures"]
    assert (procedure["procedure"], procedure["result"], procedure["src"]) == ("NG Setup", "failure", GNB)
    assert [f["message"] for f in report["failures"]] == ["NGSetup (unsuccessful outcome)", "ErrorIndication"]
    assert report["ues"] == []


def test_ngap_quoted_inside_e2_setup_is_not_counted(build):
    """An E2 Setup carries copies of NGAP messages; off port 38412 they are not NGAP traffic."""
    quoted = ngap(1.0, GNB, RIC, NG_SETUP)
    quoted.update({"sctp.srcport": "40000", "sctp.dstport": "36421",
                   "frame.protocols": "eth:ethertype:ip:sctp:e2ap:ngap",
                   "e2ap.procedureCode": "1", "e2ap.E2AP_PDU": "0"})
    report, _ = build([quoted])
    assert [m["protocol"] for m in report["messages"]] == ["E2AP"]
    assert report["procedures"][0]["procedure"] == "E2 Setup"
    assert report["procedures"][0]["result"] == "incomplete"


def test_e2_setup_success(build):
    e2 = "eth:ethertype:ip:sctp:e2ap"
    report, _ = build([
        row(1.0, GNB, RIC, e2, **{"e2ap.procedureCode": "1", "e2ap.E2AP_PDU": "0"}),
        row(1.2, RIC, GNB, e2, **{"e2ap.procedureCode": "1", "e2ap.E2AP_PDU": "1"}),
    ])
    (procedure,) = report["procedures"]
    assert (procedure["result"], procedure["src"], procedure["dst"]) == ("success", GNB, RIC)


def test_two_messages_in_one_frame_keep_their_ue_and_nas(build):
    """SCTP bundles messages: each NGAP message gets its own RAN UE NGAP ID and NAS."""
    report, _ = build([
        ngap(1.0, GNB, AMF, f"{UL_NAS},{UL_NAS}", pdu="0,0", ran_id="7,8", security_header_type="2,2"),
    ])
    assert [ue["ran_ue_ngap_id"] for ue in report["ues"]] == ["7", "8"]
    assert all(ue["timeline"][0]["nas"] == "NAS (ciphered)" for ue in report["ues"])


def test_imsi_from_null_scheme_suci_and_from_the_ue_address(build):
    suci = {"nas-5gs.mm.suci.supi_fmt": "0", "nas-5gs.mm.suci.scheme_id": "0",
            "nas-5gs.mm.suci.msin": "0000000001", "e212.mcc": "001", "e212.mnc": "1"}
    first = ngap(1.0, GNB, AMF, INITIAL_UE, ran_id="7", **mm("0", REGISTRATION_REQUEST))
    first.update(suci)
    second = ngap(2.0, AMF, GNB, DL_NAS, ran_id="8", uplink=False,
                  **mm("0", "0x68", **{"sm.message_type": "0xc2", "sm.pdu_addr_inf_ipv4": "10.45.0.9"}))
    report, _ = build([first, second], addresses={"001010000000002": {"ipv4": "10.45.0.9"}})
    assert [ue.get("imsi") for ue in report["ues"]] == ["001010000000001", "001010000000002"]


# ── PFCP, GTPv2 ────────────────────────────────────────────────────────────


def pfcp(t, src, dst, msg_type, seqno, cause=""):
    return row(t, src, dst, "eth:ethertype:ip:udp:pfcp",
               **{"pfcp.msg_type": str(msg_type), "pfcp.seqno": str(seqno), "pfcp.cause": cause})


def test_pfcp_session_rejected_and_retransmitted_requests(build):
    report, _ = build([
        pfcp(1.0, SMF, UPF, 50, 9),
        pfcp(1.5, SMF, UPF, 50, 9),            # retransmission of the same request
        pfcp(1.6, UPF, SMF, 51, 9, cause="64"),  # not accepted
        pfcp(2.0, SMF, UPF, 5, 10),
        pfcp(2.1, UPF, SMF, 6, 10, cause="1"),
        pfcp(3.0, SMF, UPF, 54, 11),           # never answered
    ])
    results = [(p["procedure"], p["result"]) for p in report["procedures"]]
    assert results == [
        ("PFCP Session Establishment", "failure"),
        ("PFCP Association Setup", "success"),
        ("PFCP Session Deletion", "incomplete"),
    ]
    assert report["procedures"][0]["duration_ms"] == pytest.approx(600.0)
    assert report["procedures"][0]["cause"] == names.PFCP_CAUSES[64]
    (failure,) = report["failures"]
    assert (failure["protocol"], failure["src"], failure["cause"]) == ("PFCP", UPF, names.PFCP_CAUSES[64])
    summary = {s["procedure"]: s for s in report["procedure_summary"]}
    assert summary["PFCP Session Establishment"]["failure"] == 1


def test_gtpv2_messages_are_counted(build):
    report, _ = build([row(1.0, "10.0.2.1", "10.0.2.2", "eth:ethertype:ip:udp:gtpv2",
                           **{"gtpv2.message_type": "32"})])
    assert report["messages"] == [{"protocol": "GTPv2", "message": names.GTPV2_MESSAGES[32],
                                   "count": 1, "failures": 0, "first": 1.0, "last": 1.0}]


# ── SBI (HTTP/2) ───────────────────────────────────────────────────────────


def http2(t, src, dst, connection, stream_ids, types, **headers):
    return row(t, src, dst, "eth:ethertype:ip:tcp:http2",
               **{"tcp.stream": connection, "http2.streamid": stream_ids, "http2.type": types,
                  **{f"http2.headers.{k}": v for k, v in headers.items()}})


def test_sbi_requests_are_matched_to_their_responses(build):
    report, _ = build([
        http2(1.0, AMF, SMF, "4", "1,1,3", "1,0,1", method="GET,POST",
              path="/nudm-sdm/v2/imsi-001010000000001/am-data,/nsmf-pdusession/v1/sm-contexts"),
        http2(1.1, SMF, AMF, "4", "3,3,1", "1,0,1", status="201,404"),
        http2(1.2, SMF, AMF, "5", "7", "1", status="200"),       # request not captured
        http2(1.3, AMF, SMF, "4", "5", "1", method="DELETE", path="/nsmf-pdusession/v1/sm-contexts/2"),
    ])
    sbi = {(e["method"], e["path"]): e for e in report["sbi"]}
    assert sbi[("GET", "/nudm-sdm/v2/{supi}/am-data")]["statuses"] == {"404": 1}
    assert sbi[("GET", "/nudm-sdm/v2/{supi}/am-data")]["failures"] == 1
    assert sbi[("POST", "/nsmf-pdusession/v1/sm-contexts")]["statuses"] == {"201": 1}
    assert sbi[("", "(request not captured)")]["statuses"] == {"200": 1}
    assert sbi[("DELETE", "/nsmf-pdusession/v1/sm-contexts/{id}")]["statuses"] == {"no response": 1}
    assert report["totals"]["sbi_requests"] == 4
    (failure,) = report["failures"]
    assert failure["message"] == "HTTP 404 to GET /nudm-sdm/v2/{supi}/am-data"
    assert "imsi-" not in str(report)


# ── Limits ─────────────────────────────────────────────────────────────────


def test_limits_cut_lists_and_say_so(build, monkeypatch):
    monkeypatch.setattr(signalling_report, "MAX_UES", 2)
    monkeypatch.setattr(signalling_report, "MAX_UE_MESSAGES", 1)
    monkeypatch.setattr(signalling_report, "MAX_FAILURES", 1)
    monkeypatch.setattr(signalling_report, "MAX_PROCEDURES", 1)
    rows = []
    for ue in range(3):
        rows.append(ngap(ue, GNB, AMF, INITIAL_UE, ran_id=str(ue), **mm("0", REGISTRATION_REQUEST)))
        rows.append(ngap(ue + 0.5, AMF, GNB, DL_NAS, ran_id=str(ue), uplink=False,
                         **mm("0", REGISTRATION_REJECT)))
    report, warnings = build(rows)
    assert len(report["ues"]) == 2 and report["totals"]["ues"] == 3
    assert all(len(ue["timeline"]) == 1 and ue["truncated"] for ue in report["ues"])
    assert len(report["failures"]) == 1 and report["totals"]["failures"] == 3
    assert len(report["procedures"]) == 1 and report["totals"]["procedures"] == 3
    assert sum(s["reject"] for s in report["procedure_summary"]) == 3
    assert report["truncated"] == {"ues": True, "ue_messages": True, "failures": True, "procedures": True}
    assert len(warnings) == 4


def test_no_signalling_gives_an_empty_report(build):
    report, warnings = build([row(1.0, "10.0.9.1", "10.0.9.2", "eth:ethertype:ip:tcp:tls")])
    assert report["totals"] == {"messages": 0, "failures": 0, "procedures": 0, "ues": 0, "sbi_requests": 0}
    assert warnings == []
