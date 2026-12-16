"""
The 5G signalling report of a capture: what the control plane said.

From the shared packet table (one tshark pass) it counts NGAP, NAS-5GS, E2AP,
PFCP, GTPv2 and SBI (HTTP/2) messages per capture and per IP pair, rebuilds
procedures (registration, authentication, security mode, PDU session
establishment, NG/E2 Setup, PFCP association and sessions) with their result,
lists failures with their cause, and gives a timeline per UE (one per NGAP UE
context).

Choices that shape the numbers:
  - NAS counts only inside NGAP, i.e. to and from the UE. NAS that core
    functions relay to each other over SBI is the same message again; the SBI
    request carrying it is counted under SBI.
  - NGAP counts only on SCTP port 38412: an E2 Setup quotes NGAP messages,
    which tshark also decodes, but they are not NGAP traffic.
  - SBI paths are templated: subscriber identifiers and instance ids become
    placeholders, and query strings are dropped, so no identifier is stored.
  - NAS after Security Mode is usually ciphered; it shows as "NAS (ciphered)",
    and a procedure whose answer could not be read ends as "unknown".

No Flask or database imports.
"""
import logging
import re
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

import packet_table
import signalling_names as names
import ueAnalysis
from role_evidence import tokens

logger = logging.getLogger(__name__)

REPORT_VERSION = 1

MAX_UES = 50
MAX_UE_MESSAGES = 200
MAX_FAILURES = 50
MAX_PROCEDURES = 50

NGAP_PORT = "38412"

FIELDS = [
    "frame.time_epoch",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "sctp.srcport",
    "sctp.dstport",
    "tcp.stream",
    "ngap.procedureCode",
    "ngap.NGAP_PDU",
    "ngap.RAN_UE_NGAP_ID",
    "ngap.AMF_UE_NGAP_ID",
    "nas-5gs.security_header_type",
    "nas-5gs.mm.message_type",
    "nas-5gs.sm.message_type",
    "nas-5gs.mm.5gmm_cause",
    "nas-5gs.sm.5gsm_cause",
    "nas-5gs.sm.pdu_addr_inf_ipv4",
    "e212.imsi",
    "e212.mcc",
    "e212.mnc",
    "nas-5gs.mm.suci.supi_fmt",
    "nas-5gs.mm.suci.scheme_id",
    "nas-5gs.mm.suci.msin",
    "nas-5gs.mm.nas_sec_algo_enc",
    "nas-5gs.mm.nas_sec_algo_ip",
    "nas-5gs.mm.type_id",
    "nas-5gs.mm.imei",
    "nas-5gs.mm.imeisv",
    "e2ap.procedureCode",
    "e2ap.E2AP_PDU",
    "pfcp.msg_type",
    "pfcp.seqno",
    "pfcp.cause",
    "gtpv2.message_type",
    "http2.type",
    "http2.streamid",
    "http2.headers.method",
    "http2.headers.path",
    "http2.headers.status",
]

_SIGNALLING = {"ngap", "e2ap", "pfcp", "http2", "gtpv2"}

# NGAP_PDU / E2AP_PDU choice
_INITIATING, _SUCCESSFUL, _UNSUCCESSFUL = "0", "1", "2"

# NGAP procedures that are not about one UE: they carry no RAN UE NGAP ID.
_NON_UE_NGAP = {
    "AMFConfigurationUpdate", "AMFStatusIndication", "DownlinkNonUEAssociatedNRPPaTransport",
    "DownlinkRANConfigurationTransfer", "ErrorIndication", "NGReset", "NGSetup",
    "OverloadStart", "OverloadStop", "Paging", "PrivateMessage", "PWSCancel",
    "PWSFailureIndication", "PWSRestartIndication", "RANConfigurationUpdate",
    "UplinkNonUEAssociatedNRPPaTransport", "UplinkRANConfigurationTransfer",
    "WriteReplaceWarning", "UplinkRIMInformationTransfer", "DownlinkRIMInformationTransfer",
}
# NGAP messages that can carry a NAS message.
_NAS_CARRIERS = {
    "InitialUEMessage", "UplinkNASTransport", "DownlinkNASTransport", "InitialContextSetup",
    "PDUSessionResourceSetup", "PDUSessionResourceRelease", "PDUSessionResourceModify",
    "RerouteNASRequest", "NASNonDeliveryIndication",
}
_NGAP_ERROR_INDICATION = "ErrorIndication"

_UL_NAS_TRANSPORT, _DL_NAS_TRANSPORT = 103, 104
_AUTHENTICATION_REJECT, _AUTHENTICATION_FAILURE = 88, 89
_IDENTITY_RESPONSE, _SECURITY_MODE_COMMAND = 92, 93
# 5GS mobile identity types (TS 24.501 9.11.3.4) that name the subscriber or device.
_IDENTITY_TYPES = {"1": "IMSI (null-scheme SUCI)", "3": "IMEI", "5": "IMEISV"}
_NULL_ALGORITHM = "0"
_CIPHERED = "NAS (ciphered)"

# NAS procedures: (name, layer, start, success, reject, failure). Message types
# from TS 24.501; layer "mm" or "sm" says which message type field they use.
_NAS_PROCEDURES = [
    ("UE Registration", "mm", {65}, {66}, {68}, set()),
    ("Authentication", "mm", {86}, {87}, {88}, {_AUTHENTICATION_FAILURE}),
    ("Security Mode", "mm", {93}, {94}, {95}, set()),
    ("PDU Session Establishment", "sm", {193}, {194}, {195}, set()),
]
# Request/answer procedures of one association: protocol -> {procedure code: name}
_SETUP_PROCEDURES = {"NGAP": {"NGSetup": "NG Setup"}, "E2AP": {"E2setup": "E2 Setup"}}
# PFCP request type -> procedure; the response is the next message type.
_PFCP_PROCEDURES = {
    5: "PFCP Association Setup",
    50: "PFCP Session Establishment",
    52: "PFCP Session Modification",
    54: "PFCP Session Deletion",
}
_PFCP_ACCEPTED = "1"

_RESULTS = ("success", "reject", "failure", "incomplete", "unknown")

# SBI path segments replaced by placeholders, so that no identifier is stored.
_SUBSCRIBER = re.compile(r"^(imsi|supi|suci|nai|gci|gli)-", re.I)
_GPSI = re.compile(r"^(msisdn|gpsi|extid)-", re.I)
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_VERSION = re.compile(r"^v\d+$")
_DIGIT_RUN = re.compile(r"\d{4}")
_HEX_ID = re.compile(r"^[0-9a-f]{16,}$", re.I)
# A SUPI in clear in a path segment: imsi-<digits> or nai-<user@realm>.
_SUPI_IN_PATH = re.compile(r"^(imsi-\d{5,}|nai-.+)$", re.I)

# How many example messages each observation keeps for its finding.
MAX_EVIDENCE = 5


def sbi_template(path: str) -> str:
    """/nudm-sdm/v2/imsi-001010000000001/am-data?plmn-id=… -> /nudm-sdm/v2/{supi}/am-data

    A segment becomes {id} when it is a UUID, a number, a long hex string or
    holds 4 digits in a row; resource names such as n1-n2-messages stay."""
    path = path.split("?", 1)[0]
    out = []
    for i, segment in enumerate(path.split("/")):
        if i <= 1 or not segment or _VERSION.match(segment):
            out.append(segment)  # "", the service name, an API version
        elif _SUBSCRIBER.match(segment):
            out.append("{supi}")
        elif _GPSI.match(segment):
            out.append("{gpsi}")
        elif (_UUID.match(segment) or segment.isdigit() or _HEX_ID.match(segment)
              or _DIGIT_RUN.search(segment)):
            out.append("{id}")
        else:
            out.append(segment)
    return "/".join(out)


def _code(value: str) -> Optional[int]:
    try:
        return int(value, 0)
    except ValueError:
        return None


def _ngap_name(code: str) -> str:
    number = _code(code)
    return names.NGAP_PROCEDURES.get(number, f"NGAP procedure {code}")


def _e2ap_name(code: str) -> str:
    number = _code(code)
    return names.E2AP_PROCEDURES.get(number, f"E2AP procedure {code}")


def _message_name(procedure: str, kind: str) -> str:
    if kind == _SUCCESSFUL:
        return f"{procedure} (successful outcome)"
    if kind == _UNSUCCESSFUL:
        return f"{procedure} (unsuccessful outcome)"
    return procedure


def _nas_entries(row: Dict[str, str]) -> List[Dict[str, Any]]:
    """The NAS messages of one frame, in order. A protected message is a
    non-zero security header followed by the plain message inside it (header 0);
    when tshark could not decipher it, the inner message is missing."""
    headers = tokens(row["nas-5gs.security_header_type"])
    mm = [_code(t) for t in tokens(row["nas-5gs.mm.message_type"])]
    sm = [_code(t) for t in tokens(row["nas-5gs.sm.message_type"])]
    entries: List[Dict[str, Any]] = []
    mi = si = 0
    i = 0
    while i < len(headers):
        if headers[i] != "0":
            if i + 1 < len(headers) and headers[i + 1] == "0":
                i += 1  # integrity protected only: the inner message is readable
            else:
                entries.append({"ciphered": True})
                i += 1
                continue
        entry: Dict[str, Any] = {"ciphered": False, "mm": mm[mi] if mi < len(mm) else None}
        mi += 1
        if entry["mm"] in (_UL_NAS_TRANSPORT, _DL_NAS_TRANSPORT) and si < len(sm):
            entry["sm"] = sm[si]
            si += 1
        entries.append(entry)
        i += 1

    mm_causes = tokens(row["nas-5gs.mm.5gmm_cause"])
    sm_causes = tokens(row["nas-5gs.sm.5gsm_cause"])
    for entry in entries:
        if entry["ciphered"]:
            entry["names"] = [_CIPHERED]
            continue
        entry_names = []
        if entry["mm"] is not None:
            entry_names.append(names.NAS_MM_MESSAGES.get(entry["mm"], f"5GMM message {entry['mm']}"))
            if _is_nas_failure(entry["mm"], names.NAS_MM_MESSAGES) and mm_causes:
                cause = _code(mm_causes.pop(0))
                entry["cause"] = names.NAS_MM_CAUSES.get(cause, f"5GMM cause {cause}")
        if entry.get("sm") is not None:
            entry_names.append(names.NAS_SM_MESSAGES.get(entry["sm"], f"5GSM message {entry['sm']}"))
            if _is_nas_failure(entry["sm"], names.NAS_SM_MESSAGES) and sm_causes:
                cause = _code(sm_causes.pop(0))
                entry["cause"] = names.NAS_SM_CAUSES.get(cause, f"5GSM cause {cause}")
        entry["names"] = entry_names or ["NAS (unknown type)"]
    return entries


def _is_nas_failure(code: Optional[int], table: Dict[int, str]) -> bool:
    if code is None:
        return False
    return code == _AUTHENTICATION_FAILURE or "reject" in table.get(code, "").lower()


def _nas_failed(entry: Dict[str, Any]) -> bool:
    if entry["ciphered"]:
        return False
    return (_is_nas_failure(entry.get("mm"), names.NAS_MM_MESSAGES)
            or _is_nas_failure(entry.get("sm"), names.NAS_SM_MESSAGES))


def _align(values: List[str], count: int, eligible: List[int]) -> Dict[int, str]:
    """Which of `count` messages in a frame gets which value. tshark lists a
    field's values in order, but a message without the field leaves no gap."""
    if not values:
        return {}
    if len(values) == count:
        return dict(enumerate(values))
    if len(values) == len(eligible):
        return dict(zip(eligible, values))
    if len(values) == 1:
        return {i: values[0] for i in eligible}
    return dict(zip(eligible, values))


class _Report:
    def __init__(self) -> None:
        self.messages: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.pairs: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        self.sbi: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.sbi_pending: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.failures: List[Dict[str, Any]] = []
        self.failure_count = 0
        self.procedures: List[Dict[str, Any]] = []
        self.open_setups: Dict[Tuple, Dict[str, Any]] = {}
        self.open_pfcp: Dict[Tuple, Dict[str, Any]] = {}
        self.contexts: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        self.amf_ids: Dict[Tuple[str, str, str], Tuple[str, str, str]] = {}
        # Evidence for the security findings (findings_report), grouped by
        # (kind, target); a target is ("ue", context key) or ("pair", src, dst).
        self.observations: Dict[Tuple, Dict[str, Any]] = {}

    def observe(self, kind: str, target: Tuple, t: float, message: str,
                detail: Optional[str] = None) -> Dict[str, Any]:
        entry = self.observations.get((kind, target))
        if entry is None:
            entry = self.observations[(kind, target)] = {
                "count": 0, "first": t, "last": t, "evidence": [], "details": Counter()}
        entry["count"] += 1
        entry["last"] = t
        if detail:
            entry["details"][detail] += 1
        if len(entry["evidence"]) < MAX_EVIDENCE:
            entry["evidence"].append({"time": round(t, 6), "message": message})
        return entry

    # ---- counting -------------------------------------------------------
    def count(self, t: float, protocol: str, message: str, src: str, dst: str,
              failed: bool = False) -> None:
        for table, key in ((self.messages, (protocol, message)), (self.pairs, (src, dst, protocol))):
            entry = table.get(key)
            if entry is None:
                entry = table[key] = {"count": 0, "failures": 0, "first": t, "last": t}
                if table is self.pairs:
                    entry["messages"] = Counter()
            entry["count"] += 1
            entry["failures"] += int(failed)
            entry["last"] = t
            if table is self.pairs:
                entry["messages"][message] += 1

    def fail(self, t: float, protocol: str, message: str, src: str, dst: str,
             cause: Optional[str] = None, ue: Optional[Dict[str, Any]] = None) -> None:
        self.failure_count += 1
        if len(self.failures) >= MAX_FAILURES:
            return
        item = {"time": round(t, 6), "protocol": protocol, "message": message, "src": src, "dst": dst}
        if cause:
            item["cause"] = cause
        if ue is not None:
            item["ue"] = ue["label"]
        self.failures.append(item)

    def finish(self, start: Dict[str, Any], result: str, end: Optional[float] = None,
               cause: Optional[str] = None) -> None:
        item = dict(start)
        item["result"] = result
        if end is not None:
            item["duration_ms"] = round((end - start["start"]) * 1000, 3)
        if cause:
            item["cause"] = cause
        self.procedures.append(item)

    # ---- NGAP and NAS ---------------------------------------------------
    def context(self, gnb: str, amf: str, ran_id: str, t: float) -> Dict[str, Any]:
        key = (gnb, amf, ran_id)
        ctx = self.contexts.get(key)
        if ctx is None:
            ctx = self.contexts[key] = {
                "label": f"UE #{len(self.contexts) + 1}",
                "gnb": gnb, "amf": amf, "ran_ue_ngap_id": ran_id, "amf_ue_ngap_id": None,
                "imsi": None, "addresses": set(), "first": t, "last": t,
                "message_count": 0, "ciphered_count": 0, "timeline": [], "open": {},
            }
        return ctx

    def ngap(self, row: Dict[str, str], t: float, src: str, dst: str) -> None:
        codes = tokens(row["ngap.procedureCode"])
        kinds = tokens(row["ngap.NGAP_PDU"])
        if not codes or len(kinds) != len(codes):
            return
        if packet_table.first(row["sctp.dstport"]) == NGAP_PORT:
            gnb, amf, direction = src, dst, "UL"
        elif packet_table.first(row["sctp.srcport"]) == NGAP_PORT:
            gnb, amf, direction = dst, src, "DL"
        else:
            return  # NGAP quoted inside another protocol (e.g. an E2 Setup)

        procedures = [_ngap_name(c) for c in codes]
        ue_messages = [i for i, p in enumerate(procedures) if p not in _NON_UE_NGAP]
        ran_ids = _align(tokens(row["ngap.RAN_UE_NGAP_ID"]), len(codes), ue_messages)
        amf_ids = _align(tokens(row["ngap.AMF_UE_NGAP_ID"]), len(codes), ue_messages)
        carriers = [i for i, p in enumerate(procedures)
                    if p in _NAS_CARRIERS and kinds[i] == _INITIATING]
        nas = _nas_entries(row)
        nas_for: Dict[int, List[Dict[str, Any]]] = {}
        if nas:
            if len(carriers) == len(nas):
                nas_for = {i: [entry] for i, entry in zip(carriers, nas)}
            else:
                target = (carriers or ue_messages or [0])[0]
                nas_for = {target: nas}

        imsi_row = {name: packet_table.first(value) for name, value in row.items()}
        imsi = imsi_row["e212.imsi"] or ueAnalysis._imsi_from_null_scheme_suci(imsi_row)
        addresses = tokens(row["nas-5gs.sm.pdu_addr_inf_ipv4"])

        for i, (procedure, kind) in enumerate(zip(procedures, kinds)):
            message = _message_name(procedure, kind)
            failed = kind == _UNSUCCESSFUL or procedure == _NGAP_ERROR_INDICATION
            self.count(t, "NGAP", message, src, dst, failed)

            ctx = None
            ran_id, amf_id = ran_ids.get(i), amf_ids.get(i)
            if ran_id:
                ctx = self.context(gnb, amf, ran_id, t)
            elif amf_id and (gnb, amf, amf_id) in self.amf_ids:
                ctx = self.contexts[self.amf_ids[(gnb, amf, amf_id)]]
            if ctx is not None and amf_id:
                ctx["amf_ue_ngap_id"] = ctx["amf_ue_ngap_id"] or amf_id
                self.amf_ids[(gnb, amf, amf_id)] = (gnb, amf, ctx["ran_ue_ngap_id"])
            if failed:
                self.fail(t, "NGAP", message, src, dst, ue=ctx)
            if procedure == _NGAP_ERROR_INDICATION:
                self.observe("ngap_error_indication", ("pair", gnb, amf), t,
                             f"{message} from {src}")

            self.setup("NGAP", procedure, kind, t, gnb, amf)

            entries = nas_for.get(i, [])
            for entry in entries:
                for name in entry["names"]:
                    self.count(t, "NAS-5GS", name, src, dst, _nas_failed(entry))
                if _nas_failed(entry):
                    self.fail(t, "NAS-5GS", " / ".join(entry["names"]), src, dst,
                              entry.get("cause"), ctx)
            self.nas_security(row, entries, ctx, t, src, dst)
            if ctx is None:
                continue
            if imsi and not ctx["imsi"]:
                ctx["imsi"] = imsi
            ctx["addresses"].update(addresses)
            self.ue_message(ctx, t, direction, message, entries, failed, src, dst)

    def nas_security(self, row: Dict[str, str], entries: List[Dict[str, Any]],
                     ctx: Optional[Dict[str, Any]], t: float, src: str, dst: str) -> None:
        """Evidence for the NAS privacy findings: null algorithms chosen by a
        Security Mode Command, identities readable on the wire, repeated
        authentication failures. Values are read from the frame; a frame
        rarely holds more than one NAS message."""
        codes = {entry.get("mm") for entry in entries if not entry["ciphered"]}
        if not codes:
            return
        target = ("ue", (ctx["gnb"], ctx["amf"], ctx["ran_ue_ngap_id"])) if ctx else ("pair", src, dst)
        if _SECURITY_MODE_COMMAND in codes:
            enc = packet_table.first(row["nas-5gs.mm.nas_sec_algo_enc"])
            ip = packet_table.first(row["nas-5gs.mm.nas_sec_algo_ip"])
            chosen = f"Security mode command (5G-EA{enc or '?'}, 5G-IA{ip or '?'})"
            if ip == _NULL_ALGORITHM:
                self.observe("nas_null_integrity", target, t, chosen)
            if enc == _NULL_ALGORITHM:
                self.observe("nas_null_ciphering", target, t, chosen)
        suci_row = {name: packet_table.first(row[name]) for name in (
            "nas-5gs.mm.suci.supi_fmt", "nas-5gs.mm.suci.scheme_id", "nas-5gs.mm.suci.msin",
            "e212.mcc", "e212.mnc", "e212.imsi")}
        null_suci = ueAnalysis._imsi_from_null_scheme_suci(suci_row) is not None
        if _IDENTITY_RESPONSE in codes:
            revealed = [_IDENTITY_TYPES[value] for value in tokens(row["nas-5gs.mm.type_id"])
                        if value in _IDENTITY_TYPES]
            if row["nas-5gs.mm.imei"] and "IMEI" not in revealed:
                revealed.append("IMEI")
            if row["nas-5gs.mm.imeisv"] and "IMEISV" not in revealed:
                revealed.append("IMEISV")
            if "IMSI (null-scheme SUCI)" in revealed and not null_suci:
                revealed.remove("IMSI (null-scheme SUCI)")  # a concealed SUCI reveals nothing
            for identity in revealed:
                self.observe("identity_in_clear", target, t, f"Identity response ({identity})", identity)
        elif null_suci:
            name = next((names.NAS_MM_MESSAGES.get(code, f"5GMM message {code}")
                         for code in codes if code is not None), "NAS message")
            self.observe("imsi_in_clear", target, t, f"{name} (null-scheme SUCI)")
        for code in codes & {_AUTHENTICATION_REJECT, _AUTHENTICATION_FAILURE}:
            self.observe("authentication_failures", target, t, names.NAS_MM_MESSAGES.get(code, str(code)))

    def ue_message(self, ctx: Dict[str, Any], t: float, direction: str, message: str,
                   entries: List[Dict[str, Any]], failed: bool, src: str, dst: str) -> None:
        ctx["last"] = t
        ctx["message_count"] += 1
        ciphered = any(entry["ciphered"] for entry in entries)
        ctx["ciphered_count"] += sum(1 for entry in entries if entry["ciphered"])
        if len(ctx["timeline"]) < MAX_UE_MESSAGES:
            item: Dict[str, Any] = {"time": round(t, 6), "direction": direction, "ngap": message}
            if entries:
                item["nas"] = "; ".join(" / ".join(entry["names"]) for entry in entries)
            if failed or any(_nas_failed(entry) for entry in entries):
                item["failure"] = True
            ctx["timeline"].append(item)

        if ciphered:
            for state in ctx["open"].values():
                state["ciphered_after"] = True
        for entry in entries:
            if entry["ciphered"]:
                continue
            for name, layer, start, success, reject, failure in _NAS_PROCEDURES:
                code = entry.get(layer)
                if code in start:
                    previous = ctx["open"].pop(name, None)
                    if previous:
                        self.close_open(previous)
                    ctx["open"][name] = {
                        "item": {"procedure": name, "start": t, "src": src, "dst": dst,
                                 "ue": ctx["label"]},
                        "ciphered_after": False,
                    }
                elif code in success | reject | failure and name in ctx["open"]:
                    state = ctx["open"].pop(name)
                    result = "success" if code in success else "reject" if code in reject else "failure"
                    self.finish(state["item"], result, t, entry.get("cause") if result != "success" else None)

    def close_open(self, state: Dict[str, Any]) -> None:
        self.finish(state["item"], "unknown" if state["ciphered_after"] else "incomplete")

    # ---- association set-ups (NG Setup, E2 Setup) -----------------------
    def setup(self, protocol: str, procedure: str, kind: str, t: float, node: str, peer: str) -> None:
        name = _SETUP_PROCEDURES[protocol].get(procedure)
        if name is None:
            return
        key = (protocol, name, node, peer)
        if kind == _INITIATING:
            previous = self.open_setups.pop(key, None)
            if previous:
                self.finish(previous, "incomplete")
            self.open_setups[key] = {"procedure": name, "start": t, "src": node, "dst": peer}
        elif key in self.open_setups:
            self.finish(self.open_setups.pop(key), "success" if kind == _SUCCESSFUL else "failure", t)
        if kind == _UNSUCCESSFUL:
            self.observe("setup_failure", ("pair", node, peer), t, f"{name} failure", name)

    def e2ap(self, row: Dict[str, str], t: float, src: str, dst: str) -> None:
        codes = tokens(row["e2ap.procedureCode"])
        kinds = tokens(row["e2ap.E2AP_PDU"])
        if not codes or len(kinds) != len(codes):
            return
        for code, kind in zip(codes, kinds):
            procedure = _e2ap_name(code)
            message = _message_name(procedure, kind)
            failed = kind == _UNSUCCESSFUL
            self.count(t, "E2AP", message, src, dst, failed)
            if failed:
                self.fail(t, "E2AP", message, src, dst)
            # The E2 node starts E2 Setup; its answer comes back from the RIC.
            node, peer = (src, dst) if kind == _INITIATING else (dst, src)
            self.setup("E2AP", procedure, kind, t, node, peer)

    # ---- PFCP, GTPv2 ----------------------------------------------------
    def pfcp(self, row: Dict[str, str], t: float, src: str, dst: str) -> None:
        msg_type = _code(packet_table.first(row["pfcp.msg_type"]))
        if msg_type is None:
            return
        message = names.PFCP_MESSAGES.get(msg_type, f"PFCP message {msg_type}")
        cause = packet_table.first(row["pfcp.cause"])
        failed = bool(cause) and cause != _PFCP_ACCEPTED
        cause_name = names.PFCP_CAUSES.get(_code(cause), f"PFCP cause {cause}") if failed else None
        self.count(t, "PFCP", message, src, dst, failed)
        if failed:
            self.fail(t, "PFCP", message, src, dst, cause_name)

        seqno = packet_table.first(row["pfcp.seqno"])
        if msg_type in _PFCP_PROCEDURES:
            key = (msg_type, src, dst, seqno)
            if key in self.open_pfcp:
                return  # a retransmission: the procedure started with the first copy
            self.open_pfcp[key] = {"procedure": _PFCP_PROCEDURES[msg_type], "start": t,
                                   "src": src, "dst": dst}
        elif msg_type - 1 in _PFCP_PROCEDURES:
            start = self.open_pfcp.pop((msg_type - 1, dst, src, seqno), None)
            if start:
                self.finish(start, "failure" if failed else "success", t, cause_name)

    def gtpv2(self, row: Dict[str, str], t: float, src: str, dst: str) -> None:
        for value in tokens(row["gtpv2.message_type"]):
            code = _code(value)
            self.count(t, "GTPv2", names.GTPV2_MESSAGES.get(code, f"GTPv2 message {value}"), src, dst)

    # ---- SBI (HTTP/2) ---------------------------------------------------
    def http2(self, row: Dict[str, str], t: float, src: str, dst: str) -> None:
        stream_ids = tokens(row["http2.streamid"])
        frame_types = tokens(row["http2.type"])
        if len(stream_ids) != len(frame_types):
            return
        headers = [sid for sid, kind in zip(stream_ids, frame_types) if kind == "1"]
        methods = tokens(row["http2.headers.method"])
        paths = tokens(row["http2.headers.path"])
        statuses = tokens(row["http2.headers.status"])
        connection = row["tcp.stream"]
        # A frame goes one way, so its HEADERS are all requests or all responses.
        if methods and len(methods) == len(paths) == len(headers):
            for sid, method, path in zip(headers, methods, paths):
                template = sbi_template(path)
                self.sbi_pending[(connection, sid)] = {"method": method, "path": template}
                self.observe("sbi_request", ("pair", src, dst), t, f"{method} {template}", template)
                supis = {segment for segment in path.split("?", 1)[0].split("/")
                         if _SUPI_IN_PATH.match(segment)}
                if supis:
                    entry = self.observe("sbi_subscriber_id", ("pair", src, dst), t,
                                         f"{method} {template}")
                    entry.setdefault("identifiers", set()).update(supis)
                entry = self.sbi_entry(method, template)
                entry["count"] += 1
                self.count(t, "SBI", f"{method} {template}", src, dst)
        elif statuses and len(statuses) == len(headers):
            for sid, status in zip(headers, statuses):
                request = self.sbi_pending.pop((connection, sid), None)
                if request is None:
                    entry = self.sbi_entry("", "(request not captured)")
                    message = f"HTTP {status} (request not captured)"
                else:
                    entry = self.sbi_entry(request["method"], request["path"])
                    message = f"HTTP {status}"
                entry["statuses"][status] += 1
                failed = status.isdigit() and int(status) >= 400
                if request is None:
                    entry["count"] += 1
                if status in ("401", "403"):
                    what = f"{request['method']} {request['path']}" if request else "(request not captured)"
                    # The response goes server -> client; the target is client -> server.
                    self.observe("sbi_refused", ("pair", dst, src), t, f"HTTP {status} to {what}", status)
                if failed:
                    entry["failures"] += 1
                    what = f"{request['method']} {request['path']}" if request else "(request not captured)"
                    self.fail(t, "SBI", f"HTTP {status} to {what}", src, dst)
                self.count(t, "SBI", message, src, dst, failed)

    def sbi_entry(self, method: str, template: str) -> Dict[str, Any]:
        key = (method, template)
        entry = self.sbi.get(key)
        if entry is None:
            service = template.split("/")[1] if template.startswith("/") else ""
            entry = self.sbi[key] = {"service": service, "method": method, "path": template,
                                     "count": 0, "failures": 0, "statuses": Counter()}
        return entry

    # ---- result ---------------------------------------------------------
    def result(self, address_imsi: Dict[str, str]) -> Tuple[Dict[str, Any], List[str]]:
        warnings: List[str] = []
        for ctx in self.contexts.values():
            for state in list(ctx["open"].values()):
                self.close_open(state)
            ctx["open"].clear()
            if not ctx["imsi"]:
                for address in sorted(ctx["addresses"]):
                    if address in address_imsi:
                        ctx["imsi"] = address_imsi[address]
                        break
        for start in self.open_setups.values():
            self.finish(start, "incomplete")
        for start in self.open_pfcp.values():
            self.finish(start, "incomplete")
        for request in self.sbi_pending.values():
            self.sbi_entry(request["method"], request["path"])["statuses"]["no response"] += 1

        summary: Dict[str, Counter] = {}
        for item in self.procedures:
            summary.setdefault(item["procedure"], Counter())[item["result"]] += 1
        procedures = sorted(self.procedures, key=lambda p: (p["start"], p["procedure"]))
        for item in procedures:
            item["start"] = round(item["start"], 6)

        ues = []
        for ctx in list(self.contexts.values())[:MAX_UES]:
            ue = {key: ctx[key] for key in ("label", "gnb", "amf", "ran_ue_ngap_id",
                                             "message_count", "ciphered_count", "timeline")}
            ue["first"], ue["last"] = round(ctx["first"], 6), round(ctx["last"], 6)
            if ctx["amf_ue_ngap_id"]:
                ue["amf_ue_ngap_id"] = ctx["amf_ue_ngap_id"]
            if ctx["imsi"]:
                ue["imsi"] = ctx["imsi"]
            if ctx["message_count"] > len(ctx["timeline"]):
                ue["truncated"] = True
            ues.append(ue)

        truncated = {
            "ues": len(self.contexts) > MAX_UES,
            "ue_messages": any(ue.get("truncated") for ue in ues),
            "failures": self.failure_count > len(self.failures),
            "procedures": len(procedures) > MAX_PROCEDURES,
        }
        if truncated["ues"]:
            warnings.append(f"The signalling report shows the first {MAX_UES} of {len(self.contexts)} UEs.")
        if truncated["ue_messages"]:
            warnings.append(f"Some UE timelines show only their first {MAX_UE_MESSAGES} messages.")
        if truncated["failures"]:
            warnings.append(f"The signalling report lists the first {MAX_FAILURES} of {self.failure_count} failures.")
        if truncated["procedures"]:
            warnings.append(f"The signalling report lists the first {MAX_PROCEDURES} of "
                            f"{len(procedures)} procedures (the summary counts all of them).")

        report = {
            "version": REPORT_VERSION,
            "totals": {
                "messages": sum(m["count"] for m in self.messages.values()),
                "failures": self.failure_count,
                "procedures": len(procedures),
                "ues": len(self.contexts),
                "sbi_requests": sum(e["count"] for e in self.sbi.values()),
            },
            "messages": [
                {"protocol": p, "message": m, "count": v["count"], "failures": v["failures"],
                 "first": round(v["first"], 6), "last": round(v["last"], 6)}
                for (p, m), v in sorted(self.messages.items(), key=lambda kv: (kv[0][0], -kv[1]["count"], kv[0][1]))
            ],
            "pairs": [
                {"src": s, "dst": d, "protocol": p, "count": v["count"], "failures": v["failures"],
                 "first": round(v["first"], 6), "last": round(v["last"], 6),
                 "messages": dict(sorted(v["messages"].items(), key=lambda kv: (-kv[1], kv[0])))}
                for (s, d, p), v in sorted(self.pairs.items(), key=lambda kv: (-kv[1]["count"], kv[0]))
            ],
            "sbi": [
                {**{k: v[k] for k in ("service", "method", "path", "count", "failures")},
                 "statuses": dict(sorted(v["statuses"].items()))}
                for v in sorted(self.sbi.values(), key=lambda v: (v["service"], v["path"], v["method"]))
            ],
            "procedure_summary": [
                {"procedure": name, **{result: counts[result] for result in _RESULTS}}
                for name, counts in sorted(summary.items())
            ],
            "procedures": procedures[:MAX_PROCEDURES],
            "failures": self.failures,
            "ues": ues,
            "truncated": truncated,
        }
        return report, warnings


def build(pcap: str) -> Tuple[Dict[str, Any], List[str]]:
    """(report, warnings) for a capture. Warnings say what was cut to the limits.
    Errors reading the capture propagate."""
    _, report, warnings = analyse(pcap)
    return report, warnings


def analyse(pcap: str) -> Tuple["_Report", Dict[str, Any], List[str]]:
    """As build(), plus the pass's state: its `observations` and UE contexts
    feed findings_report, so the findings name UEs as the report does."""
    report = _Report()
    for row in packet_table.row_dicts(pcap, FIELDS):
        protocols = set(row["frame.protocols"].split(":"))
        if not protocols & _SIGNALLING or "icmp" in protocols:
            continue
        src, dst = packet_table.first(row["ip.src"]), packet_table.first(row["ip.dst"])
        if not src:
            continue
        t = float(row["frame.time_epoch"])
        if "ngap" in protocols:
            report.ngap(row, t, src, dst)
        if "e2ap" in protocols:
            report.e2ap(row, t, src, dst)
        if "pfcp" in protocols:
            report.pfcp(row, t, src, dst)
        if "gtpv2" in protocols:
            report.gtpv2(row, t, src, dst)
        if "http2" in protocols:
            report.http2(row, t, src, dst)

    addresses = ueAnalysis.ue_addresses(packet_table.row_dicts(pcap, ueAnalysis._ADDRESS_FIELDS))
    address_imsi = {found["ipv4"]: imsi for imsi, found in addresses.items()}
    result, warnings = report.result(address_imsi)
    return report, result, warnings
