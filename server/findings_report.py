"""Security findings from the decoded 5G signalling.

The signalling pass (signalling_report.analyse) collects evidence while it
reads the capture; this module turns that evidence into findings, one per
rule and target (a UE or an IP pair), with a severity, an explanation, a
count, the first and last time and a few example messages. Rules:

  nas_null_integrity       Security Mode Command selects 5G-IA0        high
  imsi_in_clear            null-scheme SUCI (the IMSI in clear)        high
  sbi_from_non_nf          SBI request from an IP that is no core NF   high
                           (loopback callers excluded: traffic inside one host)
  nas_null_ciphering       Security Mode Command selects 5G-EA0        medium
  identity_in_clear        Identity Response with IMSI/IMEI/IMEISV     medium
  sbi_subscriber_id        SUPI in clear in SBI request paths          medium
  sbi_refused              SBI answered 401/403                        medium
  authentication_failures  3+ Authentication Reject/Failure for a UE   medium
  sbi_cleartext            SBI readable on the wire (no TLS)           medium
  setup_failure            NG Setup / E2 Setup failure                 low
  ngap_error_indications   10+ NGAP Error Indications on a link        low

No Flask or database imports.
"""
import ipaddress
from typing import Any, Dict, List, Optional, Tuple

import signalling_report

REPORT_VERSION = 1
MAX_FINDINGS = 50
SEVERITIES = ("high", "medium", "low")

AUTHENTICATION_FAILURE_THRESHOLD = 3
ERROR_INDICATION_THRESHOLD = 10

# Roles that may call SBI services: the 5G core network functions.
CORE_NF_ROLES = {
    "AMF", "SMF", "UPF", "NRF", "AUSF", "UDM", "UDR", "PCF", "NSSF", "NEF", "BSF",
    "SCP", "SEPP", "NWDAF", "CHF", "SMSF", "UDSF", "LMF",
}

# rule -> (severity, title, explanation). The order is the order within a severity.
RULES: Dict[str, Tuple[str, str, str]] = {
    "nas_null_integrity": (
        "high", "NAS integrity protection switched off",
        "The Security Mode Command selected 5G-IA0 (null integrity), so NAS messages "
        "to and from this UE can be altered or forged without detection."),
    "imsi_in_clear": (
        "high", "IMSI sent in clear (null-scheme SUCI)",
        "The UE identified itself with a SUCI using the null protection scheme, so its "
        "IMSI travels unconcealed and can be read by anyone on the path."),
    "sbi_from_non_nf": (
        "high", "SBI request from an IP that is not a core network function",
        "An IP whose role is not a 5G core network function sent requests to the "
        "service-based interface."),
    "nas_null_ciphering": (
        "medium", "NAS ciphering switched off",
        "The Security Mode Command selected 5G-EA0 (null ciphering), so this UE's NAS "
        "messages are readable on the wire."),
    "identity_in_clear": (
        "medium", "Permanent identity revealed in an Identity Response",
        "The UE answered an Identity Request with its IMSI, IMEI or IMEISV unprotected, "
        "as it would to an IMSI catcher."),
    "sbi_subscriber_id": (
        "medium", "Subscriber identifiers in clear SBI paths",
        "SBI request paths carry SUPIs (imsi-… or nai-…) readable on the wire."),
    "sbi_refused": (
        "medium", "SBI requests refused as unauthorised or forbidden",
        "The server answered HTTP 401 or 403: the client lacked a valid token or the "
        "right to use the service."),
    "authentication_failures": (
        "medium", "Repeated authentication failures",
        f"{AUTHENTICATION_FAILURE_THRESHOLD} or more Authentication Reject or Authentication "
        "Failure messages for one UE."),
    "sbi_cleartext": (
        "medium", "SBI without TLS",
        "HTTP/2 between these core functions is readable on the wire (no TLS). Normal in a "
        "lab; in production SBI should use TLS."),
    "setup_failure": (
        "low", "NG Setup or E2 Setup failure",
        "The node's association set-up was refused by its peer."),
    "ngap_error_indications": (
        "low", "Many NGAP Error Indications",
        f"{ERROR_INDICATION_THRESHOLD} or more NGAP Error Indications on one gNB-AMF link."),
}
_ORDER = {rule: i for i, rule in enumerate(RULES)}


def _is_loopback(ip: str) -> bool:
    """Open5GS NFs on one host call each other from 127.0.0.1: not a finding."""
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _ue_target(state: "signalling_report._Report", key: Tuple) -> Dict[str, Any]:
    ctx = state.contexts.get(key)
    if ctx is None:
        return {"gnb": key[0], "amf": key[1]}
    target = {"ue": ctx["label"], "gnb": ctx["gnb"], "amf": ctx["amf"]}
    if ctx["imsi"]:
        target["imsi"] = ctx["imsi"]
    return target


def _finding(rule: str, target: Dict[str, Any], observation: Dict[str, Any],
             details: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
    severity, title, explanation = RULES[rule]
    finding = {
        "rule": rule, "severity": severity, "title": title, "explanation": explanation,
        "target": dict(target), "count": observation["count"],
        "first": round(observation["first"], 6), "last": round(observation["last"], 6),
        "evidence": list(observation["evidence"]),
    }
    if details:
        finding["details"] = dict(sorted(details.items(), key=lambda kv: (-kv[1], kv[0])))
    return finding


def from_signalling(state: "signalling_report._Report",
                    roles: Optional[Dict[str, str]] = None) -> Tuple[Dict[str, Any], List[str]]:
    """(report, warnings) from a finished signalling pass. `roles` (IP -> role)
    decides which SBI callers are core functions; without roles that rule is skipped."""
    findings: List[Dict[str, Any]] = []
    for (kind, target_key), observation in state.observations.items():
        if target_key[0] == "ue":
            target = _ue_target(state, target_key[1])
        else:
            target = {"src": target_key[1], "dst": target_key[2]}

        if kind in ("nas_null_integrity", "nas_null_ciphering", "imsi_in_clear"):
            findings.append(_finding(kind, target, observation))
        elif kind == "identity_in_clear":
            findings.append(_finding(kind, target, observation, observation["details"]))
        elif kind == "authentication_failures":
            if observation["count"] >= AUTHENTICATION_FAILURE_THRESHOLD:
                findings.append(_finding(kind, target, observation))
        elif kind == "setup_failure":
            findings.append(_finding(kind, target, observation, observation["details"]))
        elif kind == "ngap_error_indication":
            if observation["count"] >= ERROR_INDICATION_THRESHOLD:
                findings.append(_finding("ngap_error_indications", target, observation))
        elif kind == "sbi_subscriber_id":
            details = {"distinct identifiers": len(observation.get("identifiers", ()))}
            findings.append(_finding(kind, target, observation, details))
        elif kind == "sbi_refused":
            findings.append(_finding(kind, target, observation,
                                     {f"HTTP {k}": v for k, v in observation["details"].items()}))
        elif kind == "sbi_request":
            paths = dict(observation["details"].most_common(5))
            findings.append(_finding("sbi_cleartext", target, observation, paths))
            if roles is not None and not _is_loopback(target["src"]):
                role = roles.get(target["src"], "Unidentified")
                if role not in CORE_NF_ROLES:
                    finding = _finding("sbi_from_non_nf", target, observation, paths)
                    finding["target"]["src_role"] = role
                    findings.append(finding)

    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), _ORDER[f["rule"]],
                                 -f["count"], f["first"]))
    by_rule: Dict[str, int] = {}
    by_severity = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        by_rule[finding["rule"]] = by_rule.get(finding["rule"], 0) + 1
        by_severity[finding["severity"]] += 1

    warnings: List[str] = []
    truncated = len(findings) > MAX_FINDINGS
    if truncated:
        warnings.append(f"The security findings list the {MAX_FINDINGS} most severe of "
                        f"{len(findings)} findings (the counts include all of them).")
    report = {
        "version": REPORT_VERSION,
        "totals": {"findings": len(findings), "by_severity": by_severity,
                   "by_rule": dict(sorted(by_rule.items(), key=lambda kv: _ORDER[kv[0]]))},
        "findings": findings[:MAX_FINDINGS],
        "truncated": truncated,
    }
    return report, warnings


def build(pcap: str, roles: Optional[Dict[str, str]] = None) -> Tuple[Dict[str, Any], List[str]]:
    """(report, warnings) for a capture, running its own signalling pass."""
    state, _, _ = signalling_report.analyse(pcap)
    return from_signalling(state, roles)
