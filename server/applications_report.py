"""
Application identification for a capture: which applications the traffic
belongs to, by category, per IP and per flow.

A flow is one conversation: transport protocol plus both endpoints (address
and port). It is named, in this order, by:
  1. a protocol rule for network and 5G services (DNS, DHCP, NGAP, PFCP…),
  2. the server name it asked for (TLS/QUIC SNI) or its HTTP Host,
  3. a DNS answer in the same capture that gave the server's address,
  4. a port rule,
and otherwise "Unknown (TLS|QUIC|HTTP|TCP|UDP|SCTP)". A name that no rule
knows becomes its domain (some-site.org), category Unknown.

UE traffic (flows inside GTP-U tunnels, and flows of an IP whose role is UE)
keeps only its category: no application name, no server name or address. The
GTP-U tunnel itself is listed as "5G user plane (GTP-U)", so tunnelled bytes
count both in the tunnel and in the UE flow inside it.

IPv4 only, like the rest of PENM; IPv6 and non-IP frames are only counted.
Rules come from app_rules.json; APP_RULES_FILE can name a file whose entries
are tried first. No Flask or database imports.
"""
import ipaddress
import json
import logging
import os
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple

import packet_table
from role_evidence import tokens

logger = logging.getLogger(__name__)

REPORT_VERSION = 1

MAX_IPS = 50
MAX_FLOWS = 50

UNKNOWN = "Unknown"
UE_ROLE = "UE"
GTPU_APPLICATION = "5G user plane (GTP-U)"
FIVE_G_CATEGORY = "5G core & O-RAN"

RULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "app_rules.json")

FIELDS = [
    "frame.time_epoch",
    "frame.len",
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "sctp.srcport",
    "sctp.dstport",
    "http2.headers.path",
    "tls.handshake.extensions_server_name",
    "http.host",
    "dns.flags.response",
    "dns.qry.name",
    "dns.a",
]

_TRANSPORTS = ("tcp", "udp", "sctp", "icmp")
# Second-level labels under which a registrable domain has three labels (bbc.co.uk).
_SECOND_LEVEL = {"co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go"}


# ── Rules ──────────────────────────────────────────────────────────────────


class Rules:
    def __init__(self, documents: List[Dict[str, Any]], warnings: List[str]):
        base = documents[-1]
        self.categories = list(base["categories"])
        known = set(self.categories) | {UNKNOWN}
        self.domains: Dict[str, Tuple[str, str]] = {}
        self.protocols: Dict[str, Tuple[str, str]] = {}
        self.ports: Dict[Tuple[str, int], Tuple[str, str]] = {}
        skipped = 0
        # The base file last, so that an override's entries win.
        for document in reversed(documents):
            for entry in document.get("domains", []):
                if not self._valid(entry, known, suffix=str):
                    skipped += 1
                    continue
                self.domains[entry["suffix"].lower().strip(".")] = (entry["application"], entry["category"])
            for entry in document.get("protocols", []):
                if not self._valid(entry, known, protocol=str):
                    skipped += 1
                    continue
                self.protocols[entry["protocol"]] = (entry["application"], entry["category"])
            for entry in document.get("ports", []):
                if not self._valid(entry, known, transport=str, port=int):
                    skipped += 1
                    continue
                self.ports[(entry["transport"], entry["port"])] = (entry["application"], entry["category"])
        if skipped:
            warnings.append(f"{skipped} application rules were skipped (missing fields or an unknown category).")

    @staticmethod
    def _valid(entry: Any, known: set, **required: type) -> bool:
        """An entry has a known category, an application name and its
        section's keys with the right types."""
        return (isinstance(entry, dict) and entry.get("category") in known
                and isinstance(entry.get("application"), str) and bool(entry["application"])
                and all(isinstance(entry.get(key), kind) and entry.get(key) != ""
                        for key, kind in required.items()))

    def domain(self, name: str) -> Optional[Tuple[str, str]]:
        labels = name.lower().strip(".").split(".")
        for i in range(len(labels)):
            found = self.domains.get(".".join(labels[i:]))
            if found:
                return found
        return None


def load_rules(warnings: List[str]) -> Rules:
    with open(RULES_PATH, encoding="utf-8") as f:
        documents = [json.load(f)]
    override = os.getenv("APP_RULES_FILE", "").strip()
    if override:
        try:
            with open(override, encoding="utf-8") as f:
                documents.insert(0, json.load(f))
        except (OSError, ValueError):
            logger.exception("Could not read APP_RULES_FILE %s", override)
            warnings.append("The extra application rules (APP_RULES_FILE) could not be read; "
                            "the built-in rules were used.")
    return Rules(documents, warnings)


def _is_name(value: Optional[str]) -> bool:
    """A host name, not an IP address literal (HTTP Host can be "10.0.0.1:8080")."""
    if not value:
        return False
    try:
        ipaddress.ip_address(value.strip("[]"))
        return False
    except ValueError:
        return True


def _host_without_port(host: str) -> str:
    """HTTP Host without its port: "a.org:8080" -> "a.org", "[::1]:80" -> "::1"."""
    if host.startswith("["):
        return host[1:].split("]", 1)[0]
    if host.count(":") == 1:
        return host.split(":", 1)[0]
    return host


def registrable_domain(name: str) -> str:
    """www.some-site.org -> some-site.org; news.bbc.co.uk -> bbc.co.uk"""
    labels = [label for label in name.lower().strip(".").split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    if len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


# ── Flows ──────────────────────────────────────────────────────────────────


class _Flow:
    __slots__ = ("transport", "first_src", "first_dst", "packets", "bytes", "first", "last",
                 "server_name", "host", "layers", "tunnelled", "sbi")

    def __init__(self, transport, src, dst, t):
        self.transport = transport
        self.first_src, self.first_dst = src, dst  # (address, port)
        self.packets = self.bytes = 0
        self.first = self.last = t
        self.server_name = self.host = None
        self.layers = set()
        self.tunnelled = False
        self.sbi = False

    def endpoints(self) -> Tuple[Tuple[str, Optional[int]], Tuple[str, Optional[int]]]:
        """(client, server). The first packet's sender is the client, unless it
        came from a well-known port to a high one (the capture missed the start)."""
        client, server = self.first_src, self.first_dst
        if (client[1] is not None and server[1] is not None
                and client[1] < 1024 <= server[1]):
            client, server = server, client
        return client, server


def _port(values: str, index: int) -> Optional[int]:
    found = tokens(values)
    if len(found) > index:
        try:
            return int(found[index])
        except ValueError:
            return None
    return None


def _flow_of(layers: List[str], src: str, dst: str, row: Dict[str, str], inner: bool):
    """(transport, (src, port), (dst, port)) of the frame's flow at this layer."""
    for layer in layers:
        if layer not in _TRANSPORTS:
            continue
        if layer == "icmp":
            return "icmp", (src, None), (dst, None)
        index = 1 if (inner and layer == "udp") else 0  # the outer UDP is the tunnel's
        return layer, (src, _port(row[f"{layer}.srcport"], index)), (dst, _port(row[f"{layer}.dstport"], index))
    return "ip", (src, None), (dst, None)


class _Report:
    def __init__(self, rules: Rules, roles: Dict[str, str]):
        self.rules = rules
        self.roles = roles
        self.flows: Dict[Tuple, _Flow] = {}
        self.dns: Dict[str, str] = {}
        self.frames = self.bytes = 0
        self.ipv6_frames = self.other_frames = 0

    def frame(self, row: Dict[str, str]) -> None:
        layers = row["frame.protocols"].split(":")
        sources, destinations = tokens(row["ip.src"]), tokens(row["ip.dst"])
        if not sources:
            if "ipv6" in layers:
                self.ipv6_frames += 1
            else:
                self.other_frames += 1
            return
        t = float(row["frame.time_epoch"])
        length = int(row["frame.len"] or 0)
        self.frames += 1
        self.bytes += length

        if "dns" in layers and row["dns.flags.response"].startswith(("1", "True")):
            names = tokens(row["dns.qry.name"])
            if names:
                for address in tokens(row["dns.a"]):
                    self.dns.setdefault(address, names[0])

        start = layers.index("ip") + 1 if "ip" in layers else 0
        if "gtp" in layers and len(sources) >= 2 and len(destinations) >= 2:
            split = layers.index("gtp")
            self.add(t, length, layers[start:split + 1], sources[0], destinations[0], row, inner=False)
            inner_start = split + 1 + (layers[split + 1:].index("ip") + 1 if "ip" in layers[split + 1:] else 0)
            self.add(t, length, layers[inner_start:], sources[1], destinations[1], row, inner=True)
        else:
            self.add(t, length, layers[start:], sources[0], destinations[0], row, inner=False)

    def add(self, t, length, layers, src, dst, row, inner) -> None:
        transport, a, b = _flow_of(layers, src, dst, row, inner)
        key = (transport,) + tuple(sorted((a, b), key=lambda e: (e[0], e[1] or 0)))
        flow = self.flows.get(key)
        if flow is None:
            flow = self.flows[key] = _Flow(transport, a, b, t)
        flow.packets += 1
        flow.bytes += length
        flow.last = t
        flow.tunnelled = flow.tunnelled or inner
        flow.layers.update(layers)
        if not inner and "gtp" in layers:
            flow.layers.add("gtp-u")
        if inner or "gtp" not in layers:
            name = packet_table.first(row["tls.handshake.extensions_server_name"])
            if name and not flow.server_name:
                flow.server_name = name
            host = packet_table.first(row["http.host"])
            if host and not flow.host:
                flow.host = _host_without_port(host)
            if "http2" in layers and row["http2.headers.path"].startswith("/n"):
                flow.sbi = True

    # ── naming ───────────────────────────────────────────────────────────
    def identify(self, flow: _Flow, server: Tuple[str, Optional[int]]) -> Tuple[str, str, str, Optional[str]]:
        """(application, category, how, server name)"""
        if "gtp-u" in flow.layers:
            return GTPU_APPLICATION, FIVE_G_CATEGORY, "protocol", None
        if flow.sbi:
            return "5G core (SBI)", FIVE_G_CATEGORY, "protocol", None
        for layer in ("ngap", "e2ap", "pfcp", "gtpv2", "f1ap", "e1ap", "dns", "mdns", "llmnr", "nbns", "nbdgm",
                      "nbss", "ssdp", "dhcp", "ntp", "stun", "snmp", "syslog", "capwap", "ospf", "igmp", "icmp",
                      "radius", "ldap", "kerberos", "smb", "smb2", "ssh", "rdp", "vnc", "sip"):
            if layer in flow.layers and layer in self.rules.protocols:
                application, category = self.rules.protocols[layer]
                return application, category, "protocol", None
        for name, how in ((flow.server_name, "server name"), (flow.host, "http host"),
                          (self.dns.get(server[0]), "dns")):
            if _is_name(name):
                found = self.rules.domain(name)
                if found:
                    return found[0], found[1], how, name
                return registrable_domain(name), UNKNOWN, how, name
        if server[1] is not None:
            found = self.rules.ports.get((flow.transport, server[1]))
            if found:
                return found[0], found[1], "port", None
        return f"{UNKNOWN} ({self._label(flow)})", UNKNOWN, "none", None

    @staticmethod
    def _label(flow: _Flow) -> str:
        for layer, label in (("quic", "QUIC"), ("tls", "TLS"), ("http", "HTTP")):
            if layer in flow.layers:
                return label
        return flow.transport.upper()

    def ue_side(self, flow: _Flow, client, server) -> Optional[str]:
        """The UE's address if this is UE traffic, else None."""
        for address in (client[0], server[0]):
            if self.roles.get(address) == UE_ROLE:
                return address
        if flow.tunnelled:
            return client[0]
        return None

    # ── result ───────────────────────────────────────────────────────────
    def result(self) -> Tuple[Dict[str, Any], List[str]]:
        warnings: List[str] = []
        applications: Dict[str, Dict[str, Any]] = {}
        categories: Dict[str, Dict[str, Any]] = {}
        ips: Dict[str, Dict[str, Any]] = {}
        flows: List[Dict[str, Any]] = []
        identified = ue_flows = 0

        for flow in self.flows.values():
            client, server = flow.endpoints()
            # A known service port on the client side only: the capture began
            # with the server's packet (e.g. an idle SCTP association).
            if ((flow.transport, client[1]) in self.rules.ports
                    and (flow.transport, server[1]) not in self.rules.ports):
                client, server = server, client
            application, category, how, name = self.identify(flow, server)
            ue = self.ue_side(flow, client, server) if application != GTPU_APPLICATION else None
            identified += int(how != "none")

            cat = categories.setdefault(category, {"category": category, "flows": 0, "packets": 0, "bytes": 0,
                                                   "ue_flows": 0, "ue_bytes": 0, "ips": set()})
            cat["flows"] += 1
            cat["packets"] += flow.packets
            cat["bytes"] += flow.bytes
            if ue:
                ue_flows += 1
                cat["ue_flows"] += 1
                cat["ue_bytes"] += flow.bytes
                cat["ips"].add(ue)
                entry = ips.setdefault(ue, {"ip": ue, "ue": True, "flows": 0, "bytes": 0, "categories": {}})
                entry["flows"] += 1
                entry["bytes"] += flow.bytes
                part = entry["categories"].setdefault(category, {"category": category, "flows": 0, "bytes": 0})
                part["flows"] += 1
                part["bytes"] += flow.bytes
            else:
                cat["ips"].update((client[0], server[0]))
                app = applications.setdefault(application, {
                    "application": application, "category": category, "flows": 0, "packets": 0, "bytes": 0,
                    "ips": set(), "first": flow.first, "last": flow.last, "identified_by": Counter()})
                app["flows"] += 1
                app["packets"] += flow.packets
                app["bytes"] += flow.bytes
                app["ips"].update((client[0], server[0]))
                app["first"] = min(app["first"], flow.first)
                app["last"] = max(app["last"], flow.last)
                app["identified_by"][how] += 1
                for address in (client[0], server[0]):
                    if self.roles.get(address) == UE_ROLE:
                        continue
                    entry = ips.setdefault(address, {"ip": address, "ue": False, "flows": 0, "bytes": 0,
                                                     "applications": {}})
                    if entry["ue"]:
                        continue
                    entry["flows"] += 1
                    entry["bytes"] += flow.bytes
                    part = entry["applications"].setdefault(
                        application, {"application": application, "category": category, "flows": 0, "bytes": 0})
                    part["flows"] += 1
                    part["bytes"] += flow.bytes

            item: Dict[str, Any] = {
                "protocol": flow.transport, "category": category,
                "client": client[0], "client_port": client[1],
                "bytes": flow.bytes, "packets": flow.packets,
                "first": round(flow.first, 6), "duration_s": round(flow.last - flow.first, 6),
                "identified_by": how,
            }
            if ue:
                item["ue"] = True
                item["client"] = ue
                item["client_port"] = None
            else:
                item.update({"server": server[0], "server_port": server[1], "application": application})
                if name:
                    item["server_name"] = name
            if flow.tunnelled:
                item["tunnelled"] = True
            flows.append(item)

        flows.sort(key=lambda f: (-f["bytes"], f["first"]))
        ip_list = sorted(ips.values(), key=lambda e: (-e["bytes"], e["ip"]))
        for entry in ip_list:
            if entry["ue"]:
                entry["categories"] = sorted(entry["categories"].values(), key=lambda p: (-p["bytes"], p["category"]))
            else:
                entry["role"] = self.roles.get(entry["ip"])
                entry["applications"] = sorted(entry["applications"].values(),
                                               key=lambda p: (-p["bytes"], p["application"]))
        truncated = {"ips": len(ip_list) > MAX_IPS, "flows": len(flows) > MAX_FLOWS}
        if truncated["ips"]:
            warnings.append(f"The applications report lists the {MAX_IPS} IPs with the most traffic of {len(ip_list)}.")
        if truncated["flows"]:
            warnings.append(f"The applications report lists the {MAX_FLOWS} largest of {len(flows)} flows.")

        report = {
            "version": REPORT_VERSION,
            "totals": {
                "frames": self.frames, "bytes": self.bytes, "flows": len(self.flows),
                "identified_flows": identified, "ue_flows": ue_flows,
                "ipv6_frames": self.ipv6_frames, "other_frames": self.other_frames,
            },
            "categories": [
                {**{k: v for k, v in c.items() if k != "ips"}, "ips": len(c["ips"])}
                for c in sorted(categories.values(), key=lambda c: (-c["bytes"], c["category"]))
            ],
            "applications": [
                {**{k: v for k, v in a.items() if k not in ("ips", "identified_by", "first", "last")},
                 "ips": len(a["ips"]), "first": round(a["first"], 6), "last": round(a["last"], 6),
                 "identified_by": dict(sorted(a["identified_by"].items()))}
                for a in sorted(applications.values(), key=lambda a: (-a["bytes"], a["application"]))
            ],
            "ips": ip_list[:MAX_IPS],
            "flows": flows[:MAX_FLOWS],
            "truncated": truncated,
        }
        return report, warnings


def build(pcap: str, roles: Optional[Dict[str, str]] = None) -> Tuple[Dict[str, Any], List[str]]:
    """(report, warnings) for a capture. `roles` ({ip: role}) marks UE
    addresses. Errors reading the capture propagate."""
    warnings: List[str] = []
    rules = load_rules(warnings)
    report = _Report(rules, roles or {})
    for row in packet_table.row_dicts(pcap, FIELDS):
        report.frame(row)
    result, result_warnings = report.result()
    return result, warnings + result_warnings
