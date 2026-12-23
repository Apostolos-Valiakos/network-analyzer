"""
Which Nmap runs a scan request needs, and how their results are merged.

pcap_server.py's /run-nmap-async turns a request into one or more Nmap runs
(plan()), checks the request's size (probes()), runs them one after another
and merges the hosts (merge()). No Flask here, so the tests can import it.

Profiles:
  fast    nmap -F                       100 most common TCP ports
  deep    nmap -sV                      1000 most common TCP ports + versions
  vuln    nmap -sV --script vulners -p 1-10000
  5g      three runs, all with -Pn (no host discovery):
            -sV                         the 1000 most common TCP ports
            -sV -p 7777,30000-32767     Open5GS SBI and the Kubernetes NodePorts
            -sU -sY -p U:...,S:...      5G/O-RAN UDP and SCTP ports (no -sV)
  custom  the request's scan_type (tcp-syn, tcp-connect, udp, sctp), ports,
          skip_discovery (-Pn) and version_detection (-sV)

connect_targets (Kubernetes Service ClusterIPs) are scanned in extra runs with
-sT -Pn: Cilium translates ClusterIPs for normal connections, but raw SYN
packets and pings bypass that. Only the TCP runs of the profile are used for
them; UDP/SCTP to a ClusterIP is skipped.

UDP and SCTP ports that do not answer are "open|filtered"; those are kept
(GTP-U and PFCP ignore Nmap's probes). For TCP only "open" ports are kept.
"""
import ipaddress
import os
import re

PROFILES = ("fast", "deep", "vuln", "5g", "custom")
SCAN_TYPES = {"tcp-syn": "-sS", "tcp-connect": "-sT", "udp": "-sU", "sctp": "-sY"}
CUSTOM_FIELDS = ("ports", "scan_type", "skip_discovery", "version_detection")

# 5G profile ports
TCP_5G = "7777,30000-32767"            # Open5GS SBI, Kubernetes NodePorts
UDP_5G = "53,2123,2152,8805"           # DNS, GTP-C, GTP-U, PFCP
SCTP_5G = "36421,36422,38412,38472"    # E2 (2), NGAP, F1-C

DEFAULT_PORTS = 1000   # Nmap's default: the 1000 most common ports
MAX_PORT = 65535
_PORTS = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")


class PlanError(ValueError):
    """The request cannot be scanned (HTTP 400); the message says why."""


def scan_timeout_seconds() -> float:
    return float(os.getenv("SCAN_TIMEOUT_MINUTES", "60")) * 60


def max_probes() -> int:
    return int(os.getenv("SCAN_MAX_PROBES", "1000000"))


def count_ports(spec: str) -> int:
    """Number of ports in "22,80,1000-2000". Raises PlanError if invalid."""
    if not isinstance(spec, str) or not _PORTS.match(spec):
        raise PlanError("ports must look like 22,80,30000-32767 (digits, commas and dashes)")
    total = 0
    for part in spec.split(","):
        lo, _, hi = part.partition("-")
        lo, hi = int(lo), int(hi or lo)
        if not 1 <= lo <= hi <= MAX_PORT:
            raise PlanError(f"ports: {part} is not a port range between 1 and {MAX_PORT}")
        total += hi - lo + 1
    return total


def count_hosts(target: str) -> int:
    """1 for an address or hostname, the size of a CIDR range otherwise."""
    if "/" in target:
        try:
            return ipaddress.ip_network(target, strict=False).num_addresses
        except ValueError:
            raise PlanError(f"Invalid target: {target!r}")
    return 1


class Run:
    """One Nmap command: its options, targets and how many ports it probes."""

    def __init__(self, args, targets, ports, tcp_only=True):
        self.args = list(args)
        self.targets = list(targets)
        self.ports = ports
        self.tcp_only = tcp_only

    def command(self):
        return ["nmap", "-oX", "-"] + self.args + self.targets

    def probes(self) -> int:
        return sum(count_hosts(t) for t in self.targets) * self.ports


def _custom_runs(options):
    scan_type = options.get("scan_type", "tcp-syn")
    if scan_type not in SCAN_TYPES:
        raise PlanError("scan_type must be one of: " + ", ".join(SCAN_TYPES))
    for key in ("skip_discovery", "version_detection"):
        if not isinstance(options.get(key, False), bool):
            raise PlanError(f"{key} must be true or false")
    args = [SCAN_TYPES[scan_type]]
    ports = DEFAULT_PORTS
    if options.get("ports") not in (None, ""):
        ports = count_ports(options["ports"])
        args += ["-p", options["ports"]]
    if options.get("skip_discovery"):
        args.append("-Pn")
    if options.get("version_detection"):
        args.append("-sV")
    return [(args, ports, scan_type.startswith("tcp"))]


def profile_runs(profile, options=None):
    """[(args, ports, tcp_only)] for a profile."""
    options = options or {}
    if profile not in PROFILES:
        raise PlanError(f"Invalid profile: {profile!r}")
    given = [k for k in CUSTOM_FIELDS if k in options]
    if profile != "custom":
        if given:
            raise PlanError(f"{', '.join(given)}: only for the custom profile")
        return {
            "fast": [(["-F"], 100, True)],
            "deep": [(["-sV"], DEFAULT_PORTS, True)],
            "vuln": [(["-sV", "--script", "vulners", "-p", "1-10000"], 10000, True)],
            "5g": [
                (["-Pn", "-sV"], DEFAULT_PORTS, True),
                (["-Pn", "-sV", "-p", TCP_5G], count_ports(TCP_5G), True),
                (["-Pn", "-sU", "-sY", "-p", f"U:{UDP_5G},S:{SCTP_5G}"],
                 count_ports(UDP_5G) + count_ports(SCTP_5G), False),
            ],
        }[profile]
    return _custom_runs(options)


def _connect_args(args):
    """A TCP run's options as a connect scan without host discovery."""
    out = [a for a in args if a not in ("-sS", "-sT", "-Pn")]
    return ["-sT", "-Pn"] + out


def plan(targets, connect_targets, profile, options=None):
    """The runs for a request. targets: addresses, ranges or hostnames for the
    normal scan; connect_targets: ClusterIPs for -sT -Pn."""
    runs = []
    skipped = False
    for args, ports, tcp_only in profile_runs(profile, options):
        if targets:
            runs.append(Run(args, targets, ports, tcp_only))
        if connect_targets:
            if tcp_only:
                runs.append(Run(_connect_args(args), connect_targets, ports))
            else:
                skipped = True
    if not runs:
        raise PlanError("Nothing to scan: no targets, or only Service addresses for a UDP/SCTP scan.")
    return runs, skipped


def probes(runs) -> int:
    return sum(r.probes() for r in runs)


def check_size(runs):
    total = probes(runs)
    limit = max_probes()
    if total > limit:
        raise PlanError(
            f"The scan is too large: {total:,} host-port probes, more than the limit of "
            f"{limit:,} (SCAN_MAX_PROBES). Scan fewer hosts or fewer ports."
        )
    return total


def keep_port(protocol, state) -> bool:
    if state == "open":
        return True
    return state == "open|filtered" and protocol in ("udp", "sctp")


def merge(result_lists):
    """One entry per host from several runs: up if any run saw it up, the
    first hostname found, and each port/protocol once (the entry with a
    version wins)."""
    hosts = {}
    order = []
    for results in result_lists:
        for h in results:
            ip = h["host"]
            if ip not in hosts:
                hosts[ip] = {"host": ip, "hostname": h.get("hostname"),
                             "state": h.get("state"), "ports": {}}
                order.append(ip)
            merged = hosts[ip]
            if h.get("state") == "up":
                merged["state"] = "up"
            merged["hostname"] = merged["hostname"] or h.get("hostname")
            for p in h.get("ports", []):
                key = (p["port"], p["protocol"])
                old = merged["ports"].get(key)
                if old is None or (p.get("version") and not old.get("version")):
                    merged["ports"][key] = p
    out = []
    for ip in order:
        h = hosts[ip]
        ports = sorted(h["ports"].values(), key=lambda p: (p["protocol"], p["port"]))
        out.append({"host": ip, "hostname": h["hostname"], "state": h["state"], "ports": ports})
    return out
