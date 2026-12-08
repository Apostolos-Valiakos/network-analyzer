"""
Profile, then scan: one job that finds the roles of a capture or of the live
network and Nmap-scans every IP that has a role.

POST /v1/profile-scan starts a job and returns its id at once; the job runs
in a background thread of the (single) backend worker and is stored in
profile_scan_jobs, so its result survives a restart:
  1. profiling: the role pipeline on an uploaded capture ("source": "pcap",
     as /run_pipeline), or the newest live role snapshot ("source": "live",
     as GET /v1/network/roles/latest serves it). Kubernetes pods are added
     when known (role_fusion).
  2. targets: every IPv4 address whose role is not "Unidentified",
     optionally narrowed to the request's "roles" and/or "ips".
  3. scanning: the sensor runs Nmap (/run-nmap-async, profile "deep" =
     nmap -sV by default) and the job polls /get-nmap-results until it ends.
  4. the unified result: one entry per profiled IP with its role, confidence,
     reasoning, pod, and, for scanned IPs, the host state and open ports.
GET /v1/profile-scan/<id> returns the job as JSON, or the result as CSV (one
row per IP).

The sensor runs one scan at a time and keeps only the last result, so a job
is refused while another is running, /v1/scan/start is refused while a job
runs, and a job fails if the sensor is already busy.
"""
import ipaddress
import logging
import os
import threading
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

import requests

import live_roles
import role_fusion
import settings
from models import ProfileScanJob, RoleSnapshot, db, utc_now
from Preprocess import run_ip_role_pipeline

logger = logging.getLogger(__name__)

SOURCES = ("pcap", "live")
PROFILES = ("fast", "deep", "vuln")
SKIPPED_ROLES = {"Unidentified"}
RUNNING = ("pending", "profiling", "scanning")
_MAX_FILTER_ITEMS = 1024

_active: set = set()
_active_lock = threading.Lock()


class BadRequest(ValueError):
    """The request body is unusable (HTTP 400)."""


class JobFailed(RuntimeError):
    """A user-readable reason the job stopped."""


def poll_seconds() -> float:
    return float(os.getenv("PROFILE_SCAN_POLL_SECONDS", "5"))


def scan_timeout_seconds() -> float:
    # The sensor gives Nmap up to 20 minutes; wait a little longer.
    return float(os.getenv("PROFILE_SCAN_TIMEOUT_SECONDS", "1500"))


def max_targets() -> int:
    return int(os.getenv("PROFILE_SCAN_MAX_TARGETS", "256"))


# ── Request ───────────────────────────────────────────────────────────────────


def _string_list(body, key) -> Optional[List[str]]:
    value = body.get(key)
    if value is None:
        return None
    if (not isinstance(value, list) or not value or len(value) > _MAX_FILTER_ITEMS
            or not all(isinstance(v, str) and v for v in value)):
        raise BadRequest(f"{key} must be a non-empty list of strings")
    return value


def parse_request(body: Any) -> Dict[str, Any]:
    if not isinstance(body, dict):
        raise BadRequest("Expected a JSON object")
    source = body.get("source")
    if source not in SOURCES:
        raise BadRequest('source must be "pcap" or "live"')
    profile = body.get("profile", "deep")
    if profile not in PROFILES:
        raise BadRequest("profile must be fast, deep or vuln")
    params = {"source": source, "profile": profile}
    if source == "pcap":
        path = body.get("pcap_file_path")
        if not isinstance(path, str) or not path:
            raise BadRequest('pcap_file_path is required for source "pcap"')
        params["pcap_file_path"] = path
    else:
        snapshot_source = body.get("snapshot_source")
        if snapshot_source is not None and snapshot_source not in live_roles.SOURCES:
            raise BadRequest("snapshot_source must be pcap or dpi")
        params["snapshot_source"] = snapshot_source
    roles = _string_list(body, "roles")
    ips = _string_list(body, "ips")
    if ips:
        for ip in ips:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                raise BadRequest(f"ips: {ip!r} is not an IP address")
    params["roles"] = roles
    params["ips"] = ips
    return params


# ── Jobs ──────────────────────────────────────────────────────────────────────


def job_running() -> bool:
    """True while a job of this process has not finished (it may be about
    to scan, or scanning)."""
    with _active_lock:
        return bool(_active)


def start(app, user_id: int, params: Dict[str, Any], pcap=None, pcap_path=None) -> ProfileScanJob:
    """Stores a new job and starts its thread. Raises RuntimeError when
    another job is running."""
    with _active_lock:
        if _active:
            raise RuntimeError("busy")
        job_id = str(uuid.uuid4())
        _active.add(job_id)
    try:
        now = utc_now()
        job = ProfileScanJob(
            id=job_id, user_id=user_id, status="pending", source=params["source"],
            pcap_id=pcap.id if pcap is not None else None, profile=params["profile"],
            request={k: v for k, v in params.items() if v is not None},
            created_at=now, updated_at=now,
        )
        db.session.add(job)
        db.session.commit()
    except Exception:
        with _active_lock:
            _active.discard(job_id)
        raise
    thread = threading.Thread(
        target=run_job, args=(app, job_id, str(pcap_path) if pcap_path else None),
        name=f"profile-scan-{job_id[:8]}", daemon=True,
    )
    thread.start()
    return job


def refresh_if_orphaned(job: ProfileScanJob) -> None:
    """A job left unfinished by a backend restart is marked failed."""
    if job.status in RUNNING:
        with _active_lock:
            alive = job.id in _active
        if not alive:
            job.status = "failed"
            job.error = "The backend restarted before the job finished. Start it again."
            job.updated_at = utc_now()
            db.session.commit()


def _set(job, **fields) -> None:
    for key, value in fields.items():
        setattr(job, key, value)
    job.updated_at = utc_now()
    db.session.commit()


def run_job(app, job_id: str, pcap_path: Optional[str]) -> None:
    """The job's thread. Never raises: a failure is stored on the job."""
    with app.app_context():
        job = db.session.get(ProfileScanJob, job_id)
        warnings: List[str] = []
        try:
            params = job.request or {}
            _set(job, status="profiling")
            details, roles_from = _profile(params, pcap_path, warnings)
            targets = _targets(details, params, warnings)
            if len(targets) > max_targets():
                raise JobFailed(
                    f"{len(targets)} IPs have a role, more than the limit of {max_targets()}; "
                    "narrow the job with \"roles\" or \"ips\"."
                )
            scan_results: List[Dict[str, Any]] = []
            if targets:
                _set(job, status="scanning", targets=targets)
                scan_results = _scan(targets, job.profile, warnings)
            else:
                warnings.append("No IP has a role to scan; the result has the profiling only.")
            result = unify(details, scan_results, targets)
            result["roles_from"] = roles_from
            _set(job, status="completed", targets=targets, result=result,
                 warnings=warnings or None)
        except JobFailed as exc:
            db.session.rollback()
            logger.warning("Profile-scan job %s failed: %s", job_id, exc)
            _set(job, status="failed", error=str(exc), warnings=warnings or None)
        except Exception:
            db.session.rollback()
            logger.exception("Profile-scan job %s failed", job_id)
            _set(job, status="failed", error="Internal server error while running the job.",
                 warnings=warnings or None)
        finally:
            with _active_lock:
                _active.discard(job_id)


# ── 1. Profiling ──────────────────────────────────────────────────────────────


def _profile(params, pcap_path, warnings) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Any]]:
    if params["source"] == "pcap":
        name = os.path.splitext(os.path.basename(pcap_path))[0]
        report = run_ip_role_pipeline(pcap_path, name)
        if report.get("status") != "success":
            raise JobFailed(f"Profiling failed: {report.get('message') or 'unknown error'}")
        warnings.extend(report.get("warnings") or [])
        details = {ip: dict(d) for ip, d in (report.get("ip_role_details") or {}).items()}
        role_fusion.annotate_capture(details, pcap_path, warnings)
        return details, {"source": "pcap", "pcap_file": os.path.basename(pcap_path)}

    ts, source = live_roles.latest_snapshot(params.get("snapshot_source"))
    if ts is None:
        raise JobFailed("No live role snapshot yet: the sensor has not delivered one.")
    rows = RoleSnapshot.query.filter_by(ts=ts, source=source).all()
    details = {
        r.ip_address: {"role": r.role, "confidence": r.confidence or 0.0,
                       "reasoning": r.reasoning or ""}
        for r in rows
    }
    span = (live_roles.role_window_seconds() if source == live_roles.SOURCE_DPI
            else float(os.getenv("SNAPSHOT_INTERVAL_SECONDS", "300")))
    role_fusion.annotate(details, ts - span, ts, warnings)
    return details, {"source": "live", "snapshot_source": source, "snapshot_ts": ts}


# ── 2. Targets ────────────────────────────────────────────────────────────────


def _ip_key(ip: str):
    try:
        addr = ipaddress.ip_address(ip)
        return (addr.version, int(addr))
    except ValueError:
        return (9, 0)


def _targets(details, params, warnings) -> List[str]:
    roles = set(params.get("roles") or [])
    ips = set(params.get("ips") or [])
    targets, not_ipv4 = [], []
    for ip, d in details.items():
        if d.get("role") in SKIPPED_ROLES:
            continue
        if roles and d.get("role") not in roles:
            continue
        if ips and ip not in ips:
            continue
        try:
            is_v4 = ipaddress.ip_address(ip).version == 4
        except ValueError:
            is_v4 = False
        (targets if is_v4 else not_ipv4).append(ip)
    if not_ipv4:
        warnings.append(
            f"Not scanned (the sensor scans IPv4 only): {', '.join(sorted(not_ipv4)[:10])}"
            + (f" and {len(not_ipv4) - 10} more" if len(not_ipv4) > 10 else "")
        )
    if ips:
        unknown = sorted(ips - set(details))
        if unknown:
            warnings.append(f"Not profiled, so not scanned: {', '.join(unknown[:10])}")
    return sorted(targets, key=_ip_key)


# ── 3. Scanning ───────────────────────────────────────────────────────────────


def _sensor(method, path, **kwargs):
    try:
        return requests.request(method, settings.sensor_url(path),
                                headers=settings.sensor_headers(), timeout=10, **kwargs)
    except requests.exceptions.RequestException as exc:
        logger.warning("Profile scan: sensor unreachable: %s", exc)
        raise JobFailed("Could not reach the sensor to run the scan.") from exc


def _scan(targets: List[str], profile: str, warnings: List[str]) -> List[Dict[str, Any]]:
    state = _sensor("GET", "/get-nmap-results")
    if state.status_code == 200 and (state.json() or {}).get("status") == "running":
        raise JobFailed("The sensor is already running a scan; start the job again when it has finished.")
    started = _sensor("POST", "/run-nmap-async", json={"targets": targets, "profile": profile})
    if started.status_code != 202:
        try:
            message = started.json().get("message")
        except ValueError:
            message = None
        raise JobFailed(f"The sensor did not start the scan: {message or started.status_code}")

    deadline = time.monotonic() + scan_timeout_seconds()
    while True:
        time.sleep(poll_seconds())
        response = _sensor("GET", "/get-nmap-results")
        if response.status_code != 200:
            raise JobFailed(f"The sensor answered {response.status_code} while scanning.")
        data = response.json() or {}
        if data.get("status") == "completed":
            break
        if data.get("status") == "error":
            raise JobFailed(f"Nmap failed on the sensor: {data.get('message') or 'unknown error'}")
        if time.monotonic() > deadline:
            raise JobFailed("The scan did not finish in time.")

    results = data.get("results") or []
    extra = {h.get("host") for h in results} - set(targets)
    if extra:
        warnings.append("The sensor's results include hosts this job did not ask for; "
                        "another scan may have run at the same time.")
    try:
        from blueprints.scan import _emit_scan_notice  # WP5 alert, as for a manual scan
        _emit_scan_notice(response)
    except Exception:
        logger.exception("WP5 notice for the profile scan failed")
    return results


# ── 4. Unified result ────────────────────────────────────────────────────────


def unify(details, scan_results, targets) -> Dict[str, Any]:
    hosts = {h.get("host"): h for h in scan_results}
    scanned = set(targets)
    entries = []
    for ip in sorted(details, key=_ip_key):
        d = details[ip]
        entry = {"ip": ip, "role": d.get("role"), "confidence": d.get("confidence"),
                 "reasoning": d.get("reasoning"), "scanned": ip in scanned}
        if d.get("k8s"):
            entry["k8s"] = d["k8s"]
        if ip in scanned:
            host = hosts.get(ip)
            entry["scan"] = {
                "state": host.get("state") if host else "no response",
                "hostname": host.get("hostname") if host else None,
                "ports": host.get("ports", []) if host else [],
            }
        entries.append(entry)
    scanned_entries = [e for e in entries if e["scanned"]]
    ports = [p for e in scanned_entries for p in e["scan"]["ports"]]
    return {
        "hosts": entries,
        "summary": {
            "profiled": len(entries),
            "scanned": len(scanned_entries),
            "responding": sum(1 for e in scanned_entries if e["scan"]["state"] == "up"),
            "open_ports": len(ports),
            "cves": len({c for p in ports for c in p.get("cves", [])}),
        },
    }


def job_json(job: ProfileScanJob) -> Dict[str, Any]:
    out = {
        "job_id": job.id,
        "status": job.status,
        "source": job.source,
        "profile": job.profile,
        "request": job.request,
        "created_at": job.created_at.isoformat() if job.created_at else None,
        "updated_at": job.updated_at.isoformat() if job.updated_at else None,
    }
    if job.pcap_id:
        out["pcap_id"] = job.pcap_id
    if job.targets is not None:
        out["targets"] = job.targets
    if job.warnings:
        out["warnings"] = job.warnings
    if job.error:
        out["error"] = job.error
    if job.result is not None:
        out["result"] = job.result
    return out


CSV_COLUMNS = ("ip", "role", "confidence", "scanned", "host_state", "hostname",
               "open_ports", "cves", "k8s_namespace", "k8s_pod", "reasoning")


def csv_rows(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    """One row per IP; open ports as "22/tcp ssh (OpenSSH 8.9); ..."."""
    rows = []
    for e in result.get("hosts", []):
        scan = e.get("scan") or {}
        ports = scan.get("ports") or []
        k8s = e.get("k8s") or {}
        rows.append({
            "ip": e["ip"],
            "role": e.get("role"),
            "confidence": e.get("confidence"),
            "scanned": "yes" if e.get("scanned") else "no",
            "host_state": scan.get("state", ""),
            "hostname": scan.get("hostname") or "",
            "open_ports": "; ".join(
                f"{p.get('port')}/{p.get('protocol')} {p.get('service') or ''}".strip()
                + (f" ({p['version']})" if p.get("version") else "")
                for p in ports
            ),
            "cves": "; ".join(sorted({c for p in ports for c in p.get("cves", [])})),
            "k8s_namespace": k8s.get("namespace", ""),
            "k8s_pod": k8s.get("pod") or k8s.get("service", ""),
            "reasoning": e.get("reasoning") or "",
        })
    return rows
