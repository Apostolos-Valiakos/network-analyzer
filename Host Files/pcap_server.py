import logging
import os
import glob
import hmac
import io
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from flask import Flask, Response, request, send_file, jsonify

try:
    import pcap_repair  # next to this file in the sensor image
except ImportError:
    # Repository checkout or the R13 image: server/ is a sibling folder.
    sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
    import pcap_repair

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capture_manager  # noqa: E402  (next to this file)
import nmap_plan  # noqa: E402  (next to this file)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# ─── Configuration ────────────────────────────────────────────────────────────
# Edit this value before deploying to the sensor machine.

# Shared secret — must match SECRET_TOKEN in the backend .env file.
# No default: without a token every request is refused.
SECRET_TOKEN = os.environ.get("SECRET_TOKEN", "")
if not SECRET_TOKEN:
    logger.error("SECRET_TOKEN is not set: every request will be refused")
# ──────────────────────────────────────────────────────────────────────────────

SENSOR_DIR = os.path.dirname(os.path.abspath(__file__))
PCAP_DIR = os.path.join(SENSOR_DIR, "generated_pcaps")
os.makedirs(PCAP_DIR, exist_ok=True)

# Started in __main__ (tests build their own); see capture_manager.py.
_manager = None


def manager():
    global _manager
    if _manager is None:
        _manager = capture_manager.CaptureManager(PCAP_DIR, SENSOR_DIR)
    return _manager


def _capture_files():
    """Every capture file: on-demand/continuous captures, plus dumpcap ring
    files from older sensors (continuous_capture_*.pcap)."""
    return (glob.glob(os.path.join(PCAP_DIR, "continuous*.pcap"))
            + glob.glob(os.path.join(PCAP_DIR, "captures", "*", "capture_*.pcap")))

# dumpcap names ring files continuous_capture_00001_20261022145722.pcap (local time)
_RING_STAMP = re.compile(r"_(\d{14})\.pcap$")
_EDGE_SECONDS = 2  # slack for packets stamped just before a file switch


def ring_files_for_window(pcap_files, start_ts, end_ts):
    """Ring files that can hold packets in [start_ts, end_ts]. A file spans from
    the time in its name to its last write. Falls back to every file if any name
    does not parse or nothing overlaps; editcap's time filter still applies."""
    selected = []
    for path in pcap_files:
        match = _RING_STAMP.search(os.path.basename(path))
        if not match:
            return list(pcap_files)
        file_start = datetime.strptime(match.group(1), "%Y%m%d%H%M%S").timestamp()
        file_end = os.path.getmtime(path)
        if file_start - _EDGE_SECONDS <= end_ts and file_end + _EDGE_SECONDS >= start_ts:
            selected.append(path)
    return selected or list(pcap_files)


def _newest(pcap_files):
    """The ring file dumpcap is writing now."""
    return max(pcap_files, key=os.path.getmtime)


def _read_prefix(path, length, chunk=1 << 20):
    with open(path, "rb") as f:
        left = length
        while left > 0:
            data = f.read(min(chunk, left))
            if not data:
                break
            left -= len(data)
            yield data


def _complete_copy(path, work_dir):
    """A copy of the complete records of `path` in work_dir, or `path` itself
    when there is nothing to trim. The original is never modified: dumpcap may
    still be writing it."""
    length = pcap_repair.complete_length(path)
    if length is None:
        return path
    copy = os.path.join(work_dir, "complete_" + os.path.basename(path))
    with open(copy, "wb") as out:
        for data in _read_prefix(path, length):
            out.write(data)
    return copy


@app.before_request
def check_auth():
    token = request.headers.get("X-Internal-Token") or ""
    if not SECRET_TOKEN or not hmac.compare_digest(token.encode(), SECRET_TOKEN.encode()):
        return jsonify({"error": "Unauthorized"}), 401

@app.route("/get-pcap", methods=["GET"])
def get_pcap():
    start_time = request.args.get("start_time")
    end_time = request.args.get("end_time")
    headers_only = request.args.get("headers_only", "false").lower() == "true"
    
    pcap_files = _capture_files()
    if not pcap_files:
        return jsonify({"error": "No PCAPs found on sensor"}), 404

    if not start_time or not end_time:
        latest_pcap = max(pcap_files, key=os.path.getctime)
        # Usually the file dumpcap is still writing: send only its complete
        # records, so the download never ends in a partial record or zeros.
        length = pcap_repair.complete_length(latest_pcap)
        if length is None:
            return send_file(latest_pcap, as_attachment=True, download_name="latest_full.pcap")
        return Response(
            _read_prefix(latest_pcap, length),
            mimetype="application/vnd.tcpdump.pcap",
            headers={
                "Content-Disposition": "attachment; filename=latest_full.pcap",
                "Content-Length": str(length),
            },
        )

    # editcap reads a plain date-time as local time, on every sensor time zone.
    start_dt = datetime.fromtimestamp(float(start_time)).strftime('%Y-%m-%d %H:%M:%S')
    end_dt = datetime.fromtimestamp(float(end_time)).strftime('%Y-%m-%d %H:%M:%S')

    download_name = f"slice_{int(float(start_time))}.pcap"
    # Private folder: two requests for the same second must not share files.
    work_dir = tempfile.mkdtemp(prefix="slice_")
    merged_filename = os.path.join(work_dir, "merged.pcap")
    out_filename = os.path.join(work_dir, download_name)

    try:
        sources = ring_files_for_window(pcap_files, float(start_time), float(end_time))
        # mergecap fails on a partial last record, which the file dumpcap is
        # writing usually has: merge a copy of its complete records instead.
        active = _newest(pcap_files)
        sources = [_complete_copy(src, work_dir) if src == active else src for src in sources]
        merge_cmd = ["mergecap", "-w", merged_filename] + sources
        subprocess.run(merge_cmd, check=True, capture_output=True, timeout=30)

        cmd = ["editcap", "-A", start_dt, "-B", end_dt]
        if headers_only:
            cmd.extend(["-s", "96"])

        cmd.extend([merged_filename, out_filename])
        subprocess.run(cmd, check=True, capture_output=True, timeout=30)

        with open(out_filename, 'rb') as f:
            return_data = io.BytesIO(f.read())

        return send_file(return_data, as_attachment=True, download_name=download_name)

    except subprocess.TimeoutExpired:
        logger.warning("PCAP slice timed out for start=%s end=%s", start_time, end_time)
        return jsonify({"error": "PCAP slicing timed out"}), 500
    except subprocess.CalledProcessError:
        logger.exception("PCAP slice failed")
        return jsonify({"error": "Slicing failed"}), 500
    except Exception:
        logger.exception("Unexpected error in get_pcap")
        return jsonify({"error": "Internal server error"}), 500
        
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

# ── On-demand capture ─────────────────────────────────────────────────────────

def _capture_error(exc):
    return jsonify({"error": str(exc)}), exc.status


@app.route("/capture/status", methods=["GET"])
def capture_status():
    return jsonify(manager().status()), 200


@app.route("/capture/start", methods=["POST"])
def capture_start():
    body = request.get_json(silent=True) or {}
    if not isinstance(body, dict):
        return jsonify({"error": "The body must be a JSON object"}), 400
    try:
        meta = manager().start(body.get("name"), body.get("duration_seconds"))
    except capture_manager.CaptureError as exc:
        return _capture_error(exc)
    return jsonify(meta), 201


@app.route("/capture/stop", methods=["POST"])
def capture_stop():
    try:
        meta = manager().stop()
    except capture_manager.CaptureError as exc:
        return _capture_error(exc)
    return jsonify(meta), 200


@app.route("/capture/list", methods=["GET"])
def capture_list():
    return jsonify({"captures": manager().list()}), 200


def _stream_and_remove(path, length, work_dir):
    """The first `length` bytes of `path`, then work_dir is removed."""
    try:
        yield from _read_prefix(path, length)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


@app.route("/capture/<capture_id>/download", methods=["GET"])
def capture_download(capture_id):
    m = manager()
    meta = m.get(capture_id)
    if not meta:
        return jsonify({"error": "Capture not found"}), 404
    parts = m.parts(capture_id)
    if not parts:
        return jsonify({"error": "The capture holds no packets"}), 404
    work_dir = tempfile.mkdtemp(prefix="capture_")
    try:
        if len(parts) == 1:
            # Sent in place. If dumpcap is still writing it, only the complete
            # records present now are sent.
            source = parts[0]
            length = pcap_repair.complete_length(source)
            if length is None:
                length = os.path.getsize(source)
        else:
            if meta.get("status") == "running":
                # mergecap fails on the partial record of the file being written.
                parts[-1] = _complete_copy(parts[-1], work_dir)
            source = os.path.join(work_dir, "capture.pcap")
            subprocess.run(["mergecap", "-w", source] + parts,
                           check=True, capture_output=True, timeout=900)
            length = os.path.getsize(source)
    except subprocess.CalledProcessError:
        logger.exception("Merging capture %s failed", capture_id)
        shutil.rmtree(work_dir, ignore_errors=True)
        return jsonify({"error": "Merging the capture's files failed"}), 500
    except Exception:
        logger.exception("Preparing capture %s failed", capture_id)
        shutil.rmtree(work_dir, ignore_errors=True)
        return jsonify({"error": "Internal server error"}), 500
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", meta.get("name") or "capture").strip("_")[:60] or "capture"
    download_name = f"{safe}_{capture_id}.pcap"
    return Response(
        _stream_and_remove(source, length, work_dir),
        mimetype="application/vnd.tcpdump.pcap",
        headers={
            "Content-Disposition": f"attachment; filename={download_name}",
            "Content-Length": str(length),
        },
    )


# ── Active probing (Nmap) — matches docs/Deliverable/api_profiling_probing.html ──

_SAFE_TARGET = re.compile(r'^[a-zA-Z0-9.\-/]+$')
_CVE_PATTERN = re.compile(r"CVE-\d{4}-\d+")

# Profiles (fast, deep, vuln, 5g, custom) and their Nmap runs: nmap_plan.py.

_scan_lock = threading.Lock()
_scan_result = {"status": "idle", "message": "No scan has been dispatched yet.", "results": []}


def _parse_nmap_xml(xml_text):
    results = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return results

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.get("state") if status_el is not None else "unknown"

        addr_el = host_el.find("address")
        host_ip = addr_el.get("addr") if addr_el is not None else None
        if not host_ip:
            continue

        hostname = None
        hostname_el = host_el.find("hostnames/hostname")
        if hostname_el is not None:
            hostname = hostname_el.get("name")

        ports = []
        ports_el = host_el.find("ports")
        if ports_el is not None:
            for port_el in ports_el.findall("port"):
                port_state_el = port_el.find("state")
                port_state = port_state_el.get("state") if port_state_el is not None else "unknown"
                if not nmap_plan.keep_port(port_el.get("protocol"), port_state):
                    continue

                service_el = port_el.find("service")
                service_name = service_el.get("name", "") if service_el is not None else ""
                product = service_el.get("product", "") if service_el is not None else ""
                version_str = service_el.get("version", "") if service_el is not None else ""
                version = " ".join(v for v in [product, version_str] if v).strip()

                cves = set()
                for script_el in port_el.findall("script"):
                    cves.update(_CVE_PATTERN.findall(script_el.get("output", "")))

                ports.append({
                    "port": int(port_el.get("portid")),
                    "protocol": port_el.get("protocol"),
                    "state": port_state,
                    "service": service_name,
                    "version": version,
                    "cves": sorted(cves),
                })

        results.append({
            "host": host_ip,
            "hostname": hostname,
            "state": state,
            "ports": ports,
        })

    return results


def _run_nmap(runs, skipped):
    """Runs the plan's Nmap commands one after another within the scan
    timeout (SCAN_TIMEOUT_MINUTES) and stores the merged hosts."""
    global _scan_result
    deadline = time.monotonic() + nmap_plan.scan_timeout_seconds()
    try:
        result_lists = []
        for run in runs:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(run.command(), 0)
            proc = subprocess.run(run.command(), capture_output=True, text=True, timeout=remaining)
            if proc.returncode != 0 and not proc.stdout.strip():
                detail = " ".join(line.strip() for line in proc.stderr.splitlines() if line.strip())
                raise RuntimeError("Nmap failed: " + (detail[:500] or "exit %d" % proc.returncode))
            result_lists.append(_parse_nmap_xml(proc.stdout))
        message = "Scan completed successfully."
        if skipped:
            message += " Service addresses were not scanned for UDP/SCTP (TCP connect scan only)."
        with _scan_lock:
            _scan_result = {"status": "completed", "message": message,
                            "results": nmap_plan.merge(result_lists)}
    except subprocess.TimeoutExpired:
        with _scan_lock:
            _scan_result = {"status": "error", "message": "Scan timed out.", "results": []}
    except Exception as e:
        logger.exception("Nmap scan failed")
        with _scan_lock:
            _scan_result = {"status": "error", "message": str(e), "results": []}


def _target_list(value, key):
    if value is None:
        return []
    if not isinstance(value, list) or not value:
        raise nmap_plan.PlanError(f"'{key}' must be a non-empty array.")
    for t in value:
        if not isinstance(t, str) or not _SAFE_TARGET.match(t):
            raise nmap_plan.PlanError(f"Invalid target: {t!r}")
    return value


@app.route("/run-nmap-async", methods=["POST"])
def run_nmap_async():
    """Body: target (one) or targets (list), optional connect_targets
    (Service ClusterIPs, scanned with -sT -Pn), profile (fast, deep, vuln,
    5g, custom; default deep) and, for custom only, ports, scan_type,
    skip_discovery, version_detection."""
    data = request.get_json(silent=True) or {}
    target = data.get("target")
    profile = data.get("profile", "deep")
    try:
        if target is not None and data.get("targets") is not None:
            raise nmap_plan.PlanError("Give either 'target' or 'targets', not both.")
        targets = _target_list([target] if target is not None else data.get("targets"), "targets")
        connect_targets = _target_list(data.get("connect_targets"), "connect_targets")
        if not targets and not connect_targets:
            raise nmap_plan.PlanError("One of 'target', 'targets' or 'connect_targets' must be present.")
        options = {k: data[k] for k in nmap_plan.CUSTOM_FIELDS if k in data}
        runs, skipped = nmap_plan.plan(targets, connect_targets, profile, options)
        nmap_plan.check_size(runs)
    except nmap_plan.PlanError as exc:
        return jsonify({"status": "error", "message": str(exc)}), 400

    with _scan_lock:
        _scan_result["status"] = "running"
        _scan_result["message"] = "Scan in progress."
        _scan_result["results"] = []

    thread = threading.Thread(target=_run_nmap, args=(runs, skipped), daemon=True)
    thread.start()
    return jsonify({"status": "accepted", "message": "Nmap scan started.", "runs": len(runs)}), 202


@app.route("/get-nmap-results", methods=["GET"])
def get_nmap_results():
    with _scan_lock:
        result = dict(_scan_result)
    return jsonify(result), 200


def _shutdown(signum, frame):
    # Stop dumpcap and Zeek with the server; a running capture stays marked
    # running and resumes on the next start if its time is not over.
    manager().shutdown()
    sys.exit(0)


if __name__ == "__main__":
    m = manager()
    logger.info("Capture mode: %s", m.mode)
    m.recover()
    threading.Thread(target=m.run_forever, daemon=True, name="capture-check").start()
    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "5005")))
