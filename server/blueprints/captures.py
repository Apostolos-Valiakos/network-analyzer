"""On-demand packet capture on the sensor (Host Files/capture_manager.py).

The sensor captures only while a capture runs (CAPTURE_MODE=on-demand), or all
the time (continuous). These routes proxy its /capture/* endpoints: status,
start and stop (admins), the list of captures, download, and a full analysis
of a capture as if it had been uploaded.
"""
import logging
import os
import re
from datetime import datetime
from pathlib import Path

import requests
from flasgger import swag_from
from flask import Blueprint, Response, jsonify, request
from flask_jwt_extended import jwt_required

import settings
from access import current_user_id, is_admin
from analysis_service import cleanup_packet_caches
from blueprints import pcaps
from extensions import limiter
from pcap_repair import trim_incomplete_tail
from settings import PCAP_GEN_OUTPUT_DIR, doc

logger = logging.getLogger(__name__)

bp = Blueprint("captures", __name__)

_CAPTURE_ID = re.compile(r"^[0-9]{8}-[0-9]{6}(-[0-9]+)?$")
_SHORT_TIMEOUT = 15
_FILE_TIMEOUT = (10, 600)   # connect, then up to 10 min between chunks (merging)


class _SensorError(Exception):
    def __init__(self, response):
        self.response = response


def _sensor(method, path, **kwargs):
    """Calls the sensor; raises _SensorError carrying the response to send."""
    kwargs.setdefault("timeout", _SHORT_TIMEOUT)
    try:
        res = requests.request(method, settings.sensor_url(path),
                               headers=settings.sensor_headers(), **kwargs)
    except requests.exceptions.ConnectionError:
        raise _SensorError((jsonify({"error": "Sensor is unreachable"}), 503))
    except requests.exceptions.Timeout:
        raise _SensorError((jsonify({"error": "Sensor request timed out"}), 504))
    if res.status_code == 404 and path == "/capture/status":
        raise _SensorError((jsonify({
            "error": "The sensor does not support on-demand capture; update the sensor"}), 502))
    if 400 <= res.status_code < 500 and res.status_code != 401:
        # The sensor's own refusal (bad duration, already running, not found).
        try:
            message = res.json().get("error") or "Refused by the sensor"
        except ValueError:
            message = "Refused by the sensor"
        raise _SensorError((jsonify({"error": message}), res.status_code))
    if res.status_code >= 400:
        logger.error("Sensor %s %s answered %s", method, path, res.status_code)
        raise _SensorError((jsonify({"error": "The sensor answered with an error"}), 502))
    return res


def _json(method, path, **kwargs):
    res = _sensor(method, path, **kwargs)
    try:
        return res.json(), res.status_code
    except ValueError:
        logger.error("Sensor %s %s answered with invalid JSON", method, path)
        raise _SensorError((jsonify({"error": "The sensor answered with invalid JSON"}), 502))


def _admin_only():
    if not is_admin(current_user_id()):
        return jsonify({"error": "Only admins can start or stop captures"}), 403
    return None


def _check_id(capture_id):
    if not _CAPTURE_ID.match(capture_id):
        return jsonify({"error": "Invalid capture id"}), 400
    return None


@bp.route("/v1/captures/status", methods=["GET"])
@jwt_required()
@swag_from(doc("captures_status.yml"))
def capture_status():
    try:
        body, _ = _json("GET", "/capture/status")
    except _SensorError as err:
        return err.response
    return jsonify(body), 200


@bp.route("/v1/captures/start", methods=["POST"])
@jwt_required()
@swag_from(doc("captures_start.yml"))
def capture_start():
    denied = _admin_only()
    if denied:
        return denied
    body = request.get_json(silent=True)
    if body is None:
        body = {}
    if not isinstance(body, dict):
        return jsonify({"error": "The body must be a JSON object"}), 400
    payload = {}
    name = body.get("name")
    if name is not None:
        if not isinstance(name, str):
            return jsonify({"error": "name must be a string"}), 400
        payload["name"] = name
    minutes = body.get("duration_minutes")
    if minutes is not None:
        if isinstance(minutes, bool) or not isinstance(minutes, (int, float)) or minutes <= 0:
            return jsonify({"error": "duration_minutes must be a positive number"}), 400
        payload["duration_seconds"] = int(round(minutes * 60))
    try:
        meta, _ = _json("POST", "/capture/start", json=payload)
    except _SensorError as err:
        return err.response
    return jsonify(meta), 201


@bp.route("/v1/captures/stop", methods=["POST"])
@jwt_required()
@swag_from(doc("captures_stop.yml"))
def capture_stop():
    denied = _admin_only()
    if denied:
        return denied
    try:
        meta, _ = _json("POST", "/capture/stop")
    except _SensorError as err:
        return err.response
    return jsonify(meta), 200


@bp.route("/v1/captures", methods=["GET"])
@jwt_required()
@swag_from(doc("captures_list.yml"))
def capture_list():
    try:
        body, _ = _json("GET", "/capture/list")
    except _SensorError as err:
        return err.response
    return jsonify(body), 200


def _download_name(res, capture_id):
    disposition = res.headers.get("Content-Disposition", "")
    match = re.search(r"filename=([A-Za-z0-9_.-]+\.pcap)", disposition)
    return match.group(1) if match else f"capture_{capture_id}.pcap"


@bp.route("/v1/captures/<capture_id>/download", methods=["GET"])
@jwt_required()
@swag_from(doc("captures_download.yml"))
def capture_download(capture_id):
    bad = _check_id(capture_id)
    if bad:
        return bad
    try:
        res = _sensor("GET", f"/capture/{capture_id}/download", stream=True, timeout=_FILE_TIMEOUT)
    except _SensorError as err:
        return err.response
    headers = {"Content-Disposition": f"attachment; filename={_download_name(res, capture_id)}"}
    if res.headers.get("Content-Length"):
        headers["Content-Length"] = res.headers["Content-Length"]
    return Response(res.iter_content(chunk_size=1 << 16),
                    content_type="application/vnd.tcpdump.pcap", headers=headers)


@bp.route("/v1/captures/<capture_id>/analyze", methods=["POST"])
@jwt_required()
@limiter.limit("5 per minute")
@swag_from(doc("captures_analyze.yml"))
def capture_analyze(capture_id):
    bad = _check_id(capture_id)
    if bad:
        return bad
    try:
        res = _sensor("GET", f"/capture/{capture_id}/download", stream=True, timeout=_FILE_TIMEOUT)
    except _SensorError as err:
        return err.response

    cleanup_packet_caches()
    original = _download_name(res, capture_id)
    unique_name = f"{datetime.now().strftime('%Y%m%d%H%M%S')}_{original}"
    pcap_path = Path(PCAP_GEN_OUTPUT_DIR) / unique_name
    partial = Path(f"{pcap_path}.part")
    try:
        with open(partial, "wb") as f:
            for chunk in res.iter_content(chunk_size=1 << 16):
                f.write(chunk)
        os.replace(partial, pcap_path)
    except (requests.exceptions.RequestException, OSError):
        logger.exception("Copying capture %s from the sensor failed", capture_id)
        partial.unlink(missing_ok=True)
        return jsonify({"error": "Copying the capture from the sensor failed"}), 502
    trim_incomplete_tail(str(pcap_path))
    body = request.get_json(silent=True)
    model_name = body.get("model_name", "rule_based") if isinstance(body, dict) else "rule_based"
    return pcaps.analyze_stored_pcap(pcap_path, original, "capture", model_name)
