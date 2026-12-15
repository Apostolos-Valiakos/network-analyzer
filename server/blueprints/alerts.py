"""Jamming alerts from SNT's xApp: ingest, listing and current state."""
import logging
import time

from flasgger import swag_from
from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required

import jamming_alerts
from blueprints.monitoring import generate_csv_response
from extensions import limiter, socketio
from models import db, utc_from_timestamp
from settings import doc

logger = logging.getLogger(__name__)

bp = Blueprint("alerts", __name__)

_MAX_LIST = 10000


@bp.route("/v1/ingest/alerts", methods=["POST"])
@limiter.limit(lambda: jamming_alerts.rate_limit())
@swag_from(doc("ingest_alerts.yml"))
def ingest_alerts():
    """Receives jamming status lines and events from SNT's xApp."""
    if not jamming_alerts.token_ok(request.headers.get("Authorization")):
        return jsonify({"error": "Unauthorized"}), 401
    limit = jamming_alerts.max_bytes()
    if request.content_length is not None and request.content_length > limit:
        return jsonify({"error": f"The body is larger than {limit} bytes"}), 413
    raw = request.get_data(cache=False)
    if len(raw) > limit:
        return jsonify({"error": f"The body is larger than {limit} bytes"}), 413
    try:
        records = jamming_alerts.parse_body(raw)
        result = jamming_alerts.ingest(records)
    except jamming_alerts.BadRequest as exc:
        return jsonify({"error": str(exc)}), 400
    except jamming_alerts.AllRejected as exc:
        db.session.rollback()
        return jsonify({"error": str(exc), "received": len(records),
                        "rejected": exc.rejected}), 400
    except Exception:
        db.session.rollback()
        logger.exception("ingest_alerts failed")
        return jsonify({"error": "Internal server error"}), 500

    # The alerts are stored; the live feed and the notices are best-effort.
    if result["stored"]:
        try:
            socketio.emit("jamming_alert", result["stored"])
        except Exception:
            logger.exception("jamming_alert live feed failed")
        jamming_alerts.emit_notices(result["stored"])
    return jsonify(result["body"]), 200


_BAD_PARAMS = "start_time and end_time must be Unix timestamps in seconds, and limit an integer"


@bp.route("/v1/alerts", methods=["GET"])
@jwt_required()
@swag_from(doc("get_alerts.yml"))
def get_alerts():
    """Stored jamming alerts in a time range, newest first."""
    try:
        start = float(request.args.get("start_time", 0))
        end = float(request.args.get("end_time", time.time()))
        limit = int(request.args.get("limit", 1000))
        utc_from_timestamp(start)
        utc_from_timestamp(end)
    except (ValueError, OverflowError, OSError):
        return jsonify({"error": _BAD_PARAMS}), 400
    if not (1 <= limit <= _MAX_LIST):
        return jsonify({"error": f"limit must be between 1 and {_MAX_LIST}"}), 400
    resp_format = request.args.get("format", "json").lower()
    if resp_format not in ("json", "csv"):
        return jsonify({"error": "format must be json or csv"}), 400
    events = [e.strip() for e in request.args.get("events", "").split(",") if e.strip()]
    try:
        rows = jamming_alerts.list_alerts(
            start, end, session_id=request.args.get("session_id") or None,
            events=events or None, limit=limit,
        )
    except Exception:
        logger.exception("get_alerts failed")
        return jsonify({"error": "Internal server error"}), 500
    if resp_format == "csv":
        return generate_csv_response(rows, "jamming_alerts.csv")
    return jsonify(rows), 200


@bp.route("/v1/alerts/state", methods=["GET"])
@jwt_required()
@swag_from(doc("get_alerts_state.yml"))
def get_alerts_state():
    """The newest jamming state of every session."""
    try:
        return jsonify(jamming_alerts.current_state()), 200
    except Exception:
        logger.exception("get_alerts_state failed")
        return jsonify({"error": "Internal server error"}), 500
