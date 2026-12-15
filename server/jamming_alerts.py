"""
Jamming alerts from SNT's xApp.

The xApp sends, about once a second per gNB, a status line, and on a change
an event line (jamming_detected, type_changed, cleared):

    {"session_id": "xtrust-gnb-01", "timestamp": "2026-12-14T10:42:19.511Z",
     "event": "jamming_detected", "jamming_class": "constant",
     "confidence": 0.95, "jammed_slot_ratio": 1.0}

POST /v1/ingest/alerts takes one such object, a JSON array of them, or
JSON lines (one object per line). Every valid record is stored in
jamming_alerts; invalid ones are listed in the response. Event and class
values are not checked against a list, so SNT can add new ones. A resent
record (same timestamp, session and event) is stored once.

Settings, read on every call:
  ALERTS_TOKEN            when set, requests need "Authorization: Bearer <it>";
                          unset (the default) the endpoint is open
  ALERTS_RATE_LIMIT       per client IP (default "300 per minute")
  ALERTS_MAX_BYTES        request body size (default 1048576)
  ALERTS_MAX_RECORDS      records per request (default 1000)
  ALERTS_RETENTION_HOURS  rows older than this, by PENM's receive time, are
                          deleted (default 168)

The three event types also become WP5 notices (R13). No Flask imports, so
the logic is testable without requests.
"""
import hmac
import json
import logging
import math
import os
import re
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func

import wp5_notices
from models import JammingAlert, db, utc_from_timestamp, utc_now

logger = logging.getLogger(__name__)

FIELDS = ("session_id", "timestamp", "event", "jamming_class", "confidence", "jammed_slot_ratio")
STATUS_EVENT = "status"
# Events that become WP5 notices. Status lines never do.
NOTICES = {
    "jamming_detected": "PENM::Jamming_Detected",
    "type_changed": "PENM::Jamming_Type_Changed",
    "cleared": "PENM::Jamming_Cleared",
}
_NOTICE_TEXT = {
    "jamming_detected": "Jamming detected",
    "type_changed": "Jamming type changed",
    "cleared": "Jamming cleared",
}
MAX_SESSION_ID = 128
MAX_LABEL = 64
_PRUNE_EVERY_SECONDS = 60

_ISO = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[Tt ](\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?"
    r"(Z|z|[+-]\d{2}:?\d{2})$"
)
_prune_lock = threading.Lock()
_last_prune = 0.0


class BadRequest(ValueError):
    """The whole request is unusable (HTTP 400): not JSON, empty, too many records."""


class AllRejected(ValueError):
    """Every record was invalid (HTTP 400). `rejected` says why, per record."""

    def __init__(self, rejected: List[Dict[str, Any]]):
        super().__init__("No valid alert in the request")
        self.rejected = rejected


# ── Settings ──────────────────────────────────────────────────────────────────


def rate_limit() -> str:
    return os.getenv("ALERTS_RATE_LIMIT", "300 per minute")


def max_bytes() -> int:
    return int(os.getenv("ALERTS_MAX_BYTES", "1048576"))


def max_records() -> int:
    return int(os.getenv("ALERTS_MAX_RECORDS", "1000"))


def retention_seconds() -> float:
    return float(os.getenv("ALERTS_RETENTION_HOURS", "168")) * 3600


def token_ok(authorization: Optional[str]) -> bool:
    """True when ALERTS_TOKEN is unset (open endpoint), or when the
    Authorization header is "Bearer <ALERTS_TOKEN>" (constant-time compare)."""
    expected = os.getenv("ALERTS_TOKEN", "")
    if not expected:
        return True
    scheme, _, presented = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not presented.strip():
        return False
    return hmac.compare_digest(presented.strip().encode(), expected.encode())


# ── Parsing and validation ────────────────────────────────────────────────────


class _BadLine:
    """A JSON-lines line that is not JSON; rejected like an invalid record."""

    def __init__(self, error: str):
        self.error = error


def parse_body(raw: bytes) -> List[Any]:
    """The records in a request body: one object, an array, or JSON lines."""
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise BadRequest("The body must be UTF-8 JSON")
    if not text.strip():
        raise BadRequest("The body is empty")
    try:
        body = json.loads(text)
    except json.JSONDecodeError:
        lines = [line for line in text.splitlines() if line.strip()]
        if len(lines) < 2:
            raise BadRequest("The body is not valid JSON")
        records = []
        for number, line in enumerate(lines, start=1):
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                records.append(_BadLine(f"line {number} is not valid JSON"))
    else:
        if isinstance(body, dict):
            records = [body]
        elif isinstance(body, list):
            records = body
        else:
            raise BadRequest("Expected a JSON object, an array of objects, or JSON lines")
    if not records:
        raise BadRequest("The body holds no records")
    if len(records) > max_records():
        raise BadRequest(
            f"Too many records in one request ({len(records)}); the limit is {max_records()}"
        )
    return records


def parse_timestamp(value: Any) -> datetime:
    """An ISO-8601 time with Z or an offset, as naive UTC. A time without a
    zone is rejected: it could be any zone."""
    if not isinstance(value, str):
        raise ValueError("timestamp must be an ISO-8601 string")
    match = _ISO.match(value.strip())
    if not match:
        raise ValueError(
            "timestamp must be ISO-8601 with a time zone, e.g. 2026-12-14T10:42:19.511Z"
        )
    date, clock, fraction, zone = match.groups()
    micro = (fraction or "").ljust(6, "0")[:6]
    zone = "+00:00" if zone in ("Z", "z") else zone
    if ":" not in zone:
        zone = zone[:3] + ":" + zone[3:]
    try:
        parsed = datetime.fromisoformat(f"{date}T{clock}.{micro}{zone}")
    except ValueError:
        raise ValueError(f"timestamp is not a valid date and time: {value}")
    return parsed.astimezone(timezone.utc).replace(tzinfo=None)


def _label(record: Dict[str, Any], key: str, limit: int) -> str:
    value = record.get(key)
    if value is None:
        raise ValueError(f"{key} is required")
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string")
    if not value or len(value) > limit:
        raise ValueError(f"{key} must be 1 to {limit} characters")
    if not value.isprintable():
        raise ValueError(f"{key} must not contain control characters")
    return value


def _fraction(record: Dict[str, Any], key: str) -> float:
    value = record.get(key)
    if value is None:
        raise ValueError(f"{key} is required")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{key} must be a number")
    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise ValueError(f"{key} must be between 0 and 1")
    return float(value)


def validate(record: Any) -> Dict[str, Any]:
    """One record as a row, or ValueError with the reason. Fields other than
    the six documented ones are ignored."""
    if isinstance(record, _BadLine):
        raise ValueError(record.error)
    if not isinstance(record, dict):
        raise ValueError("each record must be a JSON object")
    if record.get("timestamp") is None:
        raise ValueError("timestamp is required")
    return {
        "session_id": _label(record, "session_id", MAX_SESSION_ID),
        "ts": parse_timestamp(record["timestamp"]),
        "event": _label(record, "event", MAX_LABEL),
        "jamming_class": _label(record, "jamming_class", MAX_LABEL),
        "confidence": _fraction(record, "confidence"),
        "jammed_slot_ratio": _fraction(record, "jammed_slot_ratio"),
    }


# ── Storage ───────────────────────────────────────────────────────────────────


def _insert_ignoring_duplicates(row: Dict[str, Any]) -> bool:
    """Inserts one row; False when the same (ts, session, event) is stored."""
    dialect = db.engine.dialect.name
    if dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert
    elif dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert
    else:
        exists = db.session.get(JammingAlert, (row["ts"], row["session_id"], row["event"]))
        if exists is not None:
            return False
        db.session.add(JammingAlert(**row))
        db.session.flush()
        return True
    stmt = insert(JammingAlert.__table__).values(**row).on_conflict_do_nothing(
        index_elements=["ts", "session_id", "event"]
    )
    return db.session.execute(stmt).rowcount == 1


def _prune(now: float) -> None:
    """Deletes rows past the retention, at most once a minute (the xApp
    posts every second)."""
    global _last_prune
    with _prune_lock:
        if now - _last_prune < _PRUNE_EVERY_SECONDS:
            return
        _last_prune = now
    cutoff = utc_from_timestamp(now - retention_seconds())
    JammingAlert.query.filter(JammingAlert.received_at < cutoff).delete(
        synchronize_session=False
    )


def ingest(records: List[Any]) -> Dict[str, Any]:
    """Stores the valid records. Returns the response body and the stored
    rows (for the live feed and the WP5 notices); raises AllRejected when no
    record is valid. Commits."""
    received_at = utc_now()
    rows, rejected = [], []
    for index, record in enumerate(records):
        try:
            row = validate(record)
        except ValueError as exc:
            rejected.append({"index": index, "error": str(exc)})
            continue
        row["received_at"] = received_at
        rows.append(row)
    if not rows:
        raise AllRejected(rejected)

    stored, duplicates, seen = [], 0, set()
    for row in rows:
        key = (row["ts"], row["session_id"], row["event"])
        if key in seen or not _insert_ignoring_duplicates(row):
            duplicates += 1
            continue
        seen.add(key)
        stored.append(row)
    _prune(time.time())
    db.session.commit()

    body = {"status": "ok", "received": len(records), "stored": len(stored),
            "duplicates": duplicates}
    if rejected:
        body["rejected"] = rejected
    return {"body": body, "stored": [serialize_row(r) for r in stored]}


def emit_notices(stored: List[Dict[str, Any]]) -> None:
    """One WP5 notice per newly stored jamming_detected, type_changed or
    cleared record. The identifier is session + timestamp + event, so only an
    exact resend is suppressed, never a real transition."""
    for alert in stored:
        note = NOTICES.get(alert["event"])
        if note is None:
            continue
        wp5_notices.emit_notice(
            note=note,
            msg=(
                f"{_NOTICE_TEXT[alert['event']]} on {alert['session_id']}: "
                f"class {alert['jamming_class']}, confidence {alert['confidence']:.2f}, "
                f"jammed slot ratio {alert['jammed_slot_ratio']:.2f} "
                f"(xApp time {alert['timestamp_iso']})"
            ),
            sub=alert["session_id"],
            identifier=f"jamming:{alert['session_id']}:{alert['timestamp_iso']}:{alert['event']}",
        )


# ── Reading ───────────────────────────────────────────────────────────────────


def _epoch(value: datetime) -> float:
    return value.replace(tzinfo=timezone.utc).timestamp()


def _iso(value: datetime) -> str:
    return value.replace(tzinfo=timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def serialize_row(row) -> Dict[str, Any]:
    """A stored alert for the API: times as Unix epoch seconds, plus the
    xApp's time as ISO-8601 UTC."""
    get = row.get if isinstance(row, dict) else lambda k: getattr(row, k)
    return {
        "session_id": get("session_id"),
        "timestamp": _epoch(get("ts")),
        "timestamp_iso": _iso(get("ts")),
        "event": get("event"),
        "jamming_class": get("jamming_class"),
        "confidence": get("confidence"),
        "jammed_slot_ratio": get("jammed_slot_ratio"),
        "received_at": _epoch(get("received_at")),
    }


def list_alerts(start: float, end: float, session_id: Optional[str] = None,
                events: Optional[List[str]] = None, limit: int = 1000) -> List[Dict[str, Any]]:
    """Alerts with an xApp time in [start, end], newest first."""
    query = JammingAlert.query.filter(
        JammingAlert.ts >= utc_from_timestamp(start), JammingAlert.ts <= utc_from_timestamp(end)
    )
    if session_id:
        query = query.filter(JammingAlert.session_id == session_id)
    if events:
        query = query.filter(JammingAlert.event.in_(events))
    rows = query.order_by(JammingAlert.ts.desc(), JammingAlert.event).limit(limit).all()
    return [serialize_row(r) for r in rows]


def current_state() -> List[Dict[str, Any]]:
    """Per session: the newest record, since when the session has been in
    its current class, and its newest non-status event."""
    sessions = [s for (s,) in db.session.query(JammingAlert.session_id).distinct().all()]
    out = []
    for session in sorted(sessions):
        base = JammingAlert.query.filter(JammingAlert.session_id == session)
        latest = base.order_by(JammingAlert.ts.desc()).first()
        last_other = (
            db.session.query(func.max(JammingAlert.ts))
            .filter(JammingAlert.session_id == session,
                    JammingAlert.jamming_class != latest.jamming_class)
            .scalar()
        )
        since_query = db.session.query(func.min(JammingAlert.ts)).filter(
            JammingAlert.session_id == session
        )
        if last_other is not None:
            since_query = since_query.filter(JammingAlert.ts > last_other)
        since = since_query.scalar()
        last_event = (
            base.filter(JammingAlert.event != STATUS_EVENT)
            .order_by(JammingAlert.ts.desc())
            .first()
        )
        state = serialize_row(latest)
        state["class_since"] = _epoch(since)
        state["last_event"] = serialize_row(last_event) if last_event is not None else None
        out.append(state)
    return out


def reset_prune_clock() -> None:
    """For tests: the next ingest prunes again."""
    global _last_prune
    _last_prune = 0.0

