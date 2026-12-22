"""
Periodic role snapshots of the live network.

Every SNAPSHOT_INTERVAL_SECONDS (default 60, at least 60) a background thread:
  0. asks the sensor whether it is capturing (/capture/status); captures are
     on demand, so while none runs the round is skipped (logged once when
     this changes) and the latest roles stay those of the last capture,
  1. fetches the last interval of traffic from the sensor (/get-pcap slice),
  2. saves it as RESULTS_OUTPUT_DIR/latest_snapshot.pcap (atomically, trimmed),
     which POST /v1/analyze_live analyses on demand,
  3. runs the role engine on it and stores one RoleSnapshot row per IP,
     which GET /v1/network/roles/latest serves,
  4. deletes snapshot rows older than SNAPSHOT_RETENTION_HOURS (default 168).

SNAPSHOT_ENABLED=false turns it off. Production runs one gunicorn worker, so
there is exactly one scheduler; start_scheduler() is also safe to call twice.
"""
import logging
import os
import threading
import time

import requests

import settings
from models import db, RoleSnapshot
from pcap_repair import trim_incomplete_tail
from role_engine import assess_pcap

logger = logging.getLogger(__name__)

SNAPSHOT_NAME = "latest_snapshot.pcap"
_FETCH_TIMEOUT = 120

_started = False
_start_lock = threading.Lock()
_last_capturing = None   # the sensor's capture state at the previous round


def interval_seconds() -> int:
    return settings.snapshot_interval_seconds()


def retention_seconds() -> int:
    return int(float(os.getenv("SNAPSHOT_RETENTION_HOURS", "168")) * 3600)


def enabled() -> bool:
    return os.getenv("SNAPSHOT_ENABLED", "true").strip().lower() not in ("0", "false", "no", "off")


def snapshot_path() -> str:
    return os.path.join(settings.RESULTS_OUTPUT_DIR, SNAPSHOT_NAME)


def sensor_capturing() -> bool:
    """Whether the sensor captures now. A sensor without /capture/status (an
    older version, always capturing) counts as capturing. Raises on failure."""
    response = requests.get(
        settings.sensor_url("/capture/status"),
        headers=settings.sensor_headers(),
        timeout=30,
    )
    if response.status_code == 404:
        return True
    response.raise_for_status()
    return bool(response.json().get("capturing"))


def fetch_snapshot(window_seconds: int) -> str:
    """Downloads the sensor's slice of the last `window_seconds` into
    latest_snapshot.pcap and returns its path. Raises on any failure."""
    end_time = time.time()
    start_time = end_time - window_seconds
    response = requests.get(
        settings.sensor_url("/get-pcap"),
        params={"start_time": start_time, "end_time": end_time},
        headers=settings.sensor_headers(),
        stream=True,
        timeout=_FETCH_TIMEOUT,
    )
    response.raise_for_status()

    os.makedirs(settings.RESULTS_OUTPUT_DIR, exist_ok=True)
    final = snapshot_path()
    partial = f"{final}.{os.getpid()}.part"
    try:
        with open(partial, "wb") as f:
            for chunk in response.iter_content(chunk_size=1 << 16):
                f.write(chunk)
        trim_incomplete_tail(partial)
        # Atomic, so /v1/analyze_live never reads a half-written file.
        os.replace(partial, final)
    finally:
        if os.path.exists(partial):
            os.remove(partial)
    return final


def store_roles(pcap_path: str, taken_at: float) -> int:
    """Runs the role engine on the snapshot and stores one RoleSnapshot row per
    IP. Returns the number of rows stored."""
    warnings = []
    assessments = assess_pcap(pcap_path, warnings=warnings)
    for message in warnings:
        logger.warning("Role snapshot: %s", message)
    db.session.bulk_save_objects([
        RoleSnapshot(
            ts=taken_at,
            ip_address=ip,
            role=a.role,
            confidence=a.confidence,
            reasoning=a.reasoning,
            source="pcap",
        )
        for ip, a in assessments.items()
    ])
    cutoff = taken_at - retention_seconds()
    RoleSnapshot.query.filter(RoleSnapshot.ts < cutoff).delete(synchronize_session=False)
    db.session.commit()
    return len(assessments)


def run_role_snapshot(app) -> None:
    """One scheduler tick. Never raises: a failed tick is logged and the next
    one tries again."""
    global _last_capturing
    with app.app_context():
        taken_at = time.time()
        try:
            capturing = sensor_capturing()
        except requests.exceptions.RequestException as exc:
            logger.warning("Role snapshot: could not ask the sensor whether it captures: %s", exc)
            return
        except ValueError:
            logger.exception("Role snapshot: the sensor's capture status was not valid JSON")
            return
        if capturing != _last_capturing:
            if capturing:
                logger.info("Role snapshot: the sensor is capturing; snapshots run")
            else:
                logger.info("Role snapshot: the sensor is not capturing; snapshots are skipped until a capture starts")
            _last_capturing = capturing
        if not capturing:
            return
        try:
            path = fetch_snapshot(interval_seconds())
        except requests.exceptions.RequestException as exc:
            logger.warning("Role snapshot: could not fetch a slice from the sensor: %s", exc)
            return
        except Exception:
            logger.exception("Role snapshot: saving the slice failed")
            return
        try:
            count = store_roles(path, taken_at)
            logger.info("Role snapshot: stored roles for %d IPs", count)
        except Exception:
            db.session.rollback()
            logger.exception("Role snapshot: role assessment failed")


def _loop(app, stop: threading.Event) -> None:
    while not stop.is_set():
        started = time.monotonic()
        run_role_snapshot(app)
        took = time.monotonic() - started
        interval = interval_seconds()
        if took > interval:
            # The next slice starts late, so its window skips part of the
            # traffic: raise SNAPSHOT_INTERVAL_SECONDS if this repeats.
            logger.warning("Role snapshot took %.0f s, longer than the %d s interval", took, interval)
        stop.wait(max(0.0, interval - took))


def start_scheduler(app, stop: threading.Event = None):
    """Starts the snapshot thread once per process. Returns the thread, or
    None when disabled or already running."""
    global _started
    if not enabled():
        logger.info("Role snapshots disabled (SNAPSHOT_ENABLED=false)")
        return None
    with _start_lock:
        if _started:
            return None
        _started = True
    thread = threading.Thread(
        target=_loop, args=(app, stop or threading.Event()), name="role-snapshots", daemon=True
    )
    thread.start()
    logger.info("Role snapshots every %d s", interval_seconds())
    return thread
