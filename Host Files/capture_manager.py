"""On-demand packet capture on the sensor.

dumpcap (packets) and Zeek (flow log, shipped by zeek_agent.py) run only while
a capture runs. pcap_server.py exposes start/stop/status/list/download; the
backend drives them from the Continuous Monitoring page.

CAPTURE_MODE
  on-demand   (default) nothing is captured until a capture is started. Each
              capture has a duration (CAPTURE_DEFAULT_MINUTES, at most
              CAPTURE_MAX_MINUTES) and stops at CAPTURE_MAX_BYTES of files.
  continuous  one capture without end or size cap, started with the sensor
              (the old behaviour); files older than RETENTION_MINUTES go.

One capture at a time. Each lives in generated_pcaps/captures/<id>/: dumpcap's
files capture_NNNNN_<local time>.pcap (a new file every RING_SECONDS) and
capture.json. Finished captures are deleted RETENTION_MINUTES after they end.
A capture running when the sensor stops resumes on start-up if its end time
has not passed (a new file of the same capture).

The capture filter (the sensor's exclusions) is read from CAPTURE_FILTER_FILE
on every check, so a running capture restarts its processes when it changes;
CAPTURE_FILTER is used when no file is set.
"""
import glob
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime

logger = logging.getLogger(__name__)

MODES = ("on-demand", "continuous")
_ID = re.compile(r"^[0-9]{8}-[0-9]{6}(-[0-9]+)?$")
_PART_GLOB = "capture_*.pcap"
_NAME_MAX = 80


class CaptureError(Exception):
    """A request the manager refuses; `status` is the HTTP status to answer."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _env_number(name, default, cast=int):
    raw = os.environ.get(name, "")
    try:
        value = cast(raw) if raw.strip() else default
    except ValueError:
        logger.error("%s=%r is not a number; using %s", name, raw, default)
        return default
    return value


def valid_capture_id(capture_id):
    return bool(_ID.match(capture_id or ""))


class CaptureManager:
    def __init__(self, pcap_dir, sensor_dir, popen=subprocess.Popen, clock=time.time):
        self.pcap_dir = pcap_dir
        self.sensor_dir = sensor_dir
        self.captures_dir = os.path.join(pcap_dir, "captures")
        self._popen = popen
        self._clock = clock
        mode = os.environ.get("CAPTURE_MODE", "on-demand").strip().lower()
        if mode not in MODES:
            logger.error("CAPTURE_MODE=%r is not one of %s; using on-demand", mode, MODES)
            mode = "on-demand"
        self.mode = mode
        self.interface = os.environ.get("CAPTURE_INTERFACE", "any") or "any"
        self.filter_file = os.environ.get("CAPTURE_FILTER_FILE", "")
        self.static_filter = os.environ.get("CAPTURE_FILTER", "")
        self.default_seconds = 60 * _env_number("CAPTURE_DEFAULT_MINUTES", 10)
        self.max_seconds = 60 * _env_number("CAPTURE_MAX_MINUTES", 1440)
        self.max_bytes = _env_number("CAPTURE_MAX_BYTES", 2 * 1024 ** 3)
        self.retention_seconds = 60 * _env_number("RETENTION_MINUTES", 1440)
        self.ring_seconds = _env_number("RING_SECONDS", 3600)
        self.zeek_restart_seconds = _env_number("ZEEK_RESTART_SECONDS", 86400)
        self.zeek_dir = os.environ.get("ZEEK_DIR") or os.path.join(sensor_dir, "zeek")
        self.zeek_bin = os.environ.get("ZEEK_BIN", "zeek")
        self.dumpcap_bin = os.environ.get("DUMPCAP_BIN", "dumpcap")
        self._lock = threading.RLock()
        self._procs = {}        # name -> Popen
        self._current = None    # metadata of the running capture
        self._filter = None     # filter the running processes use
        self._zeek_started = 0.0
        self.shipper_grace_seconds = 3   # time for zeek_agent to send the last flows

    # ── settings and listing ─────────────────────────────────────────────────
    def limits(self):
        return {
            "default_seconds": self.default_seconds,
            "max_seconds": self.max_seconds,
            "max_bytes": self.max_bytes,
            "retention_seconds": self.retention_seconds,
        }

    def current_filter(self):
        if self.filter_file:
            try:
                with open(self.filter_file, encoding="utf-8") as f:
                    return f.read().strip()
            except OSError:
                return self.static_filter
        return self.static_filter

    def _dir(self, capture_id):
        return os.path.join(self.captures_dir, capture_id)

    def parts(self, capture_id):
        """The capture's files, oldest first."""
        return sorted(glob.glob(os.path.join(self._dir(capture_id), _PART_GLOB)))

    def all_parts(self):
        return sorted(glob.glob(os.path.join(self.captures_dir, "*", _PART_GLOB)))

    def _size(self, capture_id):
        total = 0
        for path in self.parts(capture_id):
            try:
                total += os.path.getsize(path)
            except OSError:
                pass
        return total

    def _load(self, capture_id):
        try:
            with open(os.path.join(self._dir(capture_id), "capture.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def _save(self, meta):
        folder = self._dir(meta["id"])
        os.makedirs(folder, exist_ok=True)
        tmp = os.path.join(folder, "capture.json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(meta, f)
        os.replace(tmp, os.path.join(folder, "capture.json"))

    def _public(self, meta):
        out = dict(meta)
        out["size_bytes"] = self._size(meta["id"])
        out["files"] = len(self.parts(meta["id"]))
        return out

    def get(self, capture_id):
        if not valid_capture_id(capture_id):
            return None
        with self._lock:
            meta = self._load(capture_id)
            return self._public(meta) if meta else None

    def list(self):
        with self._lock:
            metas = []
            for folder in glob.glob(os.path.join(self.captures_dir, "*")):
                meta = self._load(os.path.basename(folder))
                if meta:
                    metas.append(self._public(meta))
        return sorted(metas, key=lambda m: m.get("started", 0), reverse=True)

    def status(self):
        with self._lock:
            current = self._public(self._current) if self._current else None
        return {"mode": self.mode, "capturing": current is not None,
                "current": current, "limits": self.limits()}

    # ── start and stop ───────────────────────────────────────────────────────
    def _new_id(self):
        base = datetime.fromtimestamp(self._clock()).strftime("%Y%m%d-%H%M%S")
        capture_id, n = base, 1
        while os.path.exists(self._dir(capture_id)):
            n += 1
            capture_id = f"{base}-{n}"
        return capture_id

    def start(self, name=None, duration_seconds=None):
        if self.mode == "continuous":
            raise CaptureError("The sensor captures continuously (CAPTURE_MODE=continuous)", 409)
        name = (name or "").strip()
        if len(name) > _NAME_MAX or any(ord(c) < 32 for c in name):
            raise CaptureError(f"name must be at most {_NAME_MAX} printable characters")
        if duration_seconds is None:
            duration_seconds = self.default_seconds
        try:
            duration_seconds = int(duration_seconds)
        except (TypeError, ValueError):
            raise CaptureError("duration_seconds must be a whole number")
        if not 60 <= duration_seconds <= self.max_seconds:
            raise CaptureError(f"duration_seconds must be between 60 and {self.max_seconds}")
        with self._lock:
            if self._current:
                raise CaptureError("A capture is already running", 409)
            now = self._clock()
            meta = {
                "id": self._new_id(),
                "name": name or datetime.fromtimestamp(now).strftime("Capture %Y-%m-%d %H:%M"),
                "mode": "on-demand",
                "started": now,
                "ends_at": now + duration_seconds,
                "max_bytes": self.max_bytes,
                "stopped_at": None,
                "status": "running",
                "stop_reason": None,
            }
            self._save(meta)
            self._current = meta
            try:
                self._launch()
            except Exception as exc:
                logger.exception("Starting capture %s failed", meta["id"])
                self._finish("failed", f"could not start the capture processes: {exc}")
                raise CaptureError(f"Could not start the capture: {exc}", 500)
            logger.info("Capture %s (%s) started for %d s", meta["id"], meta["name"], duration_seconds)
            return self._public(meta)

    def stop(self):
        with self._lock:
            if self.mode == "continuous":
                raise CaptureError("The sensor captures continuously (CAPTURE_MODE=continuous)", 409)
            if not self._current:
                raise CaptureError("No capture is running", 409)
            meta = self._current
            self._finish("finished", "stopped by user")
            return self._public(meta)

    def _start_continuous(self):
        now = self._clock()
        meta = {
            "id": self._new_id(),
            "name": "continuous",
            "mode": "continuous",
            "started": now,
            "ends_at": None,
            "max_bytes": None,
            "stopped_at": None,
            "status": "running",
            "stop_reason": None,
        }
        self._save(meta)
        self._current = meta
        self._launch()
        logger.info("Continuous capture %s started", meta["id"])

    def _finish(self, status, reason, stopped_at=None):
        """Ends the current capture: stops its processes and records why."""
        meta = self._current
        self._terminate()
        self._current = None
        if meta is None:
            return
        meta["status"] = status
        meta["stop_reason"] = reason
        meta["stopped_at"] = stopped_at if stopped_at is not None else self._clock()
        self._save(meta)
        logger.info("Capture %s ended: %s", meta["id"], reason)

    # ── processes ────────────────────────────────────────────────────────────
    def _spawn(self, name, cmd, cwd, log_path):
        log = open(log_path, "ab")
        try:
            self._procs[name] = self._popen(cmd, cwd=cwd, stdout=log, stderr=subprocess.STDOUT)
        finally:
            log.close()   # the child keeps its own copy

    def _launch(self):
        meta = self._current
        folder = self._dir(meta["id"])
        os.makedirs(folder, exist_ok=True)
        self._filter = self.current_filter()
        flt = ["-f", self._filter] if self._filter else []
        self._spawn("dumpcap",
                    [self.dumpcap_bin, "-i", self.interface, "-b", f"duration:{self.ring_seconds}",
                     "-w", os.path.join(folder, "capture.pcap")] + flt,
                    folder, os.path.join(folder, "dumpcap.log"))
        self._start_zeek()

    def _start_zeek(self):
        os.makedirs(self.zeek_dir, exist_ok=True)
        # zeek_agent.py reads conn.log from the start: keep the last run's logs
        # aside so their flows are not shipped twice.
        for path in glob.glob(os.path.join(self.zeek_dir, "*.log")):
            os.replace(path, path + ".previous")
        flt = ["-f", self._filter] if self._filter else []
        self._spawn("zeek",
                    [self.zeek_bin, "-C", "-i", self.interface, "LogAscii::use_json=T",
                     os.path.join(self.sensor_dir, "tuning.zeek")] + flt,
                    self.zeek_dir, os.path.join(self.zeek_dir, "zeek.out"))
        self._spawn("zeek_agent",
                    [sys.executable, os.path.join(self.sensor_dir, "zeek_agent.py")],
                    self.zeek_dir, os.path.join(self.zeek_dir, "zeek_agent.out"))
        self._zeek_started = self._clock()

    def _stop_procs(self, names):
        procs = [(n, self._procs.pop(n)) for n in names if n in self._procs]
        for _, proc in procs:
            if proc.poll() is None:
                try:
                    proc.send_signal(signal.SIGTERM)
                except OSError:
                    pass
        for name, proc in procs:
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                logger.warning("%s did not stop in 10 s; killing it", name)
                proc.kill()
                proc.wait(timeout=5)

    def _terminate(self):
        # The flow shipper last, so it can send what Zeek wrote before stopping.
        self._stop_procs(["dumpcap", "zeek"])
        if "zeek_agent" in self._procs and self.shipper_grace_seconds:
            time.sleep(self.shipper_grace_seconds)
        self._stop_procs(["zeek_agent"])

    def _dead(self, name):
        proc = self._procs.get(name)
        return proc is None or proc.poll() is not None

    @staticmethod
    def _log_tail(path, lines=5):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                return " | ".join(line.strip() for line in f.readlines()[-lines:] if line.strip())
        except OSError:
            return ""

    # ── periodic check ───────────────────────────────────────────────────────
    def recover(self):
        """At start-up: resume or close a capture left running; in continuous
        mode make sure one runs."""
        with self._lock:
            for folder in glob.glob(os.path.join(self.captures_dir, "*")):
                meta = self._load(os.path.basename(folder))
                if not meta or meta.get("status") != "running":
                    continue
                now = self._clock()
                mode_ok = meta.get("mode") == self.mode
                time_left = meta.get("ends_at") is None or meta["ends_at"] > now
                if mode_ok and time_left and self._current is None:
                    self._current = meta
                    logger.info("Resuming capture %s after a sensor restart", meta["id"])
                    self._launch()
                    continue
                parts = self.parts(meta["id"])
                last = max((os.path.getmtime(p) for p in parts), default=meta["started"])
                reason = ("ended while the sensor was down" if mode_ok
                          else f"capture mode changed to {self.mode}")
                meta.update(status="finished", stop_reason=reason, stopped_at=last)
                self._save(meta)
            if self.mode == "continuous" and self._current is None:
                self._start_continuous()

    def check(self):
        """One periodic check: limits, dead processes, filter changes, daily
        Zeek restart, retention. Never raises."""
        try:
            with self._lock:
                self._check_current()
                self._prune()
        except Exception:
            logger.exception("Capture check failed")

    def _check_current(self):
        meta = self._current
        if not meta:
            return
        now = self._clock()
        if meta.get("ends_at") is not None and now >= meta["ends_at"]:
            self._finish("finished", "duration reached", stopped_at=meta["ends_at"])
            return
        if meta.get("max_bytes") and self._size(meta["id"]) >= meta["max_bytes"]:
            self._finish("finished", "size limit reached")
            return
        if self._dead("dumpcap"):
            tail = self._log_tail(os.path.join(self._dir(meta["id"]), "dumpcap.log"))
            if self.mode == "continuous":
                logger.error("dumpcap exited (%s); restarting it", tail)
                self._stop_procs(["dumpcap", "zeek", "zeek_agent"])
                self._launch()
            else:
                self._finish("failed", f"dumpcap exited: {tail}" if tail else "dumpcap exited")
            return
        if self._dead("zeek") or self._dead("zeek_agent"):
            logger.error("Zeek or its flow shipper exited; restarting both")
            self._stop_procs(["zeek", "zeek_agent"])
            self._start_zeek()
            return
        new_filter = self.current_filter()
        if new_filter != self._filter:
            logger.info("Capture filter changed; restarting capture processes: %s", new_filter or "<none>")
            self._stop_procs(["dumpcap", "zeek", "zeek_agent"])
            self._launch()
            return
        if now - self._zeek_started >= self.zeek_restart_seconds:
            logger.info("Daily restart of Zeek and the flow shipper")
            self._stop_procs(["zeek", "zeek_agent"])
            self._start_zeek()

    def _prune(self):
        now = self._clock()
        cutoff = now - self.retention_seconds
        current_id = self._current["id"] if self._current else None
        for folder in glob.glob(os.path.join(self.captures_dir, "*")):
            capture_id = os.path.basename(folder)
            if capture_id == current_id:
                if self._current.get("mode") == "continuous":
                    # Continuous: drop old files, never the one being written.
                    parts = self.parts(capture_id)
                    for path in parts[:-1]:
                        if os.path.getmtime(path) < cutoff:
                            os.remove(path)
                continue
            meta = self._load(capture_id)
            ended = (meta or {}).get("stopped_at") or os.path.getmtime(folder)
            if ended < cutoff:
                shutil.rmtree(folder, ignore_errors=True)
                logger.info("Capture %s deleted (older than the retention time)", capture_id)

    def run_forever(self, interval=5.0, stop_event=None):
        stop_event = stop_event or threading.Event()
        while not stop_event.wait(interval):
            self.check()

    def shutdown(self):
        """Sensor shutdown: stop the processes but leave the capture marked
        running, so it resumes on the next start if time is left."""
        with self._lock:
            self._terminate()
