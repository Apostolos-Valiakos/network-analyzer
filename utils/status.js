// The three status tiles (sensor capture, latest roles, jamming) shown on
// Overview and Monitoring. Pure functions so the wording is testable; times
// are Unix epoch seconds, `now` included.
import { CLEAR_CLASS } from "@/utils/jammingAlerts";
import { UNIDENTIFIED } from "@/utils/roles";

// Roles older than this are called stale (the scheduler runs every 60 s or more).
export const ROLES_STALE_SECONDS = 15 * 60;

export function formatAge(seconds) {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s} s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.round(h / 24)} days ago`;
}

export function formatClock(epochSeconds) {
  return new Date(epochSeconds * 1000).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
  });
}

// status: GET /v1/captures/status, or null with `error` when it failed.
export function captureTile(status, now, error) {
  if (error || !status) {
    // The backend's message ("Sensor is unreachable") would only repeat the title.
    return {
      tone: "unknown",
      title: "Sensor unreachable",
      detail: error ? "The backend can't reach it. Check that the sensor is running." : "No answer from the sensor yet.",
    };
  }
  if (status.mode === "continuous") {
    return { tone: "ok", title: "Capturing continuously", detail: "The sensor is always on." };
  }
  const current = status.current;
  if (!current) {
    return { tone: "idle", title: "Not capturing", detail: "Start a capture to collect traffic." };
  }
  const name = current.name || `capture ${current.id}`;
  if (current.ends_at) {
    const left = Math.max(0, Math.round((current.ends_at - now) / 60));
    return { tone: "ok", title: "Capturing", detail: `${name}, ${left} min left` };
  }
  return { tone: "ok", title: "Capturing", detail: name };
}

// rows: GET /v1/network/roles/latest?format=json (all rows share one ts).
export function rolesTile(rows, now, error) {
  if (error) return { tone: "unknown", title: "Roles unavailable", detail: error };
  if (!rows || !rows.length) {
    return { tone: "idle", title: "No roles yet", detail: "Roles appear after the first snapshot of a capture." };
  }
  const ts = Math.max(...rows.map((r) => Number(r.ts) || 0));
  const ips = new Set(rows.map((r) => r["id.orig_h"]));
  const unidentified = new Set(rows.filter((r) => !r.role || r.role === UNIDENTIFIED).map((r) => r["id.orig_h"]));
  const stale = now - ts > ROLES_STALE_SECONDS;
  return {
    tone: stale ? "idle" : "ok",
    title: `Roles ${formatAge(now - ts)}`,
    detail: unidentified.size
      ? `${ips.size} IPs, ${unidentified.size} unidentified`
      : `${ips.size} IPs`,
  };
}

// states: GET /v1/alerts/state (one entry per xApp session).
export function jammingTile(states, error) {
  if (error) return { tone: "unknown", title: "Jamming state unavailable", detail: error };
  if (!states || !states.length) {
    return { tone: "idle", title: "No jamming alerts received", detail: "Alerts appear when the xApp reports." };
  }
  const jammed = states.filter((s) => s.jamming_class !== CLEAR_CLASS);
  if (jammed.length) {
    const first = jammed[0];
    const since = first.class_since || first.timestamp;
    const more = jammed.length > 1 ? ` and ${jammed.length - 1} more` : "";
    return {
      tone: "alert",
      title: "Jamming detected",
      detail: `Session ${first.session_id}${more}, since ${formatClock(since)}`,
    };
  }
  const newest = Math.max(...states.map((s) => s.timestamp || 0));
  return { tone: "ok", title: "No jamming", detail: `Last report ${formatClock(newest)}` };
}

export const TONE_COLORS = {
  ok: "success",
  idle: "grey",
  alert: "error",
  unknown: "warning",
};
