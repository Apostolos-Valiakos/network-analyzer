// Helpers for the Analyze page: subscriber identifiers, UE records, summary.

// "999700000000001" -> "99970••••••0001": the first 5 characters (for an
// IMSI the MCC+MNC) and the last 4 stay; values of 8 characters or fewer
// keep only their last 2.
export function maskIdentifier(value) {
  if (value === null || value === undefined || value === "") return "";
  const text = String(value);
  if (text.length <= 8) return "•".repeat(Math.max(0, text.length - 2)) + text.slice(-2);
  return text.slice(0, 5) + "•".repeat(text.length - 9) + text.slice(-4);
}

// One row per subscriber from the per-message UE records of /automated-analysis
// (imsi, guti, pdu_session_id, ue_ip_addr_ipv4, ip_src, ip_dst, frame_number).
// Records without an IMSI are grouped by 5G-TMSI (guti).
export function groupUeSessions(records) {
  const groups = new Map();
  (records || []).forEach((r) => {
    const key = r.imsi ? `imsi:${r.imsi}` : r.guti ? `guti:${r.guti}` : null;
    if (!key) return;
    if (!groups.has(key)) {
      groups.set(key, {
        key,
        imsi: r.imsi || "",
        gutis: new Set(),
        pduSessions: new Set(),
        ueIps: new Set(),
        messages: 0,
        firstFrame: null,
      });
    }
    const g = groups.get(key);
    g.messages += 1;
    if (r.guti) g.gutis.add(String(r.guti));
    if (r.pdu_session_id) String(r.pdu_session_id).split(",").forEach((id) => id && g.pduSessions.add(id));
    if (r.ue_ip_addr_ipv4) g.ueIps.add(r.ue_ip_addr_ipv4);
    const frame = parseInt(r.frame_number, 10);
    if (!Number.isNaN(frame) && (g.firstFrame === null || frame < g.firstFrame)) g.firstFrame = frame;
  });
  return Array.from(groups.values()).map((g) => ({
    key: g.key,
    imsi: g.imsi,
    gutis: Array.from(g.gutis).sort(),
    pduSessions: Array.from(g.pduSessions).sort(),
    ueIps: Array.from(g.ueIps).sort(),
    messages: g.messages,
    firstFrame: g.firstFrame,
  }));
}

export function formatDuration(seconds) {
  if (seconds === null || seconds === undefined) return "—";
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  if (seconds < 120) return `${seconds.toFixed(1)} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 120) return `${minutes} min ${Math.round(seconds % 60)} s`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

export function formatEpoch(ts) {
  if (ts === null || ts === undefined) return "—";
  return new Date(ts * 1000).toLocaleString();
}

// {ip: scan} from a completed /v1/profile-scan result, for the roles table.
export function scanByIp(result) {
  const out = {};
  ((result && result.hosts) || []).forEach((h) => {
    if (h.scanned && h.scan) out[h.ip] = h.scan;
  });
  return out;
}
