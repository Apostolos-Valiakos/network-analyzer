// Overview page: the newest analyses from the two history lists
// (GET /v1/history/pcaps and /v1/history/generated), with their findings.

export const RECENT_LIMIT = 5;

// {high, medium, low} -> chip label and colour; null when unknown.
export function findingsSummary(bySeverity) {
  if (!bySeverity || typeof bySeverity !== "object") return null;
  const parts = ["high", "medium", "low"]
    .filter((k) => bySeverity[k] > 0)
    .map((k) => `${bySeverity[k]} ${k}`);
  if (!parts.length) return { label: "None", color: undefined };
  const color = bySeverity.high > 0 ? "error" : bySeverity.medium > 0 ? "warning" : undefined;
  return { label: parts.join(", "), color };
}

export function formatWhen(iso, now = new Date()) {
  if (!iso) return "—";
  // The API sends naive UTC ISO strings.
  const date = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(iso) ? iso : iso + "Z");
  if (Number.isNaN(date.getTime())) return "—";
  const sameDay = date.toDateString() === now.toDateString();
  const time = date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  if (sameDay) return `Today ${time}`;
  const yesterday = new Date(now);
  yesterday.setDate(now.getDate() - 1);
  if (date.toDateString() === yesterday.toDateString()) return `Yesterday ${time}`;
  return date.toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" }) + ` ${time}`;
}

// Only analysed captures (has_result), newest first.
export function recentAnalyses(uploads, generated, now = new Date(), limit = RECENT_LIMIT) {
  return [...(uploads || []), ...(generated || [])]
    .filter((row) => row && row.has_result)
    .sort((a, b) => String(b.upload_time || "").localeCompare(String(a.upload_time || "")))
    .slice(0, limit)
    .map((row) => ({
      id: row.id,
      name: row.original_filename || row.filename,
      source: row.source,
      when: formatWhen(row.upload_time, now),
      findings: findingsSummary(row.findings_by_severity),
    }));
}
