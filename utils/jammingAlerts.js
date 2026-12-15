// Jamming alerts from SNT's xApp (GET /v1/alerts, /v1/alerts/state and the
// "jamming_alert" Socket.IO event): chart option and live state updates.

// The class the xApp reports when there is no jamming (sample: "cleared"
// always comes with it). Every other class counts as jamming.
export const CLEAR_CLASS = "without";
export const STATUS_EVENT = "status";
export const MAX_ALERTS = 5000;

export const EVENT_LABELS = {
  jamming_detected: "Jamming detected",
  type_changed: "Type changed",
  cleared: "Cleared",
};

const EVENT_COLORS = {
  jamming_detected: "#e53935",
  type_changed: "#fb8c00",
  cleared: "#43a047",
};

export function isJamming(jammingClass) {
  return jammingClass !== CLEAR_CLASS;
}

export function eventLabel(event) {
  return EVENT_LABELS[event] || event;
}

export function formatTime(epochSeconds) {
  return new Date(epochSeconds * 1000).toLocaleString();
}

// Newest first, without repeats (same session, time and event), at most MAX_ALERTS.
export function mergeAlerts(current, incoming) {
  const seen = new Set();
  const key = (a) => `${a.session_id}|${a.timestamp}|${a.event}`;
  return [...incoming, ...current]
    .filter((a) => {
      const k = key(a);
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    })
    .sort((a, b) => b.timestamp - a.timestamp)
    .slice(0, MAX_ALERTS);
}

// The per-session state (as GET /v1/alerts/state returns it) after new alerts.
export function mergeState(states, incoming) {
  const bySession = {};
  states.forEach((s) => {
    bySession[s.session_id] = s;
  });
  [...incoming]
    .sort((a, b) => a.timestamp - b.timestamp)
    .forEach((row) => {
      const cur = bySession[row.session_id];
      if (cur && row.timestamp < cur.timestamp) return;
      const sameClass = cur && cur.jamming_class === row.jamming_class;
      bySession[row.session_id] = {
        ...row,
        class_since: sameClass ? cur.class_since : row.timestamp,
        last_event: row.event !== STATUS_EVENT ? row : cur ? cur.last_event : null,
      };
    });
  return Object.keys(bySession)
    .sort()
    .map((k) => bySession[k]);
}

// Jammed slot ratio and confidence over time, with the events marked.
export function jammingChartOption(alerts) {
  const sorted = [...alerts].sort((a, b) => a.timestamp - b.timestamp);
  const point = (a, value) => [a.timestamp * 1000, value, a.jamming_class, a.session_id];
  const events = sorted.filter((a) => a.event !== STATUS_EVENT);
  return {
    tooltip: {
      trigger: "axis",
      formatter: (params) => {
        if (!params || !params.length) return "";
        const [time, , cls, session] = params[0].value;
        let text = `<b>${new Date(time).toLocaleTimeString()}</b> ${session}<br/>class: <b>${cls}</b><br/>`;
        params.forEach((p) => {
          text += `${p.marker} ${p.seriesName}: <b>${Number(p.value[1]).toFixed(2)}</b><br/>`;
        });
        return text;
      },
    },
    legend: { data: ["Jammed slot ratio", "Confidence", "Events"] },
    xAxis: { type: "time" },
    yAxis: { type: "value", min: 0, max: 1 },
    dataZoom: [{ type: "inside", filterMode: "none" }, { type: "slider", filterMode: "none" }],
    series: [
      {
        name: "Jammed slot ratio",
        type: "line",
        step: "end",
        showSymbol: false,
        areaStyle: { opacity: 0.15 },
        data: sorted.map((a) => point(a, a.jammed_slot_ratio)),
      },
      {
        name: "Confidence",
        type: "line",
        showSymbol: false,
        lineStyle: { type: "dashed" },
        data: sorted.map((a) => point(a, a.confidence)),
      },
      {
        name: "Events",
        type: "scatter",
        symbolSize: 12,
        data: events.map((a) => ({
          value: point(a, a.jammed_slot_ratio),
          itemStyle: { color: EVENT_COLORS[a.event] || "#757575" },
          label: {
            show: true,
            position: "top",
            formatter: `${eventLabel(a.event)}: ${a.jamming_class}`,
          },
        })),
      },
    ],
  };
}
