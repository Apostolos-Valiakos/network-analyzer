<template>
  <v-container class="monitoring-page pa-6" fluid>
    <v-snackbar v-model="snackbar" :color="snackbarType" timeout="3000">
      {{ snackbarText }}
      <template v-slot:action="{ attrs }">
        <v-btn color="white" text v-bind="attrs" @click="snackbar = false"
          >Close</v-btn
        >
      </template>
    </v-snackbar>

    <PageHeader
      title="Monitoring"
      description="What the sensor sees right now, and the traffic in the selected time range."
    />

    <StatusStrip
      ref="status"
      class="mb-6"
      :capture-status="captureStatus"
      :capture-error="captureError"
      linked
      @select="scrollTo"
    />

    <section ref="capture" class="mb-6">
      <CapturePanel @status="onCaptureStatus" @status-error="onCaptureError" />
    </section>

    <section ref="jamming" class="mb-6">
      <JammingAlertsPanel
        ref="jammingPanel"
        :start-time="startTimestamp"
        :end-time="endTimestamp"
      />
    </section>

    <section ref="roles" class="mb-6">
      <LiveAnalysisPanel @analyzed="analyzedIps = $event" />
    </section>

    <!-- Traffic in the selected range -->
    <v-card class="themed-card rounded-xl pa-5 mb-6">
      <div class="d-flex align-center flex-wrap mb-3 range-row">
        <h2 class="text-h6 font-weight-bold mr-4">Traffic</h2>
        <v-btn-toggle
          v-model="range"
          mandatory
          dense
          color="primary"
          aria-label="Time range"
        >
          <v-btn
            v-for="r in ranges"
            :key="r.value"
            :value="r.value"
            small
            @click="selectRange(r.value)"
          >{{ r.label }}</v-btn>
        </v-btn-toggle>
        <v-progress-circular
          v-if="loading"
          indeterminate
          size="18"
          width="2"
          class="ml-3"
          aria-label="Loading flows"
        ></v-progress-circular>
      </div>

      <v-row v-if="range === 'custom'" dense align="center" class="mb-2">
        <v-col cols="12" sm="5">
          <v-text-field
            v-model="startTime"
            label="From"
            type="datetime-local"
            dense
            outlined
            hide-details
          ></v-text-field>
        </v-col>
        <v-col cols="12" sm="5">
          <v-text-field
            v-model="endTime"
            label="To"
            type="datetime-local"
            dense
            outlined
            hide-details
          ></v-text-field>
        </v-col>
        <v-col cols="12" sm="2">
          <v-btn color="primary" depressed block :loading="loading" @click="apply">Show</v-btn>
        </v-col>
      </v-row>

      <p class="text-caption text-dim mb-4">{{ rangeCaption }}</p>

      <template v-if="stats.length > 0">
        <v-row dense class="mb-2">
          <v-col v-for="total in totals" :key="total.label" cols="12" sm="4">
            <div class="total-box pa-3 text-center">
              <div class="text-caption text-dim">{{ total.label }}</div>
              <div class="text-h5 font-weight-bold">{{ total.value }}</div>
            </div>
          </v-col>
        </v-row>

        <MonitoringCharts :stats="stats" :live="isLive" />

        <FlowLogTable :stats="stats" class="mt-4" />
      </template>

      <div v-else-if="!loading" class="empty-state pa-4">
        <div class="text-subtitle-1 font-weight-bold mb-1">{{ empty.title }}</div>
        <p class="text-body-2 text-dim mb-3">{{ empty.text }}</p>
        <div class="d-flex flex-wrap btn-gap">
          <v-btn v-if="empty.showCaptures" small depressed color="primary" @click="scrollTo('capture')">
            Go to captures
          </v-btn>
          <v-btn v-if="range !== '24h'" small text color="primary" @click="pickRange('24h')">
            Show the last 24 h
          </v-btn>
        </div>
      </div>
    </v-card>

    <section class="mb-6">
      <ScanPanel :analyzed-ips="analyzedIps" />
    </section>

    <!-- Downloads -->
    <v-card class="themed-card rounded-xl pa-5">
      <h2 class="text-h6 font-weight-bold mb-1">Downloads</h2>
      <p class="text-caption text-dim mb-4">For the selected time range unless noted.</p>
      <v-row>
        <v-col cols="12" md="6">
          <div class="text-subtitle-2 font-weight-bold mb-2">Flows</div>
          <div class="d-flex align-center flex-wrap btn-gap">
            <v-text-field
              v-model="exportLimit"
              label="Row limit"
              placeholder="All"
              type="number"
              min="1"
              dense
              outlined
              hide-details
              class="limit-field"
            ></v-text-field>
            <v-btn small outlined color="primary" @click="downloadAnalytics('csv')">
              <v-icon left small>mdi-table</v-icon>
              CSV
            </v-btn>
            <v-btn small outlined color="primary" @click="downloadAnalytics('json')">
              <v-icon left small>mdi-code-json</v-icon>
              JSON
            </v-btn>
          </div>
          <p class="text-caption text-dim mt-2 mb-0">Leave the row limit blank to export every flow.</p>
        </v-col>
        <v-col cols="12" md="6">
          <div class="text-subtitle-2 font-weight-bold mb-2">Packets</div>
          <div class="d-flex flex-wrap btn-gap">
            <v-btn small outlined color="primary" @click="downloadHeadersPcap">
              <v-icon left small>mdi-download</v-icon>
              Headers only (pcap)
            </v-btn>
            <v-btn small outlined color="primary" @click="downloadFullPcap">
              <v-icon left small>mdi-download</v-icon>
              Latest slice, full payload
            </v-btn>
          </div>
          <p class="text-caption text-dim mt-2 mb-0">
            The full-payload slice is the newest one the sensor holds, whatever the range.
          </p>
        </v-col>
      </v-row>
    </v-card>
  </v-container>
</template>

<script>
import { io } from "socket.io-client";
import PageHeader from "@/components/PageHeader.vue";
import StatusStrip from "@/components/StatusStrip.vue";
import CapturePanel from "@/components/monitoring/CapturePanel.vue";
import FlowLogTable from "@/components/monitoring/FlowLogTable.vue";
import JammingAlertsPanel from "@/components/monitoring/JammingAlertsPanel.vue";
import LiveAnalysisPanel from "@/components/monitoring/LiveAnalysisPanel.vue";
import MonitoringCharts from "@/components/monitoring/MonitoringCharts.vue";
import ScanPanel from "@/components/monitoring/ScanPanel.vue";
import { saveBlob } from "@/utils/download";
import { formatBytes } from "@/utils/format";

function localDateTimeInput(date) {
  const offset = date.getTimezoneOffset() * 60000;
  return new Date(date - offset).toISOString().slice(0, 16);
}

function clock(date) {
  return date.toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

// "live" is the last hour plus flows as they arrive; the others are fixed
// windows that end when chosen.
const RANGES = [
  { value: "live", label: "Live", seconds: 3600 },
  { value: "15m", label: "15 min", seconds: 900 },
  { value: "1h", label: "1 h", seconds: 3600 },
  { value: "6h", label: "6 h", seconds: 6 * 3600 },
  { value: "24h", label: "24 h", seconds: 24 * 3600 },
  { value: "custom", label: "Custom" },
];

export default {
  name: "ContinuousMonitoring",
  components: {
    CapturePanel,
    FlowLogTable,
    JammingAlertsPanel,
    LiveAnalysisPanel,
    MonitoringCharts,
    PageHeader,
    ScanPanel,
    StatusStrip,
  },
  head() {
    return { title: "Monitoring" };
  },
  data() {
    return {
      ranges: RANGES,
      range: "live",
      startTime: localDateTimeInput(new Date(Date.now() - 3600000)),
      endTime: localDateTimeInput(new Date()),
      loading: false,
      stats: [],
      analyzedIps: [],
      exportLimit: null,
      // null until CapturePanel reports it
      captureStatus: null,
      captureError: "",
      snackbar: false,
      snackbarText: "",
      snackbarType: "info",
    };
  },
  computed: {
    isLive() {
      return this.range === "live";
    },
    startTimestamp() {
      return new Date(this.startTime).getTime() / 1000;
    },
    endTimestamp() {
      return new Date(this.endTime).getTime() / 1000;
    },
    timeRangeQuery() {
      return `start_time=${this.startTimestamp}&end_time=${this.endTimestamp}`;
    },
    rangeText() {
      return `${clock(new Date(this.startTime))} to ${clock(new Date(this.endTime))}`;
    },
    rangeCaption() {
      if (this.isLive) return "The last hour, with new flows added as they arrive.";
      if (this.range === "custom") return `${this.rangeText}. Change the times and choose Show.`;
      return `${this.rangeText}. Choose the range again to bring it up to now.`;
    },
    totalBytes() {
      return this.stats.reduce(
        (acc, curr) =>
          acc +
          (parseInt(curr.orig_bytes) || 0) +
          (parseInt(curr.resp_bytes) || 0),
        0
      );
    },
    totalPackets() {
      return this.stats.reduce(
        (acc, curr) =>
          acc +
          (parseInt(curr.orig_pkts) || 0) +
          (parseInt(curr.resp_pkts) || 0),
        0
      );
    },
    totals() {
      return [
        { label: "Bytes", value: formatBytes(this.totalBytes) },
        { label: "Packets", value: this.totalPackets.toLocaleString() },
        { label: "Flow records", value: this.stats.length.toLocaleString() },
      ];
    },
    capturing() {
      const s = this.captureStatus;
      return !!s && (s.mode === "continuous" || !!s.current);
    },
    // What an empty range means, from what the page knows about the sensor.
    empty() {
      const title = `No flows from ${this.rangeText}`;
      if (this.captureError) {
        return {
          title,
          text: "The sensor isn't answering, so it's unclear whether it is capturing. Check the sensor, then try again.",
          showCaptures: true,
        };
      }
      if (this.captureStatus && !this.capturing) {
        return {
          title,
          text: "The sensor isn't capturing, so nothing new is coming in. Start a capture, or pick a longer range.",
          showCaptures: true,
        };
      }
      if (this.capturing) {
        return {
          title,
          text: "The sensor is capturing. Flows are recorded when connections end, so a new capture can take a minute to show any.",
          showCaptures: false,
        };
      }
      return { title, text: "No flows were recorded in this range.", showCaptures: false };
    },
  },
  mounted() {
    this.fetchStatistics();
    // Socket.IO reads a URL path as a namespace, not as where the server
    // lives: connect to the origin and give the path separately, so an
    // API_BASE_URL like https://host/api reaches /api/socket.io/.
    const apiUrl = new URL(this.$api.baseUrl, window.location.origin);
    this.socket = io(apiUrl.origin, {
      path: `${apiUrl.pathname.replace(/\/+$/, "")}/socket.io`,
      transports: ["websocket", "polling"],
      upgrade: true,
    });
    this.socket.on("connect", () => {
      this.showSnackbar("Live feed connected.", "success");
    });
    this.socket.on("disconnect", () => {
      this.showSnackbar("Live feed disconnected.", "warning");
    });
    this.socket.on("connect_error", () => {
      this.showSnackbar("Could not connect to live feed.", "error");
    });
    this.socket.on("new_network_data", (newFlows) => {
      if (this.isLive) {
        this.stats = [...newFlows, ...this.stats].slice(0, 1000);
      }
    });
    this.socket.on("jamming_alert", (alerts) => {
      const panel = this.$refs.jammingPanel;
      if (this.isLive && panel && typeof panel.addAlerts === "function") {
        panel.addAlerts(alerts);
      }
      const strip = this.$refs.status;
      if (strip && typeof strip.refresh === "function") strip.refresh();
    });
  },
  beforeDestroy() {
    this.socket.disconnect();
  },
  methods: {
    formatBytes,
    showSnackbar(text, type = "info") {
      this.snackbarText = text;
      this.snackbarType = type;
      this.snackbar = true;
    },
    onCaptureStatus(status) {
      this.captureStatus = status;
      this.captureError = "";
    },
    onCaptureError(message) {
      this.captureError = message;
    },
    scrollTo(key) {
      const el = this.$refs[key];
      if (el && typeof el.scrollIntoView === "function") {
        el.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    },
    // A preset range ends now; Custom keeps the times and waits for Show.
    selectRange(value) {
      const preset = RANGES.find((r) => r.value === value);
      if (!preset || !preset.seconds) return;
      const now = new Date();
      this.startTime = localDateTimeInput(new Date(now - preset.seconds * 1000));
      this.endTime = localDateTimeInput(now);
      this.apply();
    },
    pickRange(value) {
      this.range = value;
      this.selectRange(value);
    },
    apply() {
      this.fetchStatistics();
      const panel = this.$refs.jammingPanel;
      if (panel && typeof panel.load === "function") panel.load();
    },
    async fetchStatistics() {
      this.loading = true;
      try {
        const stats = await this.$api.json(
          `/v1/network/statistics?${this.timeRangeQuery}&format=json&limit=5000`
        );
        this.stats = stats.reverse();
      } catch (err) {
        this.showSnackbar("Could not load stats.", "error");
      } finally {
        this.loading = false;
      }
    },
    async download(path, filename, errorMessage) {
      try {
        const res = await this.$apiFetch(this.$api.url(path));
        if (!res.ok) throw new Error(errorMessage);
        saveBlob(await res.blob(), filename);
      } catch (err) {
        this.showSnackbar(err.message, "error");
      }
    },
    downloadAnalytics(format) {
      let path = `/v1/network/export?${this.timeRangeQuery}&format=${format}`;
      if (this.exportLimit) path += `&limit=${this.exportLimit}`;
      return this.download(
        path,
        `network_analytics.${format}`,
        "Export failed"
      );
    },
    downloadHeadersPcap() {
      return this.download(
        `/v1/network/pcap/headers?${this.timeRangeQuery}`,
        `headers_${this.startTimestamp}.pcap`,
        "Download failed"
      );
    },
    downloadFullPcap() {
      return this.download(
        "/v1/network/pcap/latest/full",
        "latest_full.pcap",
        "Download failed"
      );
    },
  },
};
</script>

<style scoped>
.monitoring-page {
  max-width: 1400px;
  min-height: 100vh;
}
.range-row {
  gap: 8px;
}
.total-box {
  border-radius: 10px;
  background: var(--metric-box-bg);
  border: 1px solid var(--metric-box-border);
}
.empty-state {
  border-radius: 10px;
  border: 1px dashed var(--border);
}
.limit-field {
  max-width: 140px;
}
</style>
