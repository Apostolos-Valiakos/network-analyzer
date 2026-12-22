<template>
  <v-card class="elevation-4 rounded-xl pa-6 mb-8 capture-card">
    <div class="d-flex align-center mb-4">
      <h3 class="text-h5 font-weight-bold mb-0">
        <v-icon class="mr-2" large>mdi-record-circle-outline</v-icon>
        Packet Capture
      </h3>
      <v-chip v-if="status" small class="ml-3" :color="modeColor" dark>
        {{ modeLabel }}
      </v-chip>
      <v-spacer></v-spacer>
      <v-btn icon :loading="refreshing" title="Refresh" @click="refresh">
        <v-icon>mdi-refresh</v-icon>
      </v-btn>
    </div>

    <v-alert v-if="error" type="error" dense dismissible class="mb-4" @input="error = null">
      {{ error }}
    </v-alert>

    <p v-if="status && status.mode === 'continuous'" class="text-body-2 mb-4">
      The sensor captures continuously (CAPTURE_MODE=continuous), so captures
      cannot be started or stopped here.
    </p>
    <p v-else class="text-body-2 mb-4">
      The sensor stores packets and Zeek flows only while a capture runs. Live
      roles and flow statistics are updated only during a capture.
    </p>

    <!-- Running capture -->
    <v-sheet v-if="current" outlined rounded class="pa-4 mb-4">
      <div class="d-flex align-center flex-wrap">
        <v-icon color="red" class="mr-2 blink">mdi-record</v-icon>
        <span class="font-weight-bold mr-4">{{ current.name }}</span>
        <span class="text-body-2 mr-4">since {{ formatTime(current.started) }}</span>
        <span v-if="current.ends_at" class="text-body-2 mr-4"
          >ends {{ formatTime(current.ends_at) }}</span
        >
        <span class="text-body-2">
          {{ formatBytes(current.size_bytes) }}
          <span v-if="current.max_bytes"> of {{ formatBytes(current.max_bytes) }}</span>
        </span>
        <v-spacer></v-spacer>
        <v-btn
          v-if="isAdmin && !continuous"
          color="error"
          depressed
          :loading="stopping"
          @click="stop"
        >
          <v-icon left>mdi-stop</v-icon>Stop
        </v-btn>
      </div>
      <v-progress-linear
        v-if="current.max_bytes"
        class="mt-3"
        :value="sizePercent"
        color="red lighten-1"
        height="6"
        rounded
      ></v-progress-linear>
    </v-sheet>

    <!-- Start form (admins, on-demand mode, nothing running) -->
    <v-row v-else-if="status && !continuous && isAdmin" class="mb-2" align="center">
      <v-col cols="12" md="5">
        <v-text-field
          v-model="name"
          label="Name (optional)"
          maxlength="80"
          dense
          outlined
          hide-details
        ></v-text-field>
      </v-col>
      <v-col cols="12" md="3">
        <v-text-field
          v-model.number="minutes"
          label="Duration (minutes)"
          type="number"
          min="1"
          :max="maxMinutes"
          dense
          outlined
          hide-details
        ></v-text-field>
      </v-col>
      <v-col cols="12" md="4" class="d-flex align-center">
        <v-btn color="primary" depressed :loading="starting" @click="start">
          <v-icon left>mdi-record</v-icon>Start capture
        </v-btn>
        <span class="text-caption ml-3"
          >max {{ maxMinutes }} min, {{ formatBytes(limits.max_bytes) }}</span
        >
      </v-col>
    </v-row>
    <p v-else-if="status && !continuous" class="text-body-2 grey--text mb-4">
      No capture is running. Only admins can start one.
    </p>

    <!-- Finished and running captures -->
    <v-data-table
      :headers="headers"
      :items="captures"
      item-key="id"
      dense
      :items-per-page="10"
      no-data-text="No stored captures"
      class="mt-2"
    >
      <template v-slot:item.started="{ item }">{{ formatTime(item.started) }}</template>
      <template v-slot:item.stopped_at="{ item }">{{
        item.stopped_at ? formatTime(item.stopped_at) : "—"
      }}</template>
      <template v-slot:item.size_bytes="{ item }">{{ formatBytes(item.size_bytes) }}</template>
      <template v-slot:item.status="{ item }">
        <v-chip x-small :color="statusColor(item.status)" dark>{{ item.status }}</v-chip>
        <div v-if="item.stop_reason" class="text-caption">{{ item.stop_reason }}</div>
      </template>
      <template v-slot:item.actions="{ item }">
        <v-btn
          x-small
          text
          color="primary"
          :disabled="!item.size_bytes"
          :loading="downloading === item.id"
          @click="download(item)"
        >
          <v-icon left small>mdi-download</v-icon>Download
        </v-btn>
        <v-btn
          x-small
          text
          color="primary"
          :disabled="!item.size_bytes || item.status === 'running'"
          @click="analyze(item)"
        >
          <v-icon left small>mdi-magnify-scan</v-icon>Analyze
        </v-btn>
      </template>
    </v-data-table>
    <p v-if="limits.retention_seconds" class="text-caption mt-2 mb-0">
      Finished captures are deleted by the sensor after
      {{ Math.round(limits.retention_seconds / 3600) }} h.
    </p>
  </v-card>
</template>

<script>
import { saveResponse } from "@/utils/download";
import { formatBytes } from "@/utils/format";

// Status is polled faster while a capture runs (size, auto-stop).
const POLL_RUNNING_MS = 5000;
const POLL_IDLE_MS = 30000;

export default {
  name: "CapturePanel",
  data() {
    return {
      status: null,
      captures: [],
      error: null,
      name: "",
      minutes: 10,
      starting: false,
      stopping: false,
      refreshing: false,
      downloading: null,
      headers: [
        { text: "Name", value: "name" },
        { text: "Started", value: "started" },
        { text: "Ended", value: "stopped_at" },
        { text: "Size", value: "size_bytes" },
        { text: "Status", value: "status" },
        { text: "", value: "actions", sortable: false, align: "end" },
      ],
    };
  },
  computed: {
    isAdmin() {
      return this.$store.state.auth.isAdmin;
    },
    continuous() {
      return !!this.status && this.status.mode === "continuous";
    },
    current() {
      return (this.status && this.status.current) || null;
    },
    limits() {
      return (this.status && this.status.limits) || {};
    },
    maxMinutes() {
      return Math.floor((this.limits.max_seconds || 86400) / 60);
    },
    sizePercent() {
      const c = this.current;
      if (!c || !c.max_bytes) return 0;
      return Math.min(100, (100 * c.size_bytes) / c.max_bytes);
    },
    modeLabel() {
      if (this.continuous) return "continuous";
      return this.current ? "capturing" : "idle";
    },
    modeColor() {
      if (this.continuous) return "blue-grey";
      return this.current ? "red" : "grey";
    },
  },
  async mounted() {
    await this.refresh();
    if (this.limits.default_seconds) this.minutes = Math.round(this.limits.default_seconds / 60);
  },
  beforeDestroy() {
    clearTimeout(this.pollTimer);
    this.destroyed = true;
  },
  methods: {
    formatBytes,
    formatTime(epoch) {
      return epoch ? new Date(epoch * 1000).toLocaleString() : "—";
    },
    statusColor(status) {
      return { running: "red", finished: "green", failed: "orange darken-2" }[status] || "grey";
    },
    schedule() {
      clearTimeout(this.pollTimer);
      if (this.destroyed) return;
      this.pollTimer = setTimeout(this.refresh, this.current ? POLL_RUNNING_MS : POLL_IDLE_MS);
    },
    async refresh() {
      this.refreshing = true;
      const wasRunning = !!this.current;
      try {
        this.status = await this.$api.json(
          "/v1/captures/status",
          {},
          "Could not get the sensor's capture status"
        );
        // The page's status strip and empty states use the same answer.
        this.$emit("status", this.status);
        // The list changes when a capture starts or ends.
        if (wasRunning || this.current || !this.listLoaded) await this.loadList();
        this.error = null;
      } catch (err) {
        this.error = err.message;
        this.$emit("status-error", err.message);
      } finally {
        this.refreshing = false;
        this.schedule();
      }
    },
    async loadList() {
      const data = await this.$api.json("/v1/captures", {}, "Could not list the captures");
      this.captures = data.captures || [];
      this.listLoaded = true;
    },
    async start() {
      const minutes = Number(this.minutes);
      if (!(minutes > 0) || minutes > this.maxMinutes) {
        this.error = `The duration must be between 1 and ${this.maxMinutes} minutes.`;
        return;
      }
      this.starting = true;
      this.error = null;
      const body = { duration_minutes: minutes };
      if (this.name.trim()) body.name = this.name.trim();
      try {
        await this.$api.json(
          "/v1/captures/start",
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
          },
          "Could not start the capture"
        );
        this.name = "";
        await this.refresh();
      } catch (err) {
        this.error = err.message;
      } finally {
        this.starting = false;
      }
    },
    async stop() {
      this.stopping = true;
      this.error = null;
      try {
        await this.$api.json("/v1/captures/stop", { method: "POST" }, "Could not stop the capture");
        await this.refresh();
      } catch (err) {
        this.error = err.message;
      } finally {
        this.stopping = false;
      }
    },
    async download(item) {
      this.downloading = item.id;
      try {
        const res = await this.$apiFetch(
          this.$api.url(`/v1/captures/${encodeURIComponent(item.id)}/download`)
        );
        const safe = (item.name || "capture").replace(/[^A-Za-z0-9._-]+/g, "_");
        await saveResponse(res, `${safe}_${item.id}.pcap`, "Download failed");
      } catch (err) {
        this.error = err.message;
      } finally {
        this.downloading = null;
      }
    },
    analyze(item) {
      this.$router.push({ path: "/analyze", query: { capture: item.id } });
    },
  },
};
</script>

<style scoped>
.capture-card {
  border: 1px solid var(--connection-border) !important;
}
.blink {
  animation: blinker 1.5s linear infinite;
}
@keyframes blinker {
  50% {
    opacity: 0.3;
  }
}
</style>
