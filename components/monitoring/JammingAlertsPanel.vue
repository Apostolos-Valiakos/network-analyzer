<template>
  <v-card class="elevation-4 rounded-xl pa-4">
    <div class="d-flex align-center justify-space-between mb-4">
      <div>
        <h3 class="text-h6 mb-1">Jamming Alerts (SNT xApp)</h3>
        <div class="text-caption grey--text">
          Status and events posted to POST /v1/ingest/alerts, in the selected
          time range
        </div>
      </div>
      <div class="d-flex" style="gap: 8px">
        <v-btn small outlined :loading="loading" @click="load">
          <v-icon left small>mdi-refresh</v-icon>Refresh
        </v-btn>
        <v-btn small outlined @click="downloadCsv">
          <v-icon left small>mdi-download</v-icon>CSV
        </v-btn>
      </div>
    </div>

    <v-alert v-if="error" type="error" outlined dense class="mb-4">{{
      error
    }}</v-alert>

    <div v-if="!states.length && !loading" class="grey--text mb-2 no-alerts">
      No jamming alerts received yet.
    </div>

    <v-row v-if="states.length" dense class="mb-2">
      <v-col v-for="s in states" :key="s.session_id" cols="12" sm="6" md="4">
        <v-card outlined class="pa-3 session-state">
          <div class="d-flex align-center justify-space-between">
            <span class="font-weight-bold">{{ s.session_id }}</span>
            <v-chip
              small
              dark
              :color="isJamming(s.jamming_class) ? 'red' : 'green'"
            >
              {{
                isJamming(s.jamming_class)
                  ? "Jamming: " + s.jamming_class
                  : "No jamming"
              }}
            </v-chip>
          </div>
          <div class="text-body-2 mt-2">
            Confidence {{ s.confidence.toFixed(2) }} · Jammed slots
            {{ (s.jammed_slot_ratio * 100).toFixed(0) }}%
          </div>
          <div class="text-caption grey--text">
            In this class since {{ formatTime(s.class_since) }}<br />
            Last update {{ formatTime(s.timestamp) }}
            <span v-if="s.last_event">
              · last event: {{ eventLabel(s.last_event.event) }} ({{
                formatTime(s.last_event.timestamp)
              }})
            </span>
          </div>
        </v-card>
      </v-col>
    </v-row>

    <EChart
      v-if="alerts.length"
      chart-id="jamming-chart"
      :height="300"
      :option="chart"
      replace
    />

    <v-data-table
      v-if="events.length"
      class="mt-4"
      dense
      :headers="headers"
      :items="events"
      :items-per-page="10"
      item-key="key"
    >
      <template v-slot:[`item.timestamp`]="{ item }">{{
        formatTime(item.timestamp)
      }}</template>
      <template v-slot:[`item.event`]="{ item }">{{
        eventLabel(item.event)
      }}</template>
      <template v-slot:[`item.confidence`]="{ item }">{{
        item.confidence.toFixed(2)
      }}</template>
      <template v-slot:[`item.jammed_slot_ratio`]="{ item }">
        {{ (item.jammed_slot_ratio * 100).toFixed(0) }}%
      </template>
    </v-data-table>
  </v-card>
</template>

<script>
import EChart from "@/components/monitoring/EChart.vue";
import { saveBlob } from "@/utils/download";
import {
  STATUS_EVENT,
  eventLabel,
  formatTime,
  isJamming,
  jammingChartOption,
  mergeAlerts,
  mergeState,
} from "@/utils/jammingAlerts";

// Jamming status and events from SNT's xApp. The page owns the Socket.IO
// connection and hands live batches to addAlerts().
export default {
  name: "JammingAlertsPanel",
  components: { EChart },
  props: {
    startTime: { type: Number, required: true },
    endTime: { type: Number, required: true },
  },
  data() {
    return { alerts: [], states: [], loading: false, error: null };
  },
  computed: {
    range() {
      return `start_time=${this.startTime}&end_time=${this.endTime}`;
    },
    chart() {
      return jammingChartOption(this.alerts);
    },
    events() {
      return this.alerts
        .filter((a) => a.event !== STATUS_EVENT)
        .map((a) => ({
          ...a,
          key: `${a.session_id}|${a.timestamp}|${a.event}`,
        }));
    },
    headers() {
      return [
        { text: "Time", value: "timestamp" },
        { text: "Session", value: "session_id" },
        { text: "Event", value: "event" },
        { text: "Class", value: "jamming_class" },
        { text: "Confidence", value: "confidence" },
        { text: "Jammed slots", value: "jammed_slot_ratio" },
      ];
    },
  },
  mounted() {
    this.load();
  },
  methods: {
    formatTime,
    eventLabel,
    isJamming,
    async load() {
      this.loading = true;
      this.error = null;
      try {
        const [alerts, states] = await Promise.all([
          this.$api.json(
            `/v1/alerts?${this.range}&limit=5000`,
            {},
            "Could not load jamming alerts"
          ),
          this.$api.json(
            "/v1/alerts/state",
            {},
            "Could not load the jamming state"
          ),
        ]);
        this.alerts = alerts;
        this.states = states;
      } catch (err) {
        this.error = err.message;
      } finally {
        this.loading = false;
      }
    },
    addAlerts(rows) {
      if (!Array.isArray(rows) || !rows.length) return;
      this.alerts = mergeAlerts(this.alerts, rows);
      this.states = mergeState(this.states, rows);
    },
    async downloadCsv() {
      try {
        const res = await this.$apiFetch(
          this.$api.url(`/v1/alerts?${this.range}&limit=10000&format=csv`)
        );
        if (!res.ok) throw new Error(`CSV export failed (${res.status})`);
        saveBlob(await res.blob(), "jamming_alerts.csv");
      } catch (err) {
        this.error = err.message;
      }
    },
  },
};
</script>
