<template>
  <v-dialog :value="value" max-width="560" persistent @input="$emit('input', $event)">
    <v-card class="pa-2">
      <v-card-title class="text-h6">Profile &amp; Scan</v-card-title>
      <v-card-text>
        <p class="text-body-2 mb-4">
          Runs the role profiling of this capture again and has the sensor scan
          every IP with one of the roles below with Nmap. The result adds open
          ports, services and CVEs to the roles table. Only scan hosts you are
          allowed to probe.
        </p>
        <v-select
          v-model="profile"
          :items="profiles"
          label="Nmap profile"
          outlined
          dense
          :disabled="running"
        ></v-select>
        <div class="text-subtitle-2 mb-1">Roles to scan</div>
        <div v-if="!roleOptions.length" class="text-body-2 text-dim">
          No IP has a role in this capture: there is nothing to scan.
        </div>
        <v-checkbox
          v-for="option in roleOptions"
          :key="option.role"
          v-model="selectedRoles"
          :value="option.role"
          :label="option.role + ' (' + option.count + ')'"
          :hint="option.hint"
          :persistent-hint="Boolean(option.hint)"
          :disabled="running"
          dense
          class="mt-0"
        ></v-checkbox>
        <v-checkbox
          v-model="includeK8s"
          label="Also scan Kubernetes pods and Services not seen in the traffic"
          hint="Known from the sensor's Hubble or Kubernetes API agents during the capture; Service addresses get a TCP connect scan"
          persistent-hint
          :disabled="running"
          dense
          class="mt-2"
        ></v-checkbox>
        <v-alert v-if="statusText" :type="status === 'failed' ? 'error' : 'info'" dense text class="mt-4 mb-0">
          <v-progress-circular v-if="running" indeterminate size="16" width="2" class="mr-2"></v-progress-circular>
          {{ statusText }}
        </v-alert>
      </v-card-text>
      <v-card-actions>
        <v-spacer></v-spacer>
        <v-btn text :disabled="running" @click="$emit('input', false)">Close</v-btn>
        <v-btn
          color="primary"
          depressed
          :loading="running"
          :disabled="running || !selectedRoles.length"
          @click="start"
        >
          <v-icon left>mdi-radar</v-icon>
          Start scan
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>
</template>

<script>
// Starts POST /v1/profile-scan for an uploaded capture and polls the job.
// Emits "completed" with the finished job (its result has one entry per IP).
const UNSCANNED = "Unidentified";
const HINTS = {
  UE: "Subscriber devices",
  "External/DN": "Internet hosts outside the network",
};

export default {
  name: "ProfileScanDialog",
  props: {
    value: { type: Boolean, default: false },
    // The stored file name of the upload (the "filename" of /automated-analysis).
    filename: { type: String, required: true },
    // {ip: {role, ...}}: which roles the capture has.
    roleDetails: { type: Object, default: () => ({}) },
    pollMs: { type: Number, default: 5000 },
  },
  data() {
    return {
      profile: "deep",
      profiles: [
        { text: "Deep: service versions (nmap -sV)", value: "deep" },
        { text: "Fast: 100 common ports (nmap -F)", value: "fast" },
        { text: "Vulnerabilities: versions + CVEs, ports 1-10000 (slow)", value: "vuln" },
        { text: "5G / O-RAN: + SBI, NodePorts, UDP and SCTP 5G ports (slow)", value: "5g" },
      ],
      includeK8s: true,
      selectedRoles: [],
      jobId: null,
      status: null,
      error: null,
      timer: null,
    };
  },
  computed: {
    roleOptions() {
      const counts = {};
      Object.values(this.roleDetails).forEach((d) => {
        if (d && d.role && d.role !== UNSCANNED) counts[d.role] = (counts[d.role] || 0) + 1;
      });
      return Object.keys(counts)
        .sort()
        .map((role) => ({ role, count: counts[role], hint: HINTS[role] || "" }));
    },
    running() {
      return ["starting", "pending", "profiling", "scanning"].includes(this.status);
    },
    statusText() {
      const texts = {
        starting: "Starting…",
        pending: "Queued…",
        profiling: "Profiling the capture…",
        scanning: "The sensor is scanning (a deep scan can take a few minutes)…",
        failed: this.error || "The job failed.",
      };
      return texts[this.status] || "";
    },
  },
  watch: {
    value(open) {
      if (open && !this.running) this.resetSelection();
    },
  },
  created() {
    this.resetSelection();
  },
  beforeDestroy() {
    clearTimeout(this.timer);
  },
  methods: {
    resetSelection() {
      this.selectedRoles = this.roleOptions.map((o) => o.role);
      if (!this.running) {
        this.status = null;
        this.error = null;
      }
    },
    async start() {
      this.status = "starting";
      this.error = null;
      try {
        const job = await this.$api.json(
          "/v1/profile-scan",
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              source: "pcap",
              pcap_file_path: this.filename,
              profile: this.profile,
              roles: this.selectedRoles,
              include_k8s: this.includeK8s,
            }),
          },
          "Could not start the scan"
        );
        this.jobId = job.job_id;
        this.status = job.status;
        this.$emit("started", job.job_id);
        this.schedule();
      } catch (err) {
        this.status = "failed";
        this.error = err.message;
      }
    },
    schedule() {
      clearTimeout(this.timer);
      this.timer = setTimeout(this.poll, this.pollMs);
    },
    async poll() {
      try {
        const job = await this.$api.json(`/v1/profile-scan/${this.jobId}`, {}, "Could not read the scan job");
        this.status = job.status;
        if (job.status === "completed") {
          this.$emit("completed", job);
          this.$emit("input", false);
        } else if (job.status === "failed") {
          this.error = job.error;
        } else {
          this.schedule();
        }
      } catch (err) {
        this.status = "failed";
        this.error = err.message;
      }
    },
  },
};
</script>
