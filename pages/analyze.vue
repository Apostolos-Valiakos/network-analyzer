<template>
  <v-container class="pa-6" style="max-width: 1200px">
    <PageHeader
      title="Analyze"
      description="Everything PENM can learn from one capture: roles, security findings, signalling, conversations, applications, subscribers and clusters, and on request an Nmap scan of the IPs that have a role."
    />

    <v-card class="themed-card rounded-xl pa-5 mb-6">
      <v-file-input
        v-model="file"
        label="Select .pcap file"
        outlined
        dense
        prepend-inner-icon="mdi-file-outline"
        show-size
        accept=".pcap"
        hide-details
        @change="handleFile"
      />
      <p v-if="!analysis && !file && !captureId" class="text-body-2 text-dim mt-3 mb-0">
        Pick a .pcap file to analyse it. Captures recorded by the sensor are
        analysed from Monitoring, in the Captures panel.
      </p>
      <v-btn
        :disabled="!file"
        :loading="loading"
        color="primary"
        class="mt-4"
        @click="runFullAnalysis"
      >
        <v-icon left>mdi-play-circle-outline</v-icon>
        Analyse
      </v-btn>
      <v-alert v-if="captureId" type="info" dense text class="mt-4 mb-0">
        Copying capture {{ captureId }} from the sensor and analysing it. Large
        captures take several minutes.
      </v-alert>
    </v-card>

    <v-alert
      v-if="error"
      type="error"
      dense
      border="left"
      dismissible
      class="mb-4"
      @input="error = null"
    >
      {{ error }}
    </v-alert>

    <div v-if="analysis">
      <v-alert v-if="loadedFromCache" type="info" dense class="mb-4" border="left">
        Loaded previous results from this browser. Upload a new file to replace them.
      </v-alert>

      <warnings-alert :warnings="warnings" />

      <!-- Summary -->
      <v-card class="themed-accent-card rounded-xl pa-5 mb-5">
        <div class="text-h6 font-weight-bold mb-3">
          <v-icon color="primary" class="mr-2">mdi-file-chart-outline</v-icon>
          {{ originalName || filename }}
        </div>
        <v-row dense>
          <v-col v-for="metric in summaryMetrics" :key="metric.label" cols="6" sm="4" md="2">
            <div class="text-caption text-dim">{{ metric.label }}</div>
            <div class="text-subtitle-1 font-weight-bold">{{ metric.value }}</div>
          </v-col>
        </v-row>
        <div v-if="summary && summary.top_protocols && summary.top_protocols.length" class="mt-3">
          <span class="text-caption text-dim mr-2">Top protocols:</span>
          <v-chip
            v-for="p in summary.top_protocols"
            :key="p.protocol"
            x-small
            outlined
            class="mr-1 mb-1"
          >{{ p.protocol }} · {{ p.packets }}</v-chip>
        </div>
      </v-card>

      <!-- Section index: counts that jump to each section -->
      <nav class="section-index mb-5" aria-label="Sections of this result">
        <v-chip
          v-for="section in sectionIndex"
          :key="section.ref"
          small
          :outlined="!section.color"
          :color="section.color"
          :text-color="section.color === 'warning' ? 'black' : section.color ? 'white' : undefined"
          class="mr-2 mb-1"
          @click="scrollToSection(section.ref)"
        >{{ section.label }}</v-chip>
      </nav>

      <!-- Roles & traffic -->
      <v-card ref="roles" class="themed-card rounded-xl pa-5 mb-5 section-card">
        <RoleDetailsTable
          :details="roleDetails"
          :scan="scanResults"
          :protocols="ipProtocols"
          title="Roles & traffic per IP"
        >
          <template #actions>
            <v-btn
              color="primary"
              depressed
              small
              :disabled="!filename || !scannableCount"
              @click="scanDialog = true"
            >
              <v-icon left small>mdi-radar</v-icon>
              Profile &amp; Scan
            </v-btn>
          </template>
        </RoleDetailsTable>
        <div v-if="protocolsLoading" class="text-caption text-dim mt-2">
          <v-progress-circular indeterminate size="12" width="2" class="mr-1"></v-progress-circular>
          Loading each IP's protocol stacks…
        </div>
        <v-alert v-else-if="protocolsError" type="warning" dense text class="mt-3 mb-0">
          {{ protocolsError }}
          <v-btn x-small text @click="loadProtocols">Retry</v-btn>
        </v-alert>
        <v-alert v-if="scanJob" type="success" dense text class="mt-3 mb-0">
          Nmap ({{ scanJob.profile }}) scanned {{ scanJob.result.summary.scanned }} IPs:
          {{ scanJob.result.summary.responding }} responding,
          {{ scanJob.result.summary.open_ports }} open ports,
          {{ scanJob.result.summary.cves }} CVEs. Open a row for the ports.
          <span v-if="scanJob.result.summary.kubernetes">
            Also {{ scanJob.result.summary.kubernetes.scanned }} Kubernetes pods/Services not in the
            traffic: {{ scanJob.result.summary.kubernetes.responding }} responding,
            {{ scanJob.result.summary.kubernetes.open_ports }} open ports (table below).
          </span>
          <div v-for="w in scanJob.warnings || []" :key="w" class="text-caption">{{ w }}</div>
        </v-alert>
        <KubernetesScanTable
          v-if="scanJob && scanJob.result.kubernetes && scanJob.result.kubernetes.length"
          :items="scanJob.result.kubernetes"
          class="mt-4"
        />
        <div class="d-flex mt-4">
          <v-menu offset-y>
            <template v-slot:activator="{ on, attrs }">
              <v-btn
                small
                outlined
                color="primary"
                :loading="savingJson || savingCsv || savingScanCsv"
                v-bind="attrs"
                v-on="on"
              >
                <v-icon left small>mdi-download</v-icon>
                Export roles
                <v-icon right small>mdi-menu-down</v-icon>
              </v-btn>
            </template>
            <v-list dense>
              <v-list-item @click="saveRoles('csv')">
                <v-list-item-title>Roles as CSV</v-list-item-title>
              </v-list-item>
              <v-list-item @click="saveRoles('json')">
                <v-list-item-title>Roles as JSON</v-list-item-title>
              </v-list-item>
              <template v-if="scanJob">
                <v-divider></v-divider>
                <v-list-item @click="saveScanCsv">
                  <v-list-item-title>Roles and scan as CSV</v-list-item-title>
                </v-list-item>
                <v-list-item @click="saveScanJson">
                  <v-list-item-title>Roles and scan as JSON</v-list-item-title>
                </v-list-item>
              </template>
            </v-list>
          </v-menu>
        </div>
        <ProfileScanDialog
          v-if="filename"
          v-model="scanDialog"
          :filename="filename"
          :role-details="roleDetails"
          @completed="onScanCompleted"
        />
      </v-card>

      <!-- Security findings -->
      <v-card ref="findings" class="themed-card rounded-xl pa-5 mb-5 section-card">
        <div class="text-h6 font-weight-bold mb-1">Security findings</div>
        <p class="text-caption text-dim mb-3">
          Weaknesses seen in the signalling: security switched off, identities in
          clear, unprotected or refused SBI, repeated failures.
        </p>
        <FindingsSection :report="findings" />
      </v-card>

      <!-- 5G signalling -->
      <v-card ref="signalling" class="themed-card rounded-xl pa-5 mb-5 section-card">
        <div class="text-h6 font-weight-bold mb-1">5G signalling</div>
        <p class="text-caption text-dim mb-3">
          NGAP, NAS-5GS, E2AP, PFCP, GTPv2 and SBI messages, the procedures they
          make up, their failures, and a timeline per UE.
        </p>
        <SignallingSection :report="signalling" />
      </v-card>

      <!-- Conversations -->
      <v-card v-if="analysis.graph" ref="conversations" class="themed-card rounded-xl pa-5 mb-5 section-card">
        <div class="text-h6 font-weight-bold mb-2">Conversations</div>
        <p class="text-caption text-dim mb-0">IPs and the packets between them.</p>
        <NetworkGraph :graph-data="analysis.graph" />
      </v-card>

      <!-- Applications -->
      <v-card ref="applications" class="themed-card rounded-xl pa-5 mb-5 section-card">
        <div class="text-h6 font-weight-bold mb-1">Applications</div>
        <p class="text-caption text-dim mb-3">
          What the traffic is, from server names, DNS, protocols and ports. UE
          traffic is shown only by category.
        </p>
        <ApplicationsSection :report="applications" />
      </v-card>

      <!-- Subscribers & privacy -->
      <v-card ref="subscribers" class="themed-card rounded-xl pa-5 mb-5 section-card">
        <div class="text-h6 font-weight-bold mb-3">Subscribers &amp; privacy</div>
        <UeSessionsTable :records="ueSessions" />
        <PrivacyPanel
          v-if="response && response.privacy_records && response.privacy_records.length"
          :records="response.privacy_records"
          class="mt-4"
        />
      </v-card>

      <!-- Clustering -->
      <v-card ref="clusters" class="themed-card rounded-xl pa-5 mb-5 section-card">
        <div class="d-flex align-center mb-3">
          <div class="text-h6 font-weight-bold">Behaviour clusters</div>
          <v-spacer></v-spacer>
          <v-btn v-if="!clusteringLoading && !clusters.length" small text @click="loadClustering">
            <v-icon left small>mdi-refresh</v-icon>
            Run clustering
          </v-btn>
        </div>
        <ClusteringSection
          :loading="clusteringLoading"
          :error="clusteringError"
          :suggested="suggested"
          :clusters="clusters"
          :role-details="roleDetails"
        />
      </v-card>

      <div class="d-flex">
        <v-spacer></v-spacer>
        <v-btn text small @click="clearCachedResults">
          <v-icon left small>mdi-trash-can-outline</v-icon>
          Clear cached results
        </v-btn>
      </div>
    </div>
  </v-container>
</template>

<script>
import ApplicationsSection from "@/components/analyze/ApplicationsSection.vue";
import FindingsSection from "@/components/analyze/FindingsSection.vue";
import KubernetesScanTable from "@/components/analyze/KubernetesScanTable.vue";
import ClusteringSection from "@/components/analyze/ClusteringSection.vue";
import ProfileScanDialog from "@/components/analyze/ProfileScanDialog.vue";
import SignallingSection from "@/components/analyze/SignallingSection.vue";
import UeSessionsTable from "@/components/analyze/UeSessionsTable.vue";
import NetworkGraph from "@/components/NetworkGraph.vue";
import PageHeader from "@/components/PageHeader.vue";
import PrivacyPanel from "@/components/PrivacyPanel.vue";
import RoleDetailsTable from "@/components/RoleDetailsTable.vue";
import WarningsAlert from "@/components/WarningsAlert.vue";
import { formatDuration, formatEpoch, groupUeSessions, scanByIp } from "@/utils/analysis";
import { saveBlob, saveResponse } from "@/utils/download";
import { formatBytes } from "@/utils/format";

const CACHE_KEY = "analyze:latest";

export default {
  components: {
    ApplicationsSection,
    FindingsSection,
    KubernetesScanTable,
    ClusteringSection,
    SignallingSection,
    NetworkGraph,
    PageHeader,
    PrivacyPanel,
    ProfileScanDialog,
    RoleDetailsTable,
    UeSessionsTable,
    WarningsAlert,
  },

  head() {
    return { title: "Analyze" };
  },

  data() {
    return {
      file: null,
      captureId: null,
      loading: false,
      error: null,
      savingJson: false,
      savingCsv: false,
      savingScanCsv: false,
      filename: null,
      originalName: null,
      analysis: null,
      response: null,
      loadedFromCache: false,
      // Loaded after the upload, in the background
      ipProtocols: {},
      protocolsLoading: false,
      protocolsError: "",
      suggested: {},
      clusters: [],
      clusteringLoading: false,
      clusteringError: "",
      // Profile & Scan
      scanDialog: false,
      scanJob: null,
    };
  },

  computed: {
    warnings() {
      return (this.response && this.response.warnings) || [];
    },
    summary() {
      return (this.response && this.response.summary) || null;
    },
    // {ip: {role, confidence, reasoning, k8s?}}; results cached by an older
    // version have only role names.
    roleDetails() {
      const r = this.response || {};
      if (r.role_details && Object.keys(r.role_details).length) return r.role_details;
      const out = {};
      Object.entries(r.roles || {}).forEach(([ip, role]) => {
        out[ip] = { role, confidence: null, reasoning: "" };
      });
      return out;
    },
    applications() {
      return (this.response && this.response.applications) || null;
    },
    findings() {
      return (this.response && this.response.findings) || null;
    },
    signalling() {
      return (this.response && this.response.signalling) || null;
    },
    ueSessions() {
      return (this.response && this.response.ue_sessions) || [];
    },
    scannableCount() {
      return Object.values(this.roleDetails).filter((d) => d.role && d.role !== "Unidentified").length;
    },
    scanResults() {
      return this.scanJob ? scanByIp(this.scanJob.result) : {};
    },
    // One chip per section, with the count people look for first.
    sectionIndex() {
      const sections = [{ ref: "roles", label: `Roles ${this.scannableCount}` }];
      const f = this.findings;
      if (f && f.totals) {
        const by = f.totals.by_severity || {};
        const parts = ["high", "medium", "low"].filter((k) => by[k]).map((k) => `${by[k]} ${k}`);
        const color = by.high ? "error" : by.medium ? "warning" : undefined;
        sections.push({
          ref: "findings",
          label: parts.length ? `Findings: ${parts.join(", ")}` : "Findings: none",
          color,
        });
      } else {
        sections.push({ ref: "findings", label: "Findings" });
      }
      const sig = this.signalling;
      sections.push({
        ref: "signalling",
        label: sig && sig.totals ? `Signalling: ${(sig.totals.messages || 0).toLocaleString()} messages` : "Signalling",
      });
      if (this.analysis && this.analysis.graph) sections.push({ ref: "conversations", label: "Conversations" });
      const apps = this.applications;
      sections.push({
        ref: "applications",
        label: apps && apps.totals ? `Applications: ${(apps.totals.flows || 0).toLocaleString()} flows` : "Applications",
      });
      sections.push({ ref: "subscribers", label: `Subscribers ${groupUeSessions(this.ueSessions).length}` });
      sections.push({ ref: "clusters", label: this.clusters.length ? `Clusters ${this.clusters.length}` : "Clusters" });
      return sections;
    },
    summaryMetrics() {
      const s = this.summary;
      const roles = Object.values(this.roleDetails);
      const metrics = [
        { label: "Packets", value: s ? s.packets : this.analysis.total_packets },
        { label: "Size", value: s ? formatBytes(s.bytes) : "—" },
        { label: "Duration", value: s ? formatDuration(s.duration_seconds) : "—" },
        { label: "Start", value: s ? formatEpoch(s.first_ts) : "—" },
        { label: "IP addresses", value: s ? s.ip_addresses : roles.length },
        {
          label: "With a role",
          value: `${this.scannableCount} / ${roles.length}`,
        },
        { label: "Subscribers", value: groupUeSessions(this.ueSessions).length },
      ];
      return metrics;
    },
  },

  mounted() {
    const capture = this.$route && this.$route.query.capture;
    if (capture) this.runCaptureAnalysis(String(capture));
    else this.loadCachedResults();
  },

  methods: {
    handleFile(f) {
      this.file = f;
    },
    scrollToSection(ref) {
      const target = this.$refs[ref];
      const el = target && (target.$el || target);
      if (el && typeof el.scrollIntoView === "function") {
        el.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    },

    // ── Cache (this browser only) ─────────────────────────────────────────
    loadCachedResults() {
      try {
        const raw = localStorage.getItem(CACHE_KEY);
        if (!raw) return;
        const cached = JSON.parse(raw);
        this.filename = cached.filename || null;
        this.originalName = cached.originalName || null;
        this.analysis = cached.analysis || null;
        this.response = cached.response || null;
        this.ipProtocols = cached.ipProtocols || {};
        this.suggested = cached.suggested || {};
        this.clusters = cached.clusters || [];
        this.scanJob = cached.scanJob || null;
        if (this.analysis) this.loadedFromCache = true;
        // Read-only, so safe to load again; clustering is stored in History
        // on every run, so it waits for "Run clustering".
        if (this.filename && !Object.keys(this.ipProtocols).length) this.loadProtocols();
      } catch (e) {
        localStorage.removeItem(CACHE_KEY);
      }
    },
    saveCache() {
      try {
        localStorage.setItem(
          CACHE_KEY,
          JSON.stringify({
            filename: this.filename,
            originalName: this.originalName,
            analysis: this.analysis,
            response: this.response,
            ipProtocols: this.ipProtocols,
            suggested: this.suggested,
            clusters: this.clusters,
            scanJob: this.scanJob,
          })
        );
      } catch (e) {
        // Storage full or unavailable: the page works without the cache.
      }
    },
    clearCachedResults() {
      localStorage.removeItem(CACHE_KEY);
      this.loadedFromCache = false;
    },

    // ── Upload and full analysis ──────────────────────────────────────────
    async runFullAnalysis() {
      if (!this.file) return;
      this.loading = true;
      this.error = null;
      const form = new FormData();
      form.append("file", this.file);
      try {
        const data = await this.$api.json(
          `/automated-analysis`,
          { method: "POST", body: form },
          "Analysis failed"
        );
        this.applyAnalysis(data, this.file.name);
      } catch (err) {
        this.error = `Analysis failed: ${err.message}`;
      } finally {
        this.loading = false;
      }
    },

    // A sensor capture (Continuous Monitoring → Analyze): the backend copies
    // it from the sensor and analyses it like an upload.
    async runCaptureAnalysis(captureId) {
      this.loading = true;
      this.error = null;
      this.captureId = captureId;
      try {
        const data = await this.$api.json(
          `/v1/captures/${encodeURIComponent(captureId)}/analyze`,
          { method: "POST" },
          "Analysis failed"
        );
        this.applyAnalysis(data, data.original_filename || `capture ${captureId}`);
      } catch (err) {
        this.error = `Analysis of capture ${captureId} failed: ${err.message}`;
      } finally {
        this.loading = false;
        this.captureId = null;
        // Reloading the page must not analyse (and store) the capture again.
        if (this.$route.query.capture) this.$router.replace({ query: {} });
      }
    },

    applyAnalysis(data, originalName) {
      this.filename = data.filename;
      this.originalName = originalName;
      this.analysis = data.analysis;
      this.response = data;
      this.loadedFromCache = false;
      this.ipProtocols = {};
      this.suggested = {};
      this.clusters = [];
      this.scanJob = null;
      this.saveCache();
      // The rest loads in the background; each section shows its own state.
      this.loadProtocols();
      this.loadClustering();
    },

    async loadProtocols() {
      this.protocolsLoading = true;
      this.protocolsError = "";
      try {
        const data = await this.$api.json(
          `/analyze-saved-pcap/${encodeURIComponent(this.filename)}`,
          {},
          "Could not load the protocol stacks"
        );
        this.ipProtocols = (data.analysis && data.analysis.ip_protocols) || {};
        this.saveCache();
      } catch (err) {
        this.protocolsError = err.message;
      } finally {
        this.protocolsLoading = false;
      }
    },

    async loadClustering() {
      this.clusteringLoading = true;
      this.clusteringError = "";
      try {
        const params = new URLSearchParams({ file: this.filename });
        this.suggested = await this.$api.json(
          `/suggested_clusters?${params}`,
          {},
          "Could not get the suggested number of clusters"
        );
        const data = await this.$api.json(
          `/clustering`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              file: this.filename,
              clusters: this.suggested.best_k || 4,
              anomaly_threshold: 3,
            }),
          },
          "Clustering failed"
        );
        this.clusters = data.clusters || [];
        this.saveCache();
      } catch (err) {
        this.clusteringError = err.message;
      } finally {
        this.clusteringLoading = false;
      }
    },

    // ── Profile & Scan ────────────────────────────────────────────────────
    onScanCompleted(job) {
      this.scanJob = job;
      this.saveCache();
    },
    saveScanJson() {
      const blob = new Blob([JSON.stringify(this.scanJob, null, 2)], { type: "application/json" });
      saveBlob(blob, `profile_scan_${this.scanJob.job_id.slice(0, 8)}.json`);
    },
    async saveScanCsv() {
      this.savingScanCsv = true;
      this.error = null;
      try {
        const url = this.$api.url(`/v1/profile-scan/${this.scanJob.job_id}?format=csv`);
        await saveResponse(
          await this.$apiFetch(url),
          `profile_scan_${this.scanJob.job_id.slice(0, 8)}.csv`,
          "Download failed"
        );
      } catch (err) {
        this.error = `Download failed: ${err.message}`;
      } finally {
        this.savingScanCsv = false;
      }
    },

    async saveRoles(type) {
      if (!this.filename) return;
      if (type === "json") this.savingJson = true;
      if (type === "csv") this.savingCsv = true;
      const url = this.$api.url(`/save_roles?file=${this.filename}&type=${type}`);
      this.error = null;
      try {
        const resp = await this.$apiFetch(url);
        await saveResponse(resp, `roles_${this.filename.split("_").pop()}.${type}`, "Save failed");
      } catch (err) {
        this.error = `Save ${type.toUpperCase()} failed: ${err.message}`;
      } finally {
        this.savingJson = false;
        this.savingCsv = false;
      }
    },
  },
};
</script>

<style scoped>
.themed-card {
  border: 1px solid var(--border) !important;
}
.themed-accent-card {
  border: 1px solid var(--accent-border) !important;
}
.btn-gap {
  gap: 12px;
}
/* Stays under the app bar (60 px) while the sections scroll past. */
.section-index {
  position: sticky;
  top: 60px;
  z-index: 2;
  padding: 8px 0 4px;
  background: var(--app-bg);
}
.section-card {
  scroll-margin-top: 112px;
}
</style>
