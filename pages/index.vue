<template>
  <v-container class="overview-page pa-6">
    <PageHeader
      title="Overview"
      :description="username ? `Signed in as ${username}. What the sensor is doing now, and your latest analyses.` : 'What the sensor is doing now, and your latest analyses.'"
    >
      <template #actions>
        <v-btn color="primary" depressed to="/analyze">
          <v-icon left>mdi-file-upload-outline</v-icon>
          Analyse a capture
        </v-btn>
        <v-btn color="primary" outlined to="/continuous_monitoring">
          <v-icon left>mdi-record-circle-outline</v-icon>
          {{ isAdmin ? "Start a capture" : "Open Monitoring" }}
        </v-btn>
      </template>
    </PageHeader>

    <StatusStrip class="mb-6" linked @select="$router.push('/continuous_monitoring')" />

    <v-card class="themed-card rounded-xl pa-5">
      <div class="d-flex align-center mb-3">
        <h2 class="text-h6 font-weight-bold">Recent analyses</h2>
        <v-spacer></v-spacer>
        <v-btn text small color="primary" to="/history">All in History</v-btn>
      </div>

      <v-alert v-if="error" type="warning" dense text class="mb-0">
        {{ error }}
        <v-btn x-small text @click="loadRecent">Try again</v-btn>
      </v-alert>

      <div v-else-if="loading" class="text-body-2 text-dim">
        <v-progress-circular indeterminate size="14" width="2" class="mr-2"></v-progress-circular>
        Loading your analyses…
      </div>

      <div v-else-if="!recent.length" class="empty-state pa-4">
        <div class="text-subtitle-1 font-weight-bold mb-1">No analyses yet</div>
        <p class="text-body-2 text-dim mb-3">
          Upload a capture on Analyze, or record one from the sensor on
          Monitoring and analyse it from there.
        </p>
        <v-btn small depressed color="primary" to="/analyze">Analyse a capture</v-btn>
      </div>

      <v-simple-table v-else dense>
        <thead>
          <tr>
            <th scope="col">Capture</th>
            <th scope="col">Analysed</th>
            <th scope="col">Security findings</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="row in recent" :key="row.id">
            <td>
              <router-link :to="historyLink(row)" class="primary--text">{{ row.name }}</router-link>
              <span v-if="row.source === 'generated'" class="text-caption text-dim ml-1">(live capture)</span>
            </td>
            <td class="text-no-wrap">{{ row.when }}</td>
            <td>
              <v-chip
                v-if="row.findings"
                x-small
                :color="row.findings.color"
                :outlined="!row.findings.color"
                :text-color="row.findings.color === 'warning' ? 'black' : row.findings.color ? 'white' : undefined"
              >{{ row.findings.label }}</v-chip>
              <span v-else class="text-caption text-dim">Not available</span>
            </td>
          </tr>
        </tbody>
      </v-simple-table>
    </v-card>
  </v-container>
</template>

<script>
import PageHeader from "@/components/PageHeader.vue";
import StatusStrip from "@/components/StatusStrip.vue";
import { recentAnalyses } from "@/utils/overview";

export default {
  name: "OverviewPage",
  components: { PageHeader, StatusStrip },
  head() {
    return { title: "Overview" };
  },
  data() {
    return { recent: [], loading: true, error: "" };
  },
  computed: {
    username() {
      return this.$store.state.auth.username;
    },
    isAdmin() {
      return this.$store.state.auth.isAdmin;
    },
  },
  mounted() {
    this.loadRecent();
  },
  methods: {
    async loadRecent() {
      this.loading = true;
      this.error = "";
      try {
        const [uploads, generated] = await Promise.all([
          this.$api.json("/v1/history/pcaps", {}, "Could not load your analyses"),
          this.$api.json("/v1/history/generated", {}, "Could not load your analyses"),
        ]);
        this.recent = recentAnalyses(uploads, generated);
      } catch (err) {
        this.error = err.message;
      } finally {
        this.loading = false;
      }
    },
    historyLink(row) {
      return { path: "/history", query: { tab: row.source === "generated" ? "generated" : "uploads" } };
    },
  },
};
</script>

<style scoped>
.overview-page {
  max-width: 1200px;
}
.empty-state {
  border-radius: 10px;
  border: 1px dashed var(--border);
}
</style>
