<template>
  <div>
    <div v-if="loading" class="d-flex align-center py-4">
      <v-progress-circular indeterminate size="20" width="2" class="mr-3"></v-progress-circular>
      <span class="text-body-2">Clustering the IPs by behaviour…</span>
    </div>
    <v-alert v-else-if="error" type="warning" dense text class="mb-0">{{ error }}</v-alert>
    <div v-else-if="groups.length">
      <p class="text-body-2 mb-3">
        Graph modularity suggests <b>{{ suggested.best_k }}</b> clusters
        <span v-if="suggested.best_modularity != null">
          (modularity {{ suggested.best_modularity.toFixed(3) }})</span>.
        IPs in one cluster behave alike (traffic volume, partners, protocols);
        <v-icon small color="warning">mdi-alert-circle-outline</v-icon> marks
        IPs the clustering flags as anomalous.
      </p>
      <v-simple-table dense class="mb-4">
        <thead>
          <tr>
            <th>Cluster</th>
            <th>Score</th>
            <th>IPs</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="group in groups" :key="group.cluster">
            <td class="font-weight-bold">{{ group.cluster }}</td>
            <td>{{ group.score != null ? group.score.toFixed(2) : "—" }}</td>
            <td class="py-1">
              <v-chip
                v-for="member in group.members"
                :key="member.ip"
                x-small
                outlined
                :color="member.anomaly ? 'warning' : 'primary'"
                class="mr-1 mb-1"
              >
                <v-icon v-if="member.anomaly" x-small left>mdi-alert-circle-outline</v-icon>
                {{ member.ip }}<span v-if="member.role">&nbsp;· {{ member.role }}</span>
              </v-chip>
            </td>
          </tr>
        </tbody>
      </v-simple-table>
      <ModularityChart
        v-if="suggested.modularity_scores && suggested.modularity_scores.length"
        :modularity-data="suggested.modularity_scores"
      />
    </div>
    <p v-else class="text-body-2 text-dim mb-0">Not enough conversations to cluster.</p>
  </div>
</template>

<script>
// Clusters of IPs (POST /clustering with the suggested k from
// /suggested_clusters), with each IP's role. The page loads the data.
import ModularityChart from "@/components/ModularityChart.vue";

export default {
  name: "ClusteringSection",
  components: { ModularityChart },
  props: {
    loading: { type: Boolean, default: false },
    error: { type: String, default: "" },
    // /suggested_clusters response: best_k, best_modularity, modularity_scores, cluster_hierarchy
    suggested: { type: Object, default: () => ({}) },
    // /clustering "clusters": [{ip, cluster, anomaly}]
    clusters: { type: Array, default: () => [] },
    // {ip: {role}}
    roleDetails: { type: Object, default: () => ({}) },
  },
  computed: {
    groups() {
      const scores = {};
      (this.suggested.cluster_hierarchy || []).forEach((h) => {
        scores[h.cluster] = h.score;
      });
      const byCluster = {};
      (this.clusters || []).forEach((c) => {
        const details = this.roleDetails[c.ip] || {};
        (byCluster[c.cluster] = byCluster[c.cluster] || []).push({
          ip: c.ip,
          anomaly: Boolean(c.anomaly),
          role: details.role && details.role !== "Unidentified" ? details.role : "",
        });
      });
      return Object.keys(byCluster)
        .map((cluster) => ({
          cluster: Number(cluster),
          score: scores[cluster] != null ? scores[cluster] : null,
          members: byCluster[cluster].sort((a, b) => a.ip.localeCompare(b.ip)),
        }))
        .sort((a, b) => (b.score || 0) - (a.score || 0));
    },
  },
};
</script>
