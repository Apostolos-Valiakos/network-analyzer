<template>
  <div>
    <div class="d-flex align-center flex-wrap mb-3">
      <h4 class="text-h6 font-weight-bold mr-4">{{ title }}</h4>
      <v-select
        v-if="hasK8s"
        v-model="namespace"
        :items="namespaceItems"
        label="Namespace"
        dense
        outlined
        hide-details
        class="namespace-filter mr-4"
      ></v-select>
      <v-select
        v-model="roleFilter"
        :items="roleItems"
        label="Role"
        dense
        outlined
        hide-details
        class="namespace-filter"
      ></v-select>
      <v-spacer></v-spacer>
      <slot name="actions"></slot>
    </div>
    <v-data-table
      :headers="headers"
      :items="filteredItems"
      item-key="ip"
      show-expand
      :expanded.sync="expanded"
      group-by="plane"
      :items-per-page="50"
      :footer-props="{ 'items-per-page-options': [10, 25, 50, -1] }"
      dense
      class="packet-table elevation-2"
    >
      <template v-slot:group.header="{ group, items, headers: cols }">
        <td :colspan="cols.length" class="plane-header text-body-2 font-weight-bold">
          {{ planeLabel(group) }}, {{ items.length }}
        </td>
      </template>
      <template v-slot:item.confidence="{ item }">
        <span class="d-inline-flex align-center">
          <span
            v-if="typeof item.confidence === 'number'"
            class="confidence-bar mr-2"
            aria-hidden="true"
          ><span :style="{ width: Math.round(item.confidence * 100) + '%' }"></span></span>
          {{ formatConfidence(item.confidence) }}
        </span>
      </template>
      <template v-slot:item.pod="{ item }">
        <span v-if="item.podLabel">{{ podText(item) }}</span>
        <span v-else class="grey--text">—</span>
      </template>
      <template v-slot:item.hint="{ item }">
        <v-chip
          v-if="item.mismatch"
          x-small
          color="warning"
          class="font-weight-bold"
          :title="'The pod suggests ' + item.hintRole + ', the traffic says ' + item.role"
        >
          <v-icon x-small left>mdi-alert</v-icon>
          pod suggests {{ item.hintRole }}
        </v-chip>
        <v-chip
          v-else-if="item.suggestedRole"
          x-small
          outlined
          color="primary"
          :title="'No traffic evidence; the pod suggests ' + item.suggestedRole"
        >
          suggested {{ item.suggestedRole }}
        </v-chip>
        <v-chip v-else-if="item.hintRole" x-small outlined color="success">
          pod agrees
        </v-chip>
      </template>
      <template v-slot:item.ports="{ item }">
        <span v-if="!item.scan" class="grey--text">—</span>
        <v-chip v-else-if="item.scan.state !== 'up'" x-small outlined>{{ item.scan.state }}</v-chip>
        <span v-else>{{ item.scan.ports.map(portLabel).join(", ") || "no open ports" }}</span>
      </template>
      <template v-slot:item.cves="{ item }">
        <v-chip v-if="item.cveCount" x-small color="error" class="font-weight-bold">
          {{ item.cveCount }}
        </v-chip>
        <span v-else class="grey--text">{{ item.scan ? "0" : "—" }}</span>
      </template>
      <template v-slot:expanded-item="{ headers: cols, item }">
        <td :colspan="cols.length" class="pa-3 text-body-2">
          <div><b>Reasoning:</b> {{ item.reasoning }}</div>
          <div v-if="item.protocols.length" class="mt-2">
            <b>Protocol stacks sent:</b>
            <v-chip
              v-for="stack in item.protocols"
              :key="stack"
              x-small
              outlined
              class="mr-1 mb-1"
            >{{ stack }}</v-chip>
          </div>
          <v-simple-table v-if="item.scan && item.scan.ports.length" dense class="mt-2">
            <thead>
              <tr><th>Port</th><th>Service</th><th>Version</th><th>CVEs</th></tr>
            </thead>
            <tbody>
              <tr v-for="port in item.scan.ports" :key="port.port + '/' + port.protocol">
                <td>{{ port.port }}/{{ port.protocol }}<span v-if="port.state && port.state !== 'open'" class="text-dim"> ({{ port.state }})</span></td>
                <td>{{ port.service || "—" }}</td>
                <td>{{ port.version || "—" }}</td>
                <td>{{ (port.cves || []).join(", ") || "—" }}</td>
              </tr>
            </tbody>
          </v-simple-table>
        </td>
      </template>
    </v-data-table>
  </div>
</template>

<script>
// Per-IP role results: role, confidence and reasoning from the traffic, plus,
// when Hubble data is available, the pod behind the IP and what the pod's
// labels suggest (k8s.hint_role / suggested_role / k8s_mismatch). On the
// Analyze page also each IP's protocol stacks and, after Profile & Scan, its
// open ports and CVEs.
import { planeGroupKey, planeLabelFromGroupKey } from "@/utils/roles";

const ALL = "All namespaces";
const ALL_ROLES = "All roles";

export default {
  name: "RoleDetailsTable",
  props: {
    // {ip: {role, confidence, reasoning, k8s?}}
    details: { type: Object, default: () => ({}) },
    // {ip: {state, hostname, ports: [{port, protocol, service, version, cves}]}}
    scan: { type: Object, default: () => ({}) },
    // {ip: ["sctp:ngap", ...]}
    protocols: { type: Object, default: () => ({}) },
    title: { type: String, default: "Roles per IP" },
  },
  data() {
    return { expanded: [], namespace: ALL, roleFilter: ALL_ROLES };
  },
  computed: {
    items() {
      return Object.keys(this.details)
        .sort()
        .map((ip) => {
          const d = this.details[ip] || {};
          const k8s = d.k8s || {};
          let podLabel = "";
          if (k8s.pod) podLabel = (k8s.namespace ? k8s.namespace + "/" : "") + k8s.pod;
          else if (k8s.service) podLabel = "Service " + k8s.service;
          const scan = this.scan[ip] || null;
          const cves = new Set();
          if (scan) (scan.ports || []).forEach((p) => (p.cves || []).forEach((c) => cves.add(c)));
          return {
            ip,
            scan: scan ? { state: scan.state, ports: scan.ports || [] } : null,
            cveCount: cves.size,
            protocols: this.protocols[ip] || [],
            role: d.role,
            plane: planeGroupKey(d.role),
            confidence: d.confidence,
            reasoning: d.reasoning,
            namespace: k8s.namespace || "",
            podLabel,
            hintRole: k8s.hint_role || "",
            suggestedRole: k8s.suggested_role || "",
            mismatch: Boolean(k8s.k8s_mismatch),
          };
        });
    },
    hasK8s() {
      return this.items.some((item) => item.podLabel);
    },
    namespaceItems() {
      const names = Array.from(new Set(this.items.map((i) => i.namespace).filter(Boolean))).sort();
      return [ALL].concat(names);
    },
    roleItems() {
      return [ALL_ROLES].concat(Array.from(new Set(this.items.map((i) => i.role).filter(Boolean))).sort());
    },
    hasScan() {
      return Object.keys(this.scan).length > 0;
    },
    filteredItems() {
      return this.items.filter(
        (item) =>
          (this.namespace === ALL || item.namespace === this.namespace) &&
          (this.roleFilter === ALL_ROLES || item.role === this.roleFilter)
      );
    },
    headers() {
      const headers = [
        { text: "IP Address", value: "ip" },
        { text: "Role", value: "role" },
        { text: "Confidence", value: "confidence" },
      ];
      if (this.hasK8s) {
        headers.push({ text: "Pod", value: "pod", sortable: false });
        headers.push({ text: "Kubernetes hint", value: "hint", sortable: false });
      }
      if (this.hasScan) {
        headers.push({ text: "Open ports", value: "ports", sortable: false });
        headers.push({ text: "CVEs", value: "cves", sortable: false });
      }
      headers.push({ text: "", value: "data-table-expand" });
      return headers;
    },
  },
  methods: {
    portLabel(port) {
      return `${port.port}/${port.protocol}` + (port.service ? ` ${port.service}` : "") +
        (port.state && port.state !== "open" ? ` (${port.state})` : "");
    },
    planeLabel(groupKey) {
      return planeLabelFromGroupKey(groupKey);
    },
    // Without the namespace when the table is already filtered to one.
    podText(item) {
      if (this.namespace !== ALL && item.namespace && item.podLabel.startsWith(item.namespace + "/")) {
        return item.podLabel.slice(item.namespace.length + 1);
      }
      return item.podLabel;
    },
    formatConfidence(value) {
      return typeof value === "number" ? value.toFixed(2) : "—";
    },
  },
};
</script>

<style scoped>
.namespace-filter {
  max-width: 260px;
}
.plane-header {
  color: var(--text-secondary);
}
.packet-table ::v-deep .v-row-group__header {
  background: var(--highlight-bg) !important;
}
.confidence-bar {
  display: inline-block;
  width: 48px;
  height: 6px;
  border-radius: 3px;
  background: var(--border);
  overflow: hidden;
}
.confidence-bar > span {
  display: block;
  height: 100%;
  background: var(--metric-value);
}
</style>
