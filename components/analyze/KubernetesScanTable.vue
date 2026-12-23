<template>
  <div>
    <div class="text-subtitle-1 font-weight-bold mb-1">
      Kubernetes pods and Services (not in the traffic)
    </div>
    <p class="text-caption text-dim mb-2">
      Known from the sensor's Hubble or Kubernetes API agents but not seen in the capture, so
      they have no role. Service addresses were scanned with a TCP connect scan only.
    </p>
    <v-data-table
      :headers="headers"
      :items="rows"
      item-key="ip"
      dense
      :items-per-page="25"
      :hide-default-footer="rows.length <= 25"
      class="k8s-scan-table"
    >
      <template v-slot:item.kind="{ item }">
        <v-chip x-small outlined>{{ item.kind === "service" ? "Service" : "Pod" }}</v-chip>
      </template>
      <template v-slot:item.name="{ item }">
        {{ item.name }}
        <div v-if="item.workload" class="text-caption text-dim">
          {{ item.workload_kind ? item.workload_kind + " " : "" }}{{ item.workload }}
        </div>
      </template>
      <template v-slot:item.state="{ item }">
        <v-chip x-small outlined>{{ item.state }}</v-chip>
      </template>
      <template v-slot:item.ports="{ item }">
        <span v-if="item.state !== 'up'" class="grey--text">—</span>
        <span v-else>{{ item.ports.map(portLabel).join(", ") || "no open ports" }}</span>
      </template>
      <template v-slot:item.cves="{ item }">
        <span v-if="item.cves.length" class="error--text">{{ item.cves.join(", ") }}</span>
        <span v-else class="grey--text">—</span>
      </template>
    </v-data-table>
  </div>
</template>

<script>
// The "kubernetes" list of a completed /v1/profile-scan result: pods and
// Services PENM knows but that did not appear in the capture.
export default {
  name: "KubernetesScanTable",
  props: {
    // [{ip, kind, namespace, name, workload?, workload_kind?, scan: {state, hostname, ports}}]
    items: { type: Array, default: () => [] },
  },
  data() {
    return {
      headers: [
        { text: "IP", value: "ip" },
        { text: "Kind", value: "kind" },
        { text: "Namespace", value: "namespace" },
        { text: "Name", value: "name" },
        { text: "State", value: "state" },
        { text: "Open ports", value: "ports", sortable: false },
        { text: "CVEs", value: "cves", sortable: false },
      ],
    };
  },
  computed: {
    rows() {
      return this.items.map((k) => {
        const scan = k.scan || {};
        const ports = scan.ports || [];
        const cves = new Set();
        ports.forEach((p) => (p.cves || []).forEach((c) => cves.add(c)));
        return {
          ip: k.ip,
          kind: k.kind,
          namespace: k.namespace,
          name: k.name,
          workload: k.workload || "",
          workload_kind: k.workload_kind || "",
          state: scan.state || "no response",
          ports,
          cves: Array.from(cves).sort(),
        };
      });
    },
  },
  methods: {
    portLabel(port) {
      return `${port.port}/${port.protocol}` + (port.service ? ` ${port.service}` : "") +
        (port.state && port.state !== "open" ? ` (${port.state})` : "");
    },
  },
};
</script>
