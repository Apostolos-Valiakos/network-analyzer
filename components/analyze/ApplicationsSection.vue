<template>
  <div>
    <p v-if="!report" class="text-body-2 text-dim mb-0">
      No applications report for this result: it was analysed before the report
      existed, or the report could not be computed. Re-analyse the capture to get it.
    </p>
    <p v-else-if="!report.totals.flows" class="text-body-2 text-dim mb-0">
      No IPv4 traffic in this capture.
    </p>
    <template v-else>
      <div class="d-flex flex-wrap btn-gap mb-3">
        <v-chip v-for="t in totals" :key="t.label" small outlined>
          <strong class="mr-1">{{ t.value }}</strong> {{ t.label }}
        </v-chip>
      </div>

      <v-tabs v-model="tab" show-arrows background-color="transparent" class="mb-2">
        <v-tab>Categories</v-tab>
        <v-tab>Applications</v-tab>
        <v-tab>IPs</v-tab>
        <v-tab>Largest flows</v-tab>
      </v-tabs>

      <v-tabs-items v-model="tab" class="transparent">
        <v-tab-item>
          <v-data-table
            :headers="categoryHeaders"
            :items="report.categories"
            item-key="category"
            dense
            hide-default-footer
            :items-per-page="-1"
            class="elevation-1"
          >
            <template v-slot:item.bytes="{ item }">{{ formatBytes(item.bytes) }}</template>
            <template v-slot:item.ue_bytes="{ item }">{{ item.ue_flows ? formatBytes(item.ue_bytes) : "—" }}</template>
          </v-data-table>
        </v-tab-item>

        <v-tab-item>
          <v-data-table
            :headers="applicationHeaders"
            :items="applicationRows"
            item-key="application"
            dense
            class="elevation-1"
          >
            <template v-slot:item.bytes="{ item }">{{ formatBytes(item.bytes) }}</template>
          </v-data-table>
          <p v-if="report.totals.ue_flows" class="text-caption text-dim mt-2 mb-0">
            {{ report.totals.ue_flows }} UE flows are counted only by category.
          </p>
        </v-tab-item>

        <v-tab-item>
          <v-data-table
            :headers="ipHeaders"
            :items="ipRows"
            item-key="ip"
            dense
            show-expand
            single-expand
            class="elevation-1"
          >
            <template v-slot:item.role="{ item }">{{ item.ue ? "UE" : item.role || "—" }}</template>
            <template v-slot:item.bytes="{ item }">{{ formatBytes(item.bytes) }}</template>
            <template v-slot:expanded-item="{ headers, item }">
              <td :colspan="headers.length" class="py-2">
                <div v-for="p in item.parts" :key="p.name" class="text-caption">
                  {{ p.name }}<span v-if="p.category" class="text-dim"> ({{ p.category }})</span>:
                  {{ formatBytes(p.bytes) }}, {{ p.flows }} flows
                </div>
              </td>
            </template>
          </v-data-table>
          <p v-if="report.truncated.ips" class="text-caption text-dim mt-2 mb-0">
            The {{ report.ips.length }} IPs with the most traffic.
          </p>
        </v-tab-item>

        <v-tab-item>
          <v-data-table
            :headers="flowHeaders"
            :items="flowRows"
            item-key="key"
            dense
            class="elevation-1"
          >
            <template v-slot:item.bytes="{ item }">{{ formatBytes(item.bytes) }}</template>
          </v-data-table>
          <p class="text-caption text-dim mt-2 mb-0">
            The {{ report.flows.length }} largest of {{ report.totals.flows }} flows. UE flows show
            only their category.
          </p>
        </v-tab-item>
      </v-tabs-items>
    </template>
  </div>
</template>

<script>
// Application identification of a capture (the "applications" key of
// /automated-analysis). UE traffic arrives without application or server
// names; this view shows what it gets.
import { formatBytes } from "@/utils/format";

export default {
  name: "ApplicationsSection",
  props: {
    report: { type: Object, default: null },
  },
  data() {
    return {
      tab: 0,
      categoryHeaders: [
        { text: "Category", value: "category" },
        { text: "Bytes", value: "bytes" },
        { text: "Flows", value: "flows" },
        { text: "IPs", value: "ips" },
        { text: "UE flows", value: "ue_flows" },
        { text: "UE bytes", value: "ue_bytes" },
      ],
      applicationHeaders: [
        { text: "Application", value: "application" },
        { text: "Category", value: "category" },
        { text: "Bytes", value: "bytes" },
        { text: "Flows", value: "flows" },
        { text: "IPs", value: "ips" },
        { text: "Identified by", value: "how", sortable: false },
      ],
      ipHeaders: [
        { text: "IP", value: "ip" },
        { text: "Role", value: "role" },
        { text: "Bytes", value: "bytes" },
        { text: "Flows", value: "flows" },
        { text: "Top", value: "top", sortable: false },
        { text: "", value: "data-table-expand" },
      ],
      flowHeaders: [
        { text: "Client", value: "clientText" },
        { text: "Server", value: "serverText" },
        { text: "Protocol", value: "protocol" },
        { text: "Application", value: "application" },
        { text: "Category", value: "category" },
        { text: "Bytes", value: "bytes" },
        { text: "Packets", value: "packets" },
      ],
    };
  },
  computed: {
    totals() {
      const t = this.report.totals;
      const share = t.flows ? Math.round((100 * t.identified_flows) / t.flows) : 0;
      return [
        { label: "flows", value: t.flows },
        { label: "identified", value: `${share}%` },
        { label: "traffic", value: formatBytes(t.bytes) },
        { label: "UE flows", value: t.ue_flows },
      ];
    },
    applicationRows() {
      return this.report.applications.map((a) => ({
        ...a,
        how: Object.keys(a.identified_by)
          .map((k) => `${k} × ${a.identified_by[k]}`)
          .join(", "),
      }));
    },
    ipRows() {
      return this.report.ips.map((e) => {
        const parts = e.ue
          ? e.categories.map((c) => ({ name: c.category, category: "", bytes: c.bytes, flows: c.flows }))
          : e.applications.map((a) => ({ name: a.application, category: a.category, bytes: a.bytes, flows: a.flows }));
        return { ...e, parts, top: parts.length ? parts[0].name : "—" };
      });
    },
    flowRows() {
      return this.report.flows.map((f, i) => ({
        ...f,
        key: i,
        clientText: f.client_port === null || f.client_port === undefined ? f.client : `${f.client}:${f.client_port}`,
        serverText: f.ue ? "(UE traffic)" : f.server_port === null || f.server_port === undefined
          ? f.server : `${f.server}:${f.server_port}`,
        application: f.ue ? "—" : f.application,
      }));
    },
  },
  methods: {
    formatBytes,
  },
};
</script>
