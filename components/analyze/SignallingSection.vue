<template>
  <div>
    <p v-if="!report" class="text-body-2 text-dim mb-0">
      No signalling report for this result: it was analysed before the report
      existed, or the report could not be computed. Re-analyse the capture to get it.
    </p>
    <p v-else-if="!report.totals.messages" class="text-body-2 text-dim mb-0">
      No 5G signalling in this capture (NGAP, NAS-5GS, E2AP, PFCP, GTPv2 or SBI).
    </p>
    <template v-else>
      <div class="d-flex flex-wrap btn-gap mb-3">
        <v-chip v-for="t in totals" :key="t.label" small outlined>
          <strong class="mr-1">{{ t.value }}</strong> {{ t.label }}
        </v-chip>
      </div>

      <v-tabs v-model="tab" show-arrows background-color="transparent" class="mb-2">
        <v-tab>Procedures</v-tab>
        <v-tab>Messages</v-tab>
        <v-tab>IP pairs</v-tab>
        <v-tab>SBI</v-tab>
        <v-tab>Failures ({{ report.totals.failures }})</v-tab>
        <v-tab>UEs ({{ report.totals.ues }})</v-tab>
      </v-tabs>

      <v-tabs-items v-model="tab" class="transparent">
        <!-- Procedures -->
        <v-tab-item>
          <v-data-table
            :headers="summaryHeaders"
            :items="report.procedure_summary"
            item-key="procedure"
            dense
            hide-default-footer
            :items-per-page="-1"
            class="elevation-1 mb-4"
            no-data-text="No procedures (registration, PDU session, NG/E2 Setup, PFCP) in this capture."
          ></v-data-table>
          <v-data-table
            v-if="report.procedures.length"
            :headers="procedureHeaders"
            :items="procedureRows"
            item-key="key"
            dense
            class="elevation-1"
          >
            <template v-slot:item.result="{ item }">
              <v-chip x-small :color="resultColor(item.result)" text-color="white">{{ item.result }}</v-chip>
            </template>
            <template v-slot:item.start="{ item }">{{ formatEpoch(item.start) }}</template>
            <template v-slot:item.duration_ms="{ item }">
              {{ item.duration_ms === undefined ? "—" : `${item.duration_ms} ms` }}
            </template>
          </v-data-table>
          <p v-if="report.truncated.procedures" class="text-caption text-dim mt-2 mb-0">
            The first {{ report.procedures.length }} of {{ report.totals.procedures }} procedures;
            the counts above include all of them.
          </p>
        </v-tab-item>

        <!-- Messages -->
        <v-tab-item>
          <v-data-table
            :headers="messageHeaders"
            :items="messageRows"
            item-key="key"
            dense
            sort-by="count"
            sort-desc
            class="elevation-1"
          >
            <template v-slot:item.failures="{ item }">
              <span :class="item.failures ? 'error--text font-weight-bold' : ''">{{ item.failures }}</span>
            </template>
          </v-data-table>
        </v-tab-item>

        <!-- IP pairs -->
        <v-tab-item>
          <v-data-table
            :headers="pairHeaders"
            :items="pairRows"
            item-key="key"
            dense
            show-expand
            single-expand
            class="elevation-1"
          >
            <template v-slot:item.failures="{ item }">
              <span :class="item.failures ? 'error--text font-weight-bold' : ''">{{ item.failures }}</span>
            </template>
            <template v-slot:expanded-item="{ headers, item }">
              <td :colspan="headers.length" class="py-2">
                <div v-for="m in item.messageList" :key="m.name" class="text-caption">
                  {{ m.count }} × {{ m.name }}
                </div>
              </td>
            </template>
          </v-data-table>
        </v-tab-item>

        <!-- SBI -->
        <v-tab-item>
          <p v-if="!report.sbi.length" class="text-body-2 text-dim mb-0">
            No SBI (HTTP/2) requests: none in the capture, or the connections were
            encrypted or started before the capture.
          </p>
          <v-data-table
            v-else
            :headers="sbiHeaders"
            :items="sbiRows"
            item-key="key"
            dense
            class="elevation-1"
          >
            <template v-slot:item.path="{ item }"><span class="font-mono">{{ item.path }}</span></template>
            <template v-slot:item.failures="{ item }">
              <span :class="item.failures ? 'error--text font-weight-bold' : ''">{{ item.failures }}</span>
            </template>
          </v-data-table>
        </v-tab-item>

        <!-- Failures -->
        <v-tab-item>
          <p v-if="!report.failures.length" class="text-body-2 text-dim mb-0">
            No failures: no NAS rejects, NGAP/E2AP unsuccessful outcomes or error
            indications, PFCP causes other than accepted, or SBI errors.
          </p>
          <v-data-table
            v-else
            :headers="failureHeaders"
            :items="failureRows"
            item-key="key"
            dense
            class="elevation-1"
          >
            <template v-slot:item.time="{ item }">{{ formatEpoch(item.time) }}</template>
          </v-data-table>
          <p v-if="report.truncated.failures" class="text-caption text-dim mt-2 mb-0">
            The first {{ report.failures.length }} of {{ report.totals.failures }} failures.
          </p>
        </v-tab-item>

        <!-- UEs -->
        <v-tab-item>
          <p v-if="!report.ues.length" class="text-body-2 text-dim mb-0">
            No UE contexts (NGAP messages for a UE) in this capture.
          </p>
          <template v-else>
            <div class="d-flex align-center flex-wrap mb-2">
              <span class="text-caption text-dim mr-4">
                One timeline per NGAP UE context.
                <template v-if="report.truncated.ues">
                  The first {{ report.ues.length }} of {{ report.totals.ues }} UEs.
                </template>
              </span>
              <v-btn small outlined @click="revealed = !revealed">
                <v-icon left small>{{ revealed ? "mdi-eye-off-outline" : "mdi-eye-outline" }}</v-icon>
                {{ revealed ? "Hide identifiers" : "Show identifiers" }}
              </v-btn>
            </div>
            <v-expansion-panels accordion>
              <v-expansion-panel v-for="ue in report.ues" :key="ue.label">
                <v-expansion-panel-header>
                  <span>
                    <strong>{{ ue.label }}</strong>
                    <span v-if="ue.imsi" class="font-mono ml-2">{{ show(ue.imsi) }}</span>
                    <span class="text-dim ml-2">
                      gNB {{ ue.gnb }} → AMF {{ ue.amf }} · {{ ue.message_count }} messages
                      <template v-if="ue.ciphered_count">({{ ue.ciphered_count }} ciphered NAS)</template>
                    </span>
                  </span>
                </v-expansion-panel-header>
                <v-expansion-panel-content>
                  <v-simple-table dense>
                    <thead>
                      <tr><th>Time</th><th>Dir.</th><th>NGAP</th><th>NAS</th></tr>
                    </thead>
                    <tbody>
                      <tr
                        v-for="(m, i) in ue.timeline"
                        :key="i"
                        :class="m.failure ? 'error--text' : ''"
                      >
                        <td>+{{ offsetMs(ue, m) }} ms</td>
                        <td>{{ m.direction }}</td>
                        <td>{{ m.ngap }}</td>
                        <td>{{ m.nas || "" }}</td>
                      </tr>
                    </tbody>
                  </v-simple-table>
                  <p v-if="ue.truncated" class="text-caption text-dim mt-2 mb-0">
                    The first {{ ue.timeline.length }} of {{ ue.message_count }} messages.
                  </p>
                </v-expansion-panel-content>
              </v-expansion-panel>
            </v-expansion-panels>
          </template>
        </v-tab-item>
      </v-tabs-items>
    </template>
  </div>
</template>

<script>
// The 5G signalling report of a capture (the "signalling" key of
// /automated-analysis): procedures and their results, message counts, IP
// pairs, SBI requests, failures and a timeline per UE. IMSIs are masked
// until "Show identifiers".
import { formatEpoch, maskIdentifier } from "@/utils/analysis";

const RESULT_COLORS = {
  success: "success",
  reject: "error",
  failure: "error",
  incomplete: "grey",
  unknown: "warning",
};

export default {
  name: "SignallingSection",
  props: {
    report: { type: Object, default: null },
  },
  data() {
    return {
      tab: 0,
      revealed: false,
      summaryHeaders: [
        { text: "Procedure", value: "procedure" },
        { text: "Success", value: "success" },
        { text: "Reject", value: "reject" },
        { text: "Failure", value: "failure" },
        { text: "Incomplete", value: "incomplete" },
        { text: "Unknown (ciphered)", value: "unknown" },
      ],
      procedureHeaders: [
        { text: "Start", value: "start" },
        { text: "Procedure", value: "procedure" },
        { text: "Result", value: "result" },
        { text: "Duration", value: "duration_ms" },
        { text: "From", value: "src" },
        { text: "To", value: "dst" },
        { text: "UE", value: "ue" },
        { text: "Cause", value: "cause" },
      ],
      messageHeaders: [
        { text: "Protocol", value: "protocol" },
        { text: "Message", value: "message" },
        { text: "Count", value: "count" },
        { text: "Failures", value: "failures" },
      ],
      pairHeaders: [
        { text: "From", value: "src" },
        { text: "To", value: "dst" },
        { text: "Protocol", value: "protocol" },
        { text: "Messages", value: "count" },
        { text: "Failures", value: "failures" },
        { text: "", value: "data-table-expand" },
      ],
      sbiHeaders: [
        { text: "Service", value: "service" },
        { text: "Method", value: "method" },
        { text: "Path", value: "path" },
        { text: "Requests", value: "count" },
        { text: "Responses", value: "statusText", sortable: false },
        { text: "Failures", value: "failures" },
      ],
      failureHeaders: [
        { text: "Time", value: "time" },
        { text: "Protocol", value: "protocol" },
        { text: "Message", value: "message" },
        { text: "Cause", value: "cause" },
        { text: "From", value: "src" },
        { text: "To", value: "dst" },
        { text: "UE", value: "ue" },
      ],
    };
  },
  computed: {
    totals() {
      const t = this.report.totals;
      return [
        { label: "messages", value: t.messages },
        { label: "procedures", value: t.procedures },
        { label: "failures", value: t.failures },
        { label: "UEs", value: t.ues },
        { label: "SBI requests", value: t.sbi_requests },
      ];
    },
    procedureRows() {
      return this.report.procedures.map((p, i) => ({ key: i, ue: "", cause: "", ...p }));
    },
    messageRows() {
      return this.report.messages.map((m) => ({ key: `${m.protocol}|${m.message}`, ...m }));
    },
    pairRows() {
      return this.report.pairs.map((p) => ({
        key: `${p.src}|${p.dst}|${p.protocol}`,
        ...p,
        messageList: Object.keys(p.messages).map((name) => ({ name, count: p.messages[name] })),
      }));
    },
    sbiRows() {
      return this.report.sbi.map((s) => ({
        key: `${s.method}|${s.path}`,
        ...s,
        statusText: Object.keys(s.statuses)
          .map((status) => `${status} × ${s.statuses[status]}`)
          .join(", "),
      }));
    },
    failureRows() {
      return this.report.failures.map((f, i) => ({ key: i, cause: "", ue: "", ...f }));
    },
  },
  methods: {
    formatEpoch,
    resultColor(result) {
      return RESULT_COLORS[result] || "grey";
    },
    show(value) {
      return this.revealed ? value : maskIdentifier(value);
    },
    offsetMs(ue, message) {
      return Math.round((message.time - ue.first) * 1000 * 1000) / 1000;
    },
  },
};
</script>
