<template>
  <div>
    <p v-if="!report" class="text-body-2 text-dim mb-0">
      No security findings for this result: it was analysed before findings
      existed, or they could not be computed. Re-analyse the capture to get them.
    </p>
    <p v-else-if="!report.totals.findings" class="text-body-2 text-dim mb-0">
      No findings: none of the rules matched this capture's signalling.
    </p>
    <template v-else>
      <div class="d-flex align-center flex-wrap btn-gap mb-3">
        <v-chip
          v-for="severity in severities"
          :key="severity"
          small
          :color="colors[severity]"
          :outlined="!report.totals.by_severity[severity]"
          :text-color="report.totals.by_severity[severity] ? textColor(severity) : undefined"
        >
          <strong class="mr-1">{{ report.totals.by_severity[severity] }}</strong> {{ severity }}
        </v-chip>
        <v-spacer />
        <v-btn v-if="hasIdentifiers" small outlined @click="revealed = !revealed">
          <v-icon left small>{{ revealed ? "mdi-eye-off-outline" : "mdi-eye-outline" }}</v-icon>
          {{ revealed ? "Hide identifiers" : "Show identifiers" }}
        </v-btn>
      </div>
      <p v-if="report.truncated" class="text-caption text-dim mb-2">
        The {{ report.findings.length }} most severe of {{ report.totals.findings }} findings.
      </p>

      <v-expansion-panels accordion>
        <v-expansion-panel v-for="(finding, i) in report.findings" :key="i" class="finding">
          <v-expansion-panel-header>
            <span class="d-flex align-center flex-wrap">
              <v-chip x-small :color="colors[finding.severity]" :text-color="textColor(finding.severity)" class="mr-2">
                {{ finding.severity }}
              </v-chip>
              <strong class="mr-2">{{ finding.title }}</strong>
              <span class="text-dim">{{ target(finding.target) }} · {{ finding.count }}×</span>
            </span>
          </v-expansion-panel-header>
          <v-expansion-panel-content>
            <p class="text-body-2 mb-2">{{ finding.explanation }}</p>
            <p class="text-caption text-dim mb-2">
              First {{ formatEpoch(finding.first) }} · last {{ formatEpoch(finding.last) }}
              <template v-if="finding.target.src_role"> · caller's role: {{ finding.target.src_role }}</template>
            </p>
            <div v-if="finding.details" class="d-flex flex-wrap btn-gap mb-2">
              <v-chip v-for="(count, name) in finding.details" :key="name" x-small outlined>
                {{ name }}: {{ count }}
              </v-chip>
            </div>
            <v-simple-table dense>
              <tbody>
                <tr v-for="(item, j) in finding.evidence" :key="j">
                  <td class="text-no-wrap">{{ formatEpoch(item.time) }}</td>
                  <td class="font-mono">{{ item.message }}</td>
                </tr>
              </tbody>
            </v-simple-table>
          </v-expansion-panel-content>
        </v-expansion-panel>
      </v-expansion-panels>
    </template>
  </div>
</template>

<script>
// The security findings of a capture (the "findings" key of
// /automated-analysis): one per rule and target, most severe first. IMSIs
// are masked until "Show identifiers".
import { formatEpoch, maskIdentifier } from "@/utils/analysis";

export default {
  name: "FindingsSection",
  props: {
    report: { type: Object, default: null },
  },
  data() {
    return {
      revealed: false,
      severities: ["high", "medium", "low"],
      colors: { high: "error", medium: "warning", low: "grey" },
    };
  },
  computed: {
    hasIdentifiers() {
      return !!this.report && this.report.findings.some((f) => f.target && f.target.imsi);
    },
  },
  methods: {
    // Dark text on the amber medium chip, white on red and grey.
    textColor(severity) {
      return severity === "medium" ? "black" : "white";
    },
    formatEpoch,
    target(t) {
      if (!t) return "";
      if (t.ue) {
        const imsi = t.imsi ? ` (${this.revealed ? t.imsi : maskIdentifier(t.imsi)})` : "";
        return `${t.ue}${imsi}, gNB ${t.gnb} → AMF ${t.amf}`;
      }
      if (t.src) return `${t.src} → ${t.dst}`;
      return `gNB ${t.gnb} → AMF ${t.amf}`;
    },
  },
};
</script>
