<template>
  <div>
    <div class="d-flex align-center flex-wrap mb-3">
      <span class="text-subtitle-1 font-weight-bold mr-4">
        Subscribers ({{ rows.length }})
      </span>
      <v-btn v-if="rows.length" small outlined @click="revealed = !revealed">
        <v-icon left small>{{ revealed ? "mdi-eye-off-outline" : "mdi-eye-outline" }}</v-icon>
        {{ revealed ? "Hide identifiers" : "Show identifiers" }}
      </v-btn>
    </div>
    <p v-if="!rows.length" class="text-body-2 text-dim mb-0">
      No subscriber identities in this capture (NAS messages with an IMSI or
      5G-TMSI, or SBI UE-context URLs).
    </p>
    <v-data-table
      v-else
      :headers="headers"
      :items="rows"
      item-key="key"
      dense
      class="elevation-1"
    >
      <template v-slot:item.imsi="{ item }">
        <span class="font-mono">{{ show(item.imsi) || "—" }}</span>
      </template>
      <template v-slot:item.gutis="{ item }">
        <span class="font-mono">{{ item.gutis.map(show).join(", ") || "—" }}</span>
      </template>
      <template v-slot:item.pduSessions="{ item }">
        {{ item.pduSessions.join(", ") || "—" }}
      </template>
      <template v-slot:item.ueIps="{ item }">
        {{ item.ueIps.join(", ") || "—" }}
      </template>
    </v-data-table>
  </div>
</template>

<script>
// Subscriber identities found in the capture, one row per IMSI (or 5G-TMSI).
// Identifiers are masked until "Show identifiers": the page is often on a
// shared screen or in a demo.
import { groupUeSessions, maskIdentifier } from "@/utils/analysis";

export default {
  name: "UeSessionsTable",
  props: {
    records: { type: Array, default: () => [] },
  },
  data() {
    return {
      revealed: false,
      headers: [
        { text: "IMSI / SUPI", value: "imsi" },
        { text: "5G-TMSI", value: "gutis", sortable: false },
        { text: "PDU sessions", value: "pduSessions", sortable: false },
        { text: "UE IP", value: "ueIps", sortable: false },
        { text: "Messages", value: "messages" },
        { text: "First frame", value: "firstFrame" },
      ],
    };
  },
  computed: {
    rows() {
      return groupUeSessions(this.records);
    },
  },
  methods: {
    show(value) {
      return this.revealed ? value : maskIdentifier(value);
    },
  },
};
</script>
