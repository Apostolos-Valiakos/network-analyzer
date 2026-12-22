<template>
  <div class="snapshot-bar d-flex align-center flex-wrap">
    <a v-if="downloadLink" :href="downloadLink" :download="filename" class="mr-3">
      Download the snapshot
    </a>
    <v-btn
      :disabled="disabled"
      color="primary"
      depressed
      @click="$emit('generate')"
    >
      <v-icon left>mdi-content-save-outline</v-icon>
      {{ generating ? "Saving snapshot…" : "Save snapshot" }}
    </v-btn>
  </div>
</template>

<script>
// Saves the packets captured so far as a PCAP while the capture keeps running.
export default {
  name: "SnapshotBar",
  props: {
    disabled: { type: Boolean, default: false },
    generating: { type: Boolean, default: false },
    downloadLink: { type: String, default: null },
    filename: { type: String, default: null },
  },
};
</script>

<style scoped>
.snapshot-bar {
  gap: 8px;
}
</style>
