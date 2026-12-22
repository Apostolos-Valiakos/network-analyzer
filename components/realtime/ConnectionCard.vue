<template>
  <v-card class="connection-card mb-6" elevation="0">
    <v-card-text class="pa-4">
      <div class="d-flex align-center flex-wrap" style="gap: 12px">
        <span
          class="connection-dot"
          :class="connected ? 'is-connected' : 'is-disconnected'"
          aria-hidden="true"
        ></span>
        <span class="text-body-1 font-weight-medium">
          {{ connected ? "Connected to the sensor's live feed" : "Not connected to the sensor's live feed" }}
        </span>
        <v-spacer></v-spacer>
        <v-btn
          text
          small
          color="primary"
          :aria-expanded="String(showSettings)"
          @click="showSettings = !showSettings"
        >
          Connection settings
          <v-icon right small>{{ showSettings ? "mdi-chevron-up" : "mdi-chevron-down" }}</v-icon>
        </v-btn>
        <v-btn :disabled="connected" color="primary" depressed small @click="$emit('connect')">
          Connect
        </v-btn>
      </div>
      <v-expand-transition>
        <div v-show="showSettings">
          <v-text-field
            :value="url"
            label="Live feed address (WebSocket)"
            :disabled="connected"
            dense
            outlined
            class="mt-4"
            prepend-inner-icon="mdi-web"
            hint="Set when the app was built; change it only if the sensor moved."
            persistent-hint
            @input="$emit('update:url', $event)"
          ></v-text-field>
        </div>
      </v-expand-transition>
    </v-card-text>
  </v-card>
</template>

<script>
// The sensor's packet stream (publisher.py): connection state, and the
// address folded under "Connection settings".
export default {
  name: "ConnectionCard",
  props: {
    connected: { type: Boolean, default: false },
    url: { type: String, default: "" },
  },
  data() {
    return { showSettings: false };
  },
};
</script>

<style scoped>
.connection-card {
  border: 1px solid var(--border) !important;
  background-color: var(--surface) !important;
  border-radius: 12px !important;
}
.connection-dot {
  width: 10px;
  height: 10px;
  border-radius: 50%;
  flex: none;
}
.is-connected {
  background: #34d399;
}
.is-disconnected {
  background: #94a3b8;
}
</style>
