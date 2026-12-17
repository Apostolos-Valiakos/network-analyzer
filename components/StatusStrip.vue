<template>
  <div class="status-strip" role="region" aria-label="Live status">
    <component
      :is="linked ? 'button' : 'div'"
      v-for="tile in tiles"
      :key="tile.key"
      :type="linked ? 'button' : undefined"
      class="status-tile"
      :class="['tone-' + tile.tone, { linked }]"
      :aria-label="linked ? tile.title + ': ' + tile.detail + '. Go to the panel.' : undefined"
      @click="linked && $emit('select', tile.key)"
    >
      <span class="status-dot" :class="tone(tile.tone) + '--bg'" aria-hidden="true"></span>
      <span class="status-text">
        <span class="status-title">{{ tile.title }}</span>
        <span class="status-detail">{{ tile.detail }}</span>
      </span>
    </component>
  </div>
</template>

<script>
// Sensor capture, latest roles and jamming at a glance (Overview, Monitoring).
// Fetches the roles and the jamming state itself; the capture status comes
// from the `captureStatus` prop when the page already polls it (Monitoring's
// CapturePanel), otherwise it is fetched here too.
import { TONE_COLORS, captureTile, jammingTile, rolesTile } from "@/utils/status";

const POLL_MS = 30000;

export default {
  name: "StatusStrip",
  props: {
    // undefined = fetch it here; null = not known yet
    captureStatus: { type: Object, default: undefined },
    captureError: { type: String, default: "" },
    // Tiles are buttons that emit "select" with "capture", "roles" or "jamming".
    linked: { type: Boolean, default: false },
  },
  data() {
    return {
      now: Date.now() / 1000,
      ownCapture: null,
      ownCaptureError: "",
      roles: null,
      rolesError: "",
      jamming: null,
      jammingError: "",
    };
  },
  computed: {
    fetchesCapture() {
      return this.captureStatus === undefined;
    },
    tiles() {
      const capture = this.fetchesCapture
        ? captureTile(this.ownCapture, this.now, this.ownCaptureError)
        : captureTile(this.captureStatus, this.now, this.captureError);
      return [
        { key: "capture", ...capture },
        { key: "roles", ...rolesTile(this.roles, this.now, this.rolesError) },
        { key: "jamming", ...jammingTile(this.jamming, this.jammingError) },
      ];
    },
  },
  mounted() {
    this.refresh();
  },
  beforeDestroy() {
    this.destroyed = true;
    clearTimeout(this.timer);
  },
  methods: {
    tone(t) {
      return TONE_COLORS[t] || "grey";
    },
    async load(path, fallback, okKey, errorKey) {
      try {
        this[okKey] = await this.$api.json(path, {}, fallback);
        this[errorKey] = "";
      } catch (err) {
        this[errorKey] = err.message;
      }
    },
    async refresh() {
      clearTimeout(this.timer);
      const loads = [
        this.load("/v1/network/roles/latest?format=json", "Could not load the latest roles", "roles", "rolesError"),
        this.load("/v1/alerts/state", "Could not load the jamming state", "jamming", "jammingError"),
      ];
      if (this.fetchesCapture) {
        loads.push(
          this.load("/v1/captures/status", "Could not reach the sensor", "ownCapture", "ownCaptureError")
        );
      }
      await Promise.all(loads);
      this.now = Date.now() / 1000;
      if (!this.destroyed) this.timer = setTimeout(this.refresh, POLL_MS);
    },
  },
};
</script>

<style scoped>
.status-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 12px;
}
.status-tile {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px solid var(--border);
  background: var(--surface);
  text-align: left;
  color: inherit;
  font: inherit;
  width: 100%;
}
.status-tile.linked {
  cursor: pointer;
}
.status-tile.linked:hover {
  border-color: var(--highlight-border);
}
.status-tile:focus-visible {
  outline: 2px solid var(--v-primary-base, #38bdf8);
  outline-offset: 2px;
}
.status-tile.tone-alert {
  border-color: rgba(248, 113, 113, 0.6);
}
.status-dot {
  width: 10px;
  height: 10px;
  border-radius: 50%;
  margin-top: 5px;
  flex: none;
}
.status-text {
  display: flex;
  flex-direction: column;
  min-width: 0;
}
.status-title {
  font-weight: 700;
  font-size: 0.95rem;
}
.status-detail {
  font-size: 0.8rem;
  color: var(--text-muted);
}
.success--bg {
  background: var(--v-success-base, #34d399);
}
.error--bg {
  background: var(--v-error-base, #f87171);
}
.warning--bg {
  background: var(--v-warning-base, #fbbf24);
}
.grey--bg {
  background: #94a3b8;
}
</style>
