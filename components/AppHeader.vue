<template>
  <div>
    <!-- Mobile drawer -->
    <v-navigation-drawer
      v-model="drawer"
      app
      temporary
      color="#0f172a"
      dark
      width="260"
    >
      <div class="pa-4 d-flex align-center">
        <v-img
          src="/6g_logo.png"
          alt=""
          contain
          max-width="32"
          class="mr-2"
        />
        <span class="text-subtitle-1 font-weight-bold white--text" :title="fullName">PENM</span>
      </div>
      <v-divider style="border-color: rgba(255, 255, 255, 0.1)" />

      <v-list nav dense class="mt-2">
        <v-list-item
          v-for="item in visibleNavItems"
          :key="item.to"
          :to="item.to"
          exact
          active-class="drawer-active"
          class="mb-1 rounded-lg"
        >
          <v-list-item-icon>
            <v-icon
              small
              :color="isActive(item.to) ? '#38bdf8' : 'rgba(255,255,255,0.6)'"
            >
              {{ item.icon }}
            </v-icon>
          </v-list-item-icon>
          <v-list-item-content>
            <v-list-item-title
              :class="isActive(item.to) ? 'white--text font-weight-bold' : 'grey--text text--lighten-1'"
              style="font-size: 0.875rem"
            >
              {{ item.label }}
            </v-list-item-title>
          </v-list-item-content>
        </v-list-item>

        <v-subheader class="mt-2">Help</v-subheader>
        <v-list-item
          v-for="item in helpItems"
          :key="item.label"
          v-bind="linkProps(item)"
          active-class="drawer-active"
          class="mb-1 rounded-lg"
        >
          <v-list-item-icon>
            <v-icon small color="rgba(255,255,255,0.6)">{{ item.icon }}</v-icon>
          </v-list-item-icon>
          <v-list-item-content>
            <v-list-item-title class="grey--text text--lighten-1" style="font-size: 0.875rem">
              {{ item.label }}
            </v-list-item-title>
          </v-list-item-content>
        </v-list-item>
      </v-list>

      <template v-slot:append>
        <v-divider style="border-color: rgba(255, 255, 255, 0.1)" />
        <div class="pa-4 d-flex align-center justify-space-between">
          <div class="d-flex align-center">
            <v-icon small color="rgba(255,255,255,0.5)" class="mr-2"
              >mdi-account-circle</v-icon
            >
            <span class="text-caption grey--text text--lighten-1">{{
              username
            }}</span>
            <v-chip v-if="isAdmin" x-small color="amber darken-2" class="ml-2"
              >admin</v-chip
            >
          </div>
          <div class="d-flex align-center">
            <v-btn icon x-small :aria-label="themeLabel" :title="themeLabel" @click="toggleTheme" class="mr-1">
              <v-icon small color="rgba(255,255,255,0.5)">{{
                isDark ? "mdi-weather-sunny" : "mdi-weather-night"
              }}</v-icon>
            </v-btn>
            <v-btn icon x-small aria-label="Log out" title="Log out" @click="logout">
              <v-icon small color="rgba(255,255,255,0.5)">mdi-logout</v-icon>
            </v-btn>
          </div>
        </div>
      </template>
    </v-navigation-drawer>

    <!-- Main app bar -->
    <v-app-bar
      app
      dark
      elevation="0"
      height="60"
      style="
        background: #0f172a;
        border-bottom: 1px solid rgba(255, 255, 255, 0.07);
      "
    >
      <!-- Mobile hamburger -->
      <v-btn
        icon
        dark
        class="d-flex d-md-none mr-1"
        aria-label="Open the menu"
        @click="drawer = !drawer"
      >
        <v-icon>mdi-menu</v-icon>
      </v-btn>

      <!-- Product name; the full name on hover and in About -->
      <router-link
        to="/"
        class="d-flex align-center text-decoration-none mr-4"
        :title="fullName"
      >
        <v-img
          src="/6g_logo.png"
          alt=""
          contain
          max-width="32"
          class="mr-2"
        />
        <span class="text-subtitle-1 font-weight-bold white--text">PENM</span>
      </router-link>

      <!-- Desktop nav: the working pages, in the order people use them -->
      <nav class="d-none d-md-flex align-center" style="gap: 2px" aria-label="Pages">
        <v-btn
          v-for="item in mainItems"
          :key="item.to"
          text
          dark
          small
          :to="item.to"
          exact
          class="nav-btn"
          :class="{ 'nav-btn--active': isActive(item.to) }"
        >
          <v-icon left x-small>{{ item.icon }}</v-icon>
          {{ item.label }}
        </v-btn>
      </nav>

      <v-spacer />

      <div class="d-none d-md-flex align-center mr-2" style="gap: 2px">
        <v-menu offset-y left>
          <template v-slot:activator="{ on, attrs }">
            <v-btn text dark small class="nav-btn" v-bind="attrs" v-on="on">
              <v-icon left x-small>mdi-help-circle-outline</v-icon>
              Help
              <v-icon right x-small>mdi-menu-down</v-icon>
            </v-btn>
          </template>
          <v-list dense>
            <v-list-item v-for="item in helpItems" :key="item.label" v-bind="linkProps(item)">
              <v-list-item-icon class="mr-3">
                <v-icon small>{{ item.icon }}</v-icon>
              </v-list-item-icon>
              <v-list-item-title>{{ item.label }}</v-list-item-title>
            </v-list-item>
          </v-list>
        </v-menu>
        <v-btn
          v-if="isAdmin"
          text
          dark
          small
          to="/admin/users"
          class="nav-btn"
          :class="{ 'nav-btn--active': isActive('/admin/users') }"
        >
          <v-icon left x-small>mdi-shield-account-outline</v-icon>
          Users
        </v-btn>
      </div>

      <!-- User section -->
      <div class="d-flex align-center" style="gap: 8px">
        <div class="d-none d-sm-flex align-center">
          <v-icon small color="rgba(255,255,255,0.45)" class="mr-1"
            >mdi-account-circle-outline</v-icon
          >
          <span
            class="text-caption font-weight-medium"
            style="color: rgba(255, 255, 255, 0.7)"
          >
            {{ username }}
          </span>
          <v-chip
            v-if="isAdmin"
            x-small
            color="amber darken-1"
            class="ml-2"
            style="font-weight: 700"
          >
            admin
          </v-chip>
        </div>

        <!-- Theme toggle -->
        <v-btn
          icon
          small
          dark
          :aria-label="themeLabel"
          :title="themeLabel"
          style="margin-right: 4px"
          @click="toggleTheme"
        >
          <v-icon small>{{
            isDark ? "mdi-weather-sunny" : "mdi-weather-night"
          }}</v-icon>
        </v-btn>

        <v-btn
          small
          outlined
          dark
          style="border-color: rgba(255, 255, 255, 0.2); font-size: 0.75rem"
          @click="logout"
        >
          <v-icon left x-small>mdi-logout</v-icon>
          Log out
        </v-btn>
      </div>
    </v-app-bar>
  </div>
</template>

<script>
const FULL_NAME = "Privacy Enhanced Network Profiler";

export default {
  data() {
    return {
      drawer: false,
      fullName: FULL_NAME,
      mainItems: [
        { to: "/", icon: "mdi-view-dashboard-outline", label: "Overview" },
        { to: "/analyze", icon: "mdi-file-upload-outline", label: "Analyze" },
        { to: "/history", icon: "mdi-history", label: "History" },
        { to: "/realTime", icon: "mdi-access-point", label: "Live capture" },
        { to: "/continuous_monitoring", icon: "mdi-monitor-dashboard", label: "Monitoring" },
      ],
      helpItems: [
        { to: "/about", icon: "mdi-information-outline", label: "About" },
        { to: "/contact", icon: "mdi-email-outline", label: "Contact" },
        { href: this.$api.url("/apidocs"), icon: "mdi-book-open-variant", label: "API docs" },
      ],
    };
  },

  mounted() {
    const saved = localStorage.getItem("theme");
    if (saved !== null) {
      this.$vuetify.theme.dark = saved === "dark";
    }
  },

  computed: {
    username() {
      return this.$store.state.auth.username;
    },
    isAdmin() {
      return this.$store.state.auth.isAdmin;
    },
    // The working pages, plus Users for admins (the drawer lists these).
    visibleNavItems() {
      const items = [...this.mainItems];
      if (this.isAdmin) {
        items.push({ to: "/admin/users", icon: "mdi-shield-account-outline", label: "Users", adminOnly: true });
      }
      return items;
    },
    isDark() {
      return this.$vuetify.theme.dark;
    },
    themeLabel() {
      return this.isDark ? "Switch to light mode" : "Switch to dark mode";
    },
  },

  methods: {
    isActive(path) {
      if (path === "/") return this.$route.path === "/";
      return this.$route.path.startsWith(path);
    },
    linkProps(item) {
      return item.href
        ? { href: item.href, target: "_blank", rel: "noopener noreferrer" }
        : { to: item.to, exact: true };
    },
    toggleTheme() {
      this.$vuetify.theme.dark = !this.$vuetify.theme.dark;
      localStorage.setItem(
        "theme",
        this.$vuetify.theme.dark ? "dark" : "light"
      );
    },
    logout() {
      this.$store.commit("auth/CLEAR");
      localStorage.removeItem("auth_token");
      localStorage.removeItem("auth_is_admin");
      localStorage.removeItem("auth_username");
      this.$router.push("/login");
    },
  },
};
</script>

<style scoped>
.nav-btn {
  text-transform: none;
  letter-spacing: 0.3px;
  font-weight: 500;
  font-size: 0.8125rem;
  color: rgba(255, 255, 255, 0.7) !important;
  border-radius: 6px;
  transition: color 0.15s, background 0.15s;
}

.nav-btn:hover {
  color: rgba(255, 255, 255, 0.95) !important;
  background: rgba(255, 255, 255, 0.07) !important;
}

.nav-btn--active {
  color: #38bdf8 !important;
  background: rgba(56, 189, 248, 0.1) !important;
}

.nav-btn--active .v-icon {
  color: #38bdf8 !important;
}

/* Drawer active state */
.drawer-active {
  background: rgba(56, 189, 248, 0.12) !important;
}
</style>
