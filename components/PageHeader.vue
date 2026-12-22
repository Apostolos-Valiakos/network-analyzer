<template>
  <header class="page-header d-flex align-start flex-wrap mb-6">
    <div class="page-header__text">
      <nav v-if="crumbs.length" class="page-header__crumbs text-caption mb-1" aria-label="Breadcrumb">
        <template v-for="(crumb, i) in crumbs">
          <router-link v-if="crumb.to" :key="'c' + i" :to="crumb.to" class="primary--text">{{ crumb.text }}</router-link>
          <span v-else :key="'c' + i">{{ crumb.text }}</span>
          <span v-if="i < crumbs.length - 1" :key="'s' + i" class="mx-1" aria-hidden="true">/</span>
        </template>
      </nav>
      <h1 class="text-h5 font-weight-bold mb-0">{{ title }}</h1>
      <p v-if="description" class="text-body-2 mb-0 text-dim">{{ description }}</p>
    </div>
    <v-spacer></v-spacer>
    <div v-if="$slots.actions" class="page-header__actions d-flex align-center flex-wrap">
      <slot name="actions"></slot>
    </div>
  </header>
</template>

<script>
// The same top on every page: title, one sentence on what the page is for,
// page actions on the right, and an optional breadcrumb.
export default {
  name: "PageHeader",
  props: {
    title: { type: String, required: true },
    description: { type: String, default: "" },
    // [{ text, to? }]
    crumbs: { type: Array, default: () => [] },
  },
};
</script>

<style scoped>
.page-header {
  gap: 12px;
}
.page-header__text {
  min-width: 0;
  max-width: 72ch;
}
.page-header__actions {
  gap: 8px;
}
.page-header__crumbs {
  color: var(--text-muted);
}
</style>
