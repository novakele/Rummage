<script setup lang="ts">
import type { CheckInfo } from "backend";
import { computed } from "vue";

// Per-check detail panel: how it's checked, what it means, and a preview of the
// reported finding rendered as a Caido-style card.
const { check } = defineProps<{ check: CheckInfo }>();

const confidence = computed(() =>
  check.tier === "confirmed"
    ? "high"
    : check.tier === "candidate"
      ? "medium"
      : "low",
);
// Evidence is stored as markdown (backticks); drop them for the styled card.
const evidenceText = computed(() => check.sampleEvidence.replace(/`/g, ""));
</script>

<template>
  <div class="flex flex-col gap-3 border-t border-line-subtle px-3 py-3">
    <div>
      <h4 class="mb-1 text-caption font-bold uppercase text-fg-muted">
        How it's checked
      </h4>
      <p class="text-caption text-fg-secondary">{{ check.how }}</p>
    </div>
    <div>
      <h4 class="mb-1 text-caption font-bold uppercase text-fg-muted">
        What it means
      </h4>
      <p class="text-caption text-fg-secondary">{{ check.describe }}</p>
    </div>
    <div>
      <h4 class="mb-1 text-caption font-bold uppercase text-fg-muted">
        Reported finding
      </h4>
      <div class="rounded border border-line-subtle bg-surface-raised">
        <div
          class="flex items-center gap-2 border-b border-line-subtle px-2 py-1"
        >
          <span class="font-medium text-fg-default">{{
            check.findingTitle
          }}</span>
          <div class="flex-1"></div>
          <span
            class="rounded bg-surface-selected px-1 text-caption text-fg-muted"
            >{{ check.reporter }}</span
          >
        </div>
        <div class="flex flex-col gap-2 px-2 py-2">
          <p v-if="evidenceText !== ''" class="text-caption text-fg-secondary">
            {{ evidenceText }}
          </p>
          <div class="flex flex-wrap gap-1">
            <span
              v-for="w in check.cwe"
              :key="w"
              class="rounded bg-surface-selected px-1 text-caption text-fg-muted"
              >{{ w }}</span
            >
            <span
              v-if="check.owasp !== ''"
              class="rounded bg-surface-selected px-1 text-caption text-fg-muted"
              >{{ check.owasp }}</span
            >
            <span
              class="rounded bg-surface-selected px-1 text-caption text-fg-muted"
              >confidence: {{ confidence }}</span
            >
          </div>
          <div v-if="check.sampleSecret !== ''">
            <div class="text-caption font-bold text-fg-muted">
              Recovered signing key
            </div>
            <pre
              class="overflow-x-auto rounded bg-surface-subtle p-1 font-mono text-caption"
              >{{ check.sampleSecret }}</pre>
          </div>
          <div v-if="check.sampleForged !== ''">
            <div class="text-caption font-bold text-fg-muted">
              Forged token — ready to paste
            </div>
            <pre
              class="overflow-x-auto rounded bg-surface-subtle p-1 font-mono text-caption"
              >{{ check.sampleForged }}</pre>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
