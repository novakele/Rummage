<script setup lang="ts">
import type { CheckInfo } from "backend";
import { computed, onMounted, ref } from "vue";

import { useSDK } from "@/plugins/sdk";

const sdk = useSDK();

type Tier = "confirmed" | "candidate" | "info";
const TIERS: { id: Tier; label: string; blurb: string }[] = [
  {
    id: "confirmed",
    label: "Confirmed",
    blurb: "Deterministic, low false-positive. On by default.",
  },
  {
    id: "candidate",
    label: "Candidate",
    blurb: "Heuristics — higher false-positive. Default off.",
  },
  {
    id: "info",
    label: "Info / hygiene",
    blurb: "Informational or noisy. Default off.",
  },
];

const checks = ref<CheckInfo[]>([]);
const enabled = ref<Set<string>>(new Set());
const query = ref("");
const loaded = ref(false);

interface Stored {
  enabled?: string[];
}

const filtered = computed(() => {
  const q = query.value.trim().toLowerCase();
  if (q === "") return checks.value;
  return checks.value.filter(
    (c) =>
      c.title.toLowerCase().includes(q) ||
      c.id.includes(q) ||
      c.cwe.some((w) => w.toLowerCase().includes(q)) ||
      c.owasp.toLowerCase().includes(q),
  );
});

const byTier = (tier: Tier): CheckInfo[] =>
  filtered.value.filter((c) => c.tier === tier);

const enabledCount = computed(() => enabled.value.size);

function persist(): void {
  const ids = [...enabled.value];
  void sdk.storage.set({ enabled: ids } satisfies Stored);
  void sdk.backend.setEnabled(ids);
}

function toggle(id: string): void {
  if (enabled.value.has(id)) enabled.value.delete(id);
  else enabled.value.add(id);
  enabled.value = new Set(enabled.value);
  persist();
}

function setTier(tier: Tier, on: boolean): void {
  for (const c of checks.value)
    if (c.tier === tier) {
      if (on) enabled.value.add(c.id);
      else enabled.value.delete(c.id);
    }
  enabled.value = new Set(enabled.value);
  persist();
}

function tierState(tier: Tier): "all" | "none" | "some" {
  const ids = checks.value.filter((c) => c.tier === tier);
  if (ids.length === 0) return "none";
  const on = ids.filter((c) => enabled.value.has(c.id)).length;
  return on === 0 ? "none" : on === ids.length ? "all" : "some";
}

onMounted(async () => {
  checks.value = await sdk.backend.listChecks();
  const stored = sdk.storage.get() as Stored | undefined;
  if (stored?.enabled) {
    enabled.value = new Set(stored.enabled);
  } else {
    // First run: Confirmed tier on, the rest off.
    enabled.value = new Set(
      checks.value.filter((c) => c.tier === "confirmed").map((c) => c.id),
    );
    persist();
  }
  // Push to backend on every load so the engine matches the UI.
  void sdk.backend.setEnabled([...enabled.value]);
  loaded.value = true;
});
</script>

<template>
  <div class="flex h-full flex-col gap-3 p-4 text-fg-default">
    <header class="flex items-baseline gap-3">
      <h1 class="text-title font-bold">Rummage</h1>
      <span class="text-caption text-fg-muted">
        Passive security scanner — findings land in Caido's Findings panel.
        Offline; sends nothing.
      </span>
      <div class="flex-1"></div>
      <span class="text-caption text-fg-muted">
        {{ enabledCount }} / {{ checks.length }} checks enabled
      </span>
    </header>

    <input
      v-model="query"
      type="search"
      placeholder="Filter checks by name, id, CWE or OWASP…"
      class="w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption"
      aria-label="Filter checks"
    />

    <div class="flex-1 overflow-auto">
      <section v-for="tier in TIERS" :key="tier.id" class="mb-5">
        <div class="mb-2 flex items-center gap-2">
          <h2 class="text-caption font-bold uppercase text-fg-muted">
            {{ tier.label }}
          </h2>
          <span class="text-caption text-fg-subtle">{{ tier.blurb }}</span>
          <div class="flex-1"></div>
          <button
            type="button"
            class="rounded border border-line-subtle px-2 py-0.5 text-caption text-fg-secondary hover:bg-surface-hover"
            @click="setTier(tier.id, tierState(tier.id) !== 'all')"
          >
            {{ tierState(tier.id) === "all" ? "Disable all" : "Enable all" }}
          </button>
        </div>

        <ul class="flex flex-col gap-1">
          <li
            v-for="c in byTier(tier.id)"
            :key="c.id"
            class="flex items-center gap-2 rounded border border-line-subtle bg-surface-subtle px-2 py-1"
          >
            <input
              :id="`chk-${c.id}`"
              type="checkbox"
              :checked="enabled.has(c.id)"
              @change="toggle(c.id)"
            />
            <label :for="`chk-${c.id}`" class="flex-1 cursor-pointer">
              <span class="text-fg-default">{{ c.title }}</span>
              <span class="ml-2 text-caption text-fg-subtle">{{ c.id }}</span>
            </label>
            <span
              v-for="w in c.cwe"
              :key="w"
              class="rounded bg-surface-selected px-1 text-caption text-fg-muted"
              >{{ w }}</span
            >
            <span v-if="c.owasp !== ''" class="text-caption text-fg-muted">{{
              c.owasp.split(" ")[0]
            }}</span>
          </li>
          <li
            v-if="byTier(tier.id).length === 0 && loaded"
            class="text-caption text-fg-subtle"
          >
            No checks in this tier match the filter.
          </li>
        </ul>
      </section>
    </div>
  </div>
</template>
