<script setup lang="ts">
import type { ActiveProbeInfo, CheckInfo } from "backend";
import { CATEGORY_ORDER, SUBCATEGORY_ORDER } from "shared";
import { computed, onMounted, ref } from "vue";

import CheckDetail from "@/components/CheckDetail.vue";
import Switch from "@/components/Switch.vue";
import { useSDK } from "@/plugins/sdk";

const sdk = useSDK();

const expandedId = ref<string | undefined>(undefined);
function toggleExpand(id: string): void {
  expandedId.value = expandedId.value === id ? undefined : id;
}

// Off/On like BetterScreenshot's Switch; the per-category bulk toggle. String
// ids so a "mixed" category can bind "" and leave neither segment lit.
const TOGGLE_ALL = [
  { id: "off", label: "Off" },
  { id: "on", label: "On" },
] as const;
/** "on" all enabled, "off" none, "" mixed (neither segment active). */
const toggleState = (cat: string): string => {
  const s = categoryState(cat);
  return s === "all" ? "on" : s === "none" ? "off" : "";
};

type Tier = "confirmed" | "candidate" | "info";

// Small, non-dismissive badge per check. Confirmed is on by default and needs
// none; the others are default-off and say why — none of them is "hygiene".
const TIER_BADGE: Record<Tier, string> = {
  confirmed: "",
  candidate: "heuristic",
  info: "informational",
};

const checks = ref<CheckInfo[]>([]);
const enabled = ref<Set<string>>(new Set());
const query = ref("");
const loaded = ref(false);
const collapsed = ref<Set<string>>(new Set());

const activeProbes = ref<ActiveProbeInfo[]>([]);
const activeMaster = ref(false);
const activeIds = ref<Set<string>>(new Set());
const payloadConsent = ref(false);

const safeProbes = computed(() =>
  activeProbes.value.filter((p) => !p.intrusive),
);
const intrusiveProbes = computed(() =>
  activeProbes.value.filter((p) => p.intrusive),
);

const scanning = ref(false);
const scanResult = ref("");

// History rescan is scoped by the dropdown, defaulting to Caido's current
// scope (empty = the project's default scope, same as no selection).
const scopes = ref<{ id: string; name: string }[]>([]);
const scopeId = ref("");

interface Stored {
  enabled?: string[];
  activeMaster?: boolean;
  activeIds?: string[];
  payloadConsent?: boolean;
  collapsed?: string[];
}

function writeStorage(): void {
  void sdk.storage.set({
    enabled: [...enabled.value],
    activeMaster: activeMaster.value,
    activeIds: [...activeIds.value],
    payloadConsent: payloadConsent.value,
    collapsed: [...collapsed.value],
  } satisfies Stored);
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

const byCategory = (cat: string): CheckInfo[] =>
  filtered.value.filter((c) => c.category === cat);

// Subcategories within a category. "" means render the category's checks flat
// (used only if a category has no subcategory; every family maps today).
function subcatsOf(cat: string): string[] {
  const present = new Set(
    byCategory(cat)
      .map((c) => c.subcategory)
      .filter((s) => s !== ""),
  );
  if (present.size === 0) return [""];
  const ordered = SUBCATEGORY_ORDER.filter((s) => present.has(s));
  for (const s of present) if (!ordered.includes(s)) ordered.push(s);
  return ordered;
}

const bySubcat = (cat: string, sub: string): CheckInfo[] =>
  sub === ""
    ? byCategory(cat)
    : byCategory(cat).filter((c) => c.subcategory === sub);

const subKey = (cat: string, sub: string): string => `${cat} :: ${sub}`;

const subOn = (cat: string, sub: string): number =>
  checks.value.filter(
    (c) =>
      c.category === cat && c.subcategory === sub && enabled.value.has(c.id),
  ).length;
const subTotal = (cat: string, sub: string): number =>
  checks.value.filter((c) => c.category === cat && c.subcategory === sub)
    .length;

const categories = computed(() => {
  const present = new Set(checks.value.map((c) => c.category));
  const ordered = CATEGORY_ORDER.filter((c) => present.has(c));
  for (const c of present) if (!ordered.includes(c)) ordered.push(c);
  return ordered;
});

const visibleCategories = computed(() =>
  categories.value.filter((c) => byCategory(c).length > 0),
);

const enabledCount = computed(() => enabled.value.size);

function persist(): void {
  writeStorage();
  void sdk.backend.setEnabled([...enabled.value]);
}

function persistActive(): void {
  writeStorage();
  void sdk.backend.setActiveEnabled(
    activeMaster.value,
    [...activeIds.value],
    payloadConsent.value,
  );
}

function setPayloadConsent(on: boolean): void {
  payloadConsent.value = on;
  persistActive();
}

function toggleActive(id: string): void {
  if (activeIds.value.has(id)) activeIds.value.delete(id);
  else activeIds.value.add(id);
  activeIds.value = new Set(activeIds.value);
  persistActive();
}

function setActiveMaster(on: boolean): void {
  activeMaster.value = on;
  persistActive();
}

async function rescan(): Promise<void> {
  if (scanning.value) return;
  // Re-read scopes at click time: the dropdown is built at mount, so a scope
  // added/renamed/deleted in Caido since then would be stale. Drop a now-dead
  // selection back to the default ("") rather than scan an unknown scope id.
  scopes.value = sdk.scopes.getScopes();
  if (scopeId.value !== "" && !scopes.value.some((s) => s.id === scopeId.value))
    scopeId.value = sdk.scopes.getCurrentScope()?.id ?? "";
  scanning.value = true;
  scanResult.value = "";
  try {
    const r = await sdk.backend.scanHistory(scopeId.value);
    scanResult.value = `Scanned ${r.scanned} request(s) from history — ${r.created} new finding(s).`;
  } catch {
    scanResult.value = "History scan failed — see the backend logs.";
  } finally {
    scanning.value = false;
  }
}

function toggle(id: string): void {
  if (enabled.value.has(id)) enabled.value.delete(id);
  else enabled.value.add(id);
  enabled.value = new Set(enabled.value);
  persist();
}

function toggleCollapse(cat: string): void {
  if (collapsed.value.has(cat)) collapsed.value.delete(cat);
  else collapsed.value.add(cat);
  collapsed.value = new Set(collapsed.value);
  writeStorage();
}

// A section is only honoured as collapsed when not filtering — while a query is
// active everything expands so matches are visible, but the stored collapse
// state (and chevrons) is preserved for when the query clears.
const isCollapsed = (key: string): boolean =>
  query.value.trim() === "" && collapsed.value.has(key);

function setCategory(cat: string, on: boolean): void {
  for (const c of checks.value)
    if (c.category === cat) {
      if (on) enabled.value.add(c.id);
      else enabled.value.delete(c.id);
    }
  enabled.value = new Set(enabled.value);
  persist();
}

function setSubcategory(cat: string, sub: string, on: boolean): void {
  for (const c of checks.value)
    if (c.category === cat && c.subcategory === sub) {
      if (on) enabled.value.add(c.id);
      else enabled.value.delete(c.id);
    }
  enabled.value = new Set(enabled.value);
  persist();
}

const subToggleState = (cat: string, sub: string): string => {
  const total = subTotal(cat, sub);
  if (total === 0) return "";
  const on = subOn(cat, sub);
  return on === total ? "on" : on === 0 ? "off" : "";
};

// Quick presets: Confirmed-only is the first-run default; All turns everything on.
function setPreset(kind: "confirmed" | "all"): void {
  enabled.value = new Set(
    kind === "all"
      ? checks.value.map((c) => c.id)
      : checks.value.filter((c) => c.tier === "confirmed").map((c) => c.id),
  );
  persist();
}

const catOn = (cat: string): number =>
  checks.value.filter((c) => c.category === cat && enabled.value.has(c.id))
    .length;
const catTotal = (cat: string): number =>
  checks.value.filter((c) => c.category === cat).length;

function categoryState(cat: string): "all" | "none" | "some" {
  const total = catTotal(cat);
  if (total === 0) return "none";
  const on = catOn(cat);
  return on === 0 ? "none" : on === total ? "all" : "some";
}

onMounted(async () => {
  scopes.value = sdk.scopes.getScopes();
  scopeId.value = sdk.scopes.getCurrentScope()?.id ?? "";
  checks.value = await sdk.backend.listChecks();
  // Start tidy: Passive open, Active collapsed, and every category and
  // subcategory below them collapsed.
  const start = new Set<string>(["Active"]);
  for (const c of checks.value) {
    start.add(c.category);
    if (c.subcategory !== "") start.add(subKey(c.category, c.subcategory));
  }
  const stored = sdk.storage.get() as Stored | undefined;
  collapsed.value = stored?.collapsed ? new Set(stored.collapsed) : start;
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

  activeProbes.value = await sdk.backend.listActiveProbes();
  activeMaster.value = stored?.activeMaster ?? false;
  payloadConsent.value = stored?.payloadConsent ?? false;
  activeIds.value = new Set(
    stored?.activeIds ?? activeProbes.value.map((p) => p.id),
  );
  void sdk.backend.setActiveEnabled(
    activeMaster.value,
    [...activeIds.value],
    payloadConsent.value,
  );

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
      <span
        v-if="scanResult"
        data-testid="scan-result"
        class="text-caption text-fg-muted"
        >{{ scanResult }}</span
      >
      <select
        v-if="scopes.length"
        v-model="scopeId"
        class="rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption hover:bg-surface-raised"
        data-testid="rescan-scope"
        aria-label="Rescan scope"
        title="Scope the history rescan matches against."
      >
        <option :value="''">All in-scope (default)</option>
        <option v-for="s in scopes" :key="s.id" :value="s.id">
          {{ s.name }}
        </option>
      </select>
      <button
        type="button"
        class="rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption hover:bg-surface-raised disabled:opacity-50"
        :disabled="scanning"
        data-testid="rescan"
        title="Replay this project's already-captured traffic through the enabled passive checks (read-only; sends nothing)."
        @click="rescan"
      >
        {{ scanning ? "Scanning…" : "Rescan history" }}
      </button>
      <button
        type="button"
        class="rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption hover:bg-surface-raised"
        data-testid="preset-confirmed"
        title="Enable only the Confirmed-tier checks (the default set)."
        @click="setPreset('confirmed')"
      >
        Confirmed only
      </button>
      <button
        type="button"
        class="rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption hover:bg-surface-raised"
        data-testid="preset-all"
        title="Enable every check, including Candidate and Info tiers."
        @click="setPreset('all')"
      >
        All
      </button>
      <span class="text-caption text-fg-muted">
        {{ enabledCount }} / {{ checks.length }} checks enabled
      </span>
    </header>

    <input
      v-model="query"
      type="search"
      placeholder="Filter passive checks by name, id, CWE or OWASP…"
      class="w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption"
      aria-label="Filter passive checks"
      data-testid="filter"
    />

    <div class="flex-1 overflow-auto">
      <button
        type="button"
        class="mb-3 flex w-full items-center gap-2 border-b border-line-subtle pb-1 hover:opacity-80"
        :aria-expanded="!collapsed.has('Passive')"
        @click="toggleCollapse('Passive')"
      >
        <span
          class="text-fg-muted transition-transform"
          :class="collapsed.has('Passive') ? '-rotate-90' : ''"
          aria-hidden="true"
          >▾</span
        >
        <h2 class="text-heading font-bold text-fg-default">Passive</h2>
        <span class="text-caption text-fg-subtle">sends nothing</span>
        <div class="flex-1"></div>
        <span class="text-caption text-fg-muted"
          >{{ enabledCount }}/{{ checks.length }} on</span
        >
      </button>

      <div v-show="!isCollapsed('Passive')">
        <section v-for="cat in visibleCategories" :key="cat" class="mb-5">
          <div class="mb-2 flex items-center gap-2">
            <button
              type="button"
              class="flex items-center gap-2 hover:opacity-80"
              :aria-expanded="!collapsed.has(cat)"
              @click="toggleCollapse(cat)"
            >
              <span
                class="text-caption text-fg-muted transition-transform"
                :class="collapsed.has(cat) ? '-rotate-90' : ''"
                aria-hidden="true"
                >▾</span
              >
              <h2 class="text-caption font-bold uppercase text-fg-muted">
                {{ cat }}
              </h2>
              <span class="text-caption text-fg-subtle"
                >{{ catOn(cat) }}/{{ catTotal(cat) }} on</span
              >
            </button>
            <div class="flex-1"></div>
            <Switch
              :options="TOGGLE_ALL"
              :model-value="toggleState(cat)"
              :label="`Toggle all ${cat} checks`"
              :testid="`cat-toggle-${cat}`"
              @update:model-value="setCategory(cat, $event === 'on')"
            />
          </div>

          <div v-show="!isCollapsed(cat)">
            <template v-for="sub in subcatsOf(cat)" :key="sub">
              <div v-if="sub" class="mb-1 ml-5 flex items-center gap-2">
                <button
                  type="button"
                  class="flex items-center gap-2 hover:opacity-80"
                  :aria-expanded="!collapsed.has(subKey(cat, sub))"
                  @click="toggleCollapse(subKey(cat, sub))"
                >
                  <span
                    class="text-caption text-fg-subtle transition-transform"
                    :class="collapsed.has(subKey(cat, sub)) ? '-rotate-90' : ''"
                    aria-hidden="true"
                    >▾</span
                  >
                  <span class="text-caption font-medium text-fg-secondary">{{
                    sub
                  }}</span>
                  <span class="text-caption text-fg-subtle"
                    >{{ subOn(cat, sub) }}/{{ subTotal(cat, sub) }} on</span
                  >
                </button>
                <div class="flex-1"></div>
                <Switch
                  :options="TOGGLE_ALL"
                  :model-value="subToggleState(cat, sub)"
                  :label="`Toggle all ${sub} checks`"
                  :testid="`sub-toggle-${cat}-${sub}`"
                  @update:model-value="
                    setSubcategory(cat, sub, $event === 'on')
                  "
                />
              </div>
              <ul
                v-show="sub === '' || !isCollapsed(subKey(cat, sub))"
                class="mb-2 flex flex-col gap-1"
                :class="{ 'ml-5': sub }"
              >
                <li
                  v-for="c in bySubcat(cat, sub)"
                  :key="c.id"
                  class="rounded border border-line-subtle bg-surface-subtle"
                >
                  <div
                    class="flex cursor-pointer items-center gap-2 px-2 py-1 hover:bg-surface-hover"
                    @click="toggleExpand(c.id)"
                  >
                    <!-- Deliberate exception to the design guide's "switch, not
                     checkbox" rule: this list has ~280 rows, where segmented
                     switches would be far too heavy. Switches are used for the
                     bulk category/subcategory toggles above. -->
                    <input
                      :id="`chk-${c.id}`"
                      type="checkbox"
                      :checked="enabled.has(c.id)"
                      :aria-label="`Enable check ${c.title}`"
                      :data-testid="`chk-${c.id}`"
                      @click.stop
                      @change="toggle(c.id)"
                    />
                    <div class="flex-1">
                      <span class="text-fg-default">{{ c.title }}</span>
                      <span class="ml-2 text-caption text-fg-subtle">{{
                        c.id
                      }}</span>
                    </div>
                    <span
                      v-if="TIER_BADGE[c.tier] !== ''"
                      class="rounded bg-surface-selected px-1 text-caption text-fg-subtle"
                      :title="
                        c.tier === 'candidate'
                          ? 'Heuristic — higher false-positive rate; off by default.'
                          : 'Informational; off by default.'
                      "
                      >{{ TIER_BADGE[c.tier] }}</span
                    >
                    <span
                      v-for="w in c.cwe"
                      :key="w"
                      class="rounded bg-surface-selected px-1 text-caption text-fg-muted"
                      >{{ w }}</span
                    >
                    <span
                      v-if="c.owasp !== ''"
                      class="text-caption text-fg-muted"
                      >{{ c.owasp.split(" ")[0] }}</span
                    >
                    <button
                      type="button"
                      class="rounded px-1 text-caption text-fg-muted hover:bg-surface-hover"
                      :aria-expanded="expandedId === c.id"
                      :aria-label="`Toggle details for ${c.title}`"
                      @click.stop="toggleExpand(c.id)"
                    >
                      <span
                        class="inline-block transition-transform"
                        :class="expandedId === c.id ? 'rotate-90' : ''"
                        aria-hidden="true"
                        >▸</span
                      >
                    </button>
                  </div>
                  <CheckDetail v-if="expandedId === c.id" :check="c" />
                </li>
              </ul>
            </template>
          </div>
        </section>

        <p
          v-if="loaded && visibleCategories.length === 0"
          class="text-caption text-fg-subtle"
        >
          No checks match the filter.
        </p>
      </div>

      <button
        type="button"
        class="mb-3 mt-6 flex w-full items-center gap-2 border-b border-line-subtle pb-1 hover:opacity-80"
        :aria-expanded="!collapsed.has('Active')"
        @click="toggleCollapse('Active')"
      >
        <span
          class="text-fg-muted transition-transform"
          :class="collapsed.has('Active') ? '-rotate-90' : ''"
          aria-hidden="true"
          >▾</span
        >
        <h2 class="text-heading font-bold text-fg-default">Active</h2>
        <span class="text-caption text-fg-subtle">opt-in — sends requests</span>
        <div class="flex-1"></div>
        <span class="text-caption text-fg-muted"
          >{{ activeIds.size }}/{{ activeProbes.length }} on</span
        >
      </button>

      <div v-show="!isCollapsed('Active')">
        <section class="mb-5 rounded border border-line-subtle p-3">
          <div class="mb-1 flex items-center gap-2">
            <input
              id="active-master"
              type="checkbox"
              :checked="activeMaster"
              @change="setActiveMaster(!activeMaster)"
            />
            <label for="active-master" class="cursor-pointer font-bold">
              Active probes — opt-in
            </label>
            <span class="text-caption text-fg-subtle"
              >confirm a finding with one extra request</span
            >
          </div>
          <p class="mb-2 text-caption text-fg-danger">
            ⚠ When on, Rummage SENDS requests (idempotent GET/HEAD, header-only,
            in-scope targets only) to confirm candidates, and fetches
            <code>/favicon.ico</code> once per host to fingerprint the tech
            stack. Leave off for a purely passive, sends-nothing scan. Only use
            on targets you are authorized to test.
          </p>
          <ul
            class="flex flex-col gap-1"
            :class="activeMaster ? '' : 'opacity-50'"
          >
            <li
              v-for="p in safeProbes"
              :key="p.id"
              class="flex items-center gap-2 rounded border border-line-subtle bg-surface-subtle px-2 py-1"
            >
              <input
                :id="`act-${p.id}`"
                type="checkbox"
                :disabled="!activeMaster"
                :checked="activeIds.has(p.id)"
                @change="toggleActive(p.id)"
              />
              <label :for="`act-${p.id}`" class="flex-1 cursor-pointer">
                <span class="text-fg-default">{{ p.title }}</span>
                <span class="ml-2 text-caption text-fg-subtle">{{ p.id }}</span>
              </label>
              <span
                v-for="w in p.cwe"
                :key="w"
                class="rounded bg-surface-selected px-1 text-caption text-fg-muted"
                >{{ w }}</span
              >
            </li>
          </ul>

          <!-- Intrusive payload tier — separate consent, default OFF. -->
          <div
            class="mt-4 rounded border border-fg-danger/40 bg-fg-danger/5 p-2"
            :class="activeMaster ? '' : 'opacity-50'"
          >
            <div class="mb-1 flex items-center gap-2">
              <input
                id="payload-consent"
                type="checkbox"
                :disabled="!activeMaster"
                :checked="payloadConsent"
                @change="setPayloadConsent(!payloadConsent)"
              />
              <label for="payload-consent" class="cursor-pointer font-bold">
                Payload probes — send exploit attempts
              </label>
            </div>
            <p class="mb-2 text-caption text-fg-danger">
              ⚠⚠ These inject real attack payloads (XSS, path traversal, open
              redirect, SQLi, SSTI) into request parameters to CONFIRM a vuln.
              This is intrusive, exploit-style traffic — only enable against
              systems you own or are explicitly authorized to attack. Bounded,
              scope-gated and deduped, but still live payloads.
            </p>
            <ul class="flex flex-col gap-1">
              <li
                v-for="p in intrusiveProbes"
                :key="p.id"
                class="flex items-center gap-2 rounded border border-line-subtle bg-surface-subtle px-2 py-1"
              >
                <input
                  :id="`act-${p.id}`"
                  type="checkbox"
                  :disabled="!activeMaster || !payloadConsent"
                  :checked="activeIds.has(p.id)"
                  @change="toggleActive(p.id)"
                />
                <label :for="`act-${p.id}`" class="flex-1 cursor-pointer">
                  <span class="text-fg-default">{{ p.title }}</span>
                  <span class="ml-2 text-caption text-fg-subtle">{{
                    p.id
                  }}</span>
                </label>
                <span
                  v-for="w in p.cwe"
                  :key="w"
                  class="rounded bg-surface-selected px-1 text-caption text-fg-muted"
                  >{{ w }}</span
                >
              </li>
            </ul>
          </div>
        </section>
      </div>
    </div>
  </div>
</template>
