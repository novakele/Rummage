<script setup lang="ts">
import type { ActiveProbeInfo, CheckInfo } from "backend";
import { computed, onMounted, ref } from "vue";

import { useSDK } from "@/plugins/sdk";

const sdk = useSDK();

type Tier = "confirmed" | "candidate" | "info";

// Categories mirror the Findings-panel grouping (backend FAMILY map); this is
// only their display order. Anything unmapped falls to the end as "Other".
const CATEGORY_ORDER = [
  "Secrets",
  "Auth & tokens",
  "Cookies & sessions",
  "Transport & TLS",
  "Security headers",
  "CORS & caching",
  "Info disclosure",
  "Exposed files & defaults",
  "Injection",
  "API & methods",
  "Client-side",
  "Tech stack & EOL",
  "Other",
];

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
const userSecretsText = ref("");

interface Stored {
  enabled?: string[];
  activeMaster?: boolean;
  activeIds?: string[];
  payloadConsent?: boolean;
  userSecrets?: string[];
}

/** One secret per line, trimmed, blanks dropped. */
function parseSecrets(): string[] {
  return userSecretsText.value
    .split("\n")
    .map((s) => s.trim())
    .filter((s) => s !== "");
}

function writeStorage(): void {
  void sdk.storage.set({
    enabled: [...enabled.value],
    activeMaster: activeMaster.value,
    activeIds: [...activeIds.value],
    payloadConsent: payloadConsent.value,
    userSecrets: parseSecrets(),
  } satisfies Stored);
}

function persistSecrets(): void {
  writeStorage();
  void sdk.backend.setUserSecrets(parseSecrets());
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
  scanning.value = true;
  scanResult.value = "";
  try {
    const r = await sdk.backend.scanHistory();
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

function setCategory(cat: string, on: boolean): void {
  for (const c of checks.value)
    if (c.category === cat) {
      if (on) enabled.value.add(c.id);
      else enabled.value.delete(c.id);
    }
  enabled.value = new Set(enabled.value);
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

  userSecretsText.value = (stored?.userSecrets ?? []).join("\n");
  void sdk.backend.setUserSecrets(parseSecrets());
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
      <span v-if="scanResult" class="text-caption text-fg-muted">{{
        scanResult
      }}</span>
      <button
        type="button"
        class="rounded border border-line-subtle bg-surface-subtle px-2 py-1 text-caption hover:bg-surface-raised disabled:opacity-50"
        :disabled="scanning"
        title="Replay this project's already-captured traffic through the enabled passive checks (read-only; sends nothing)."
        @click="rescan"
      >
        {{ scanning ? "Scanning…" : "Rescan history" }}
      </button>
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
      <section v-for="cat in visibleCategories" :key="cat" class="mb-5">
        <div class="mb-2 flex items-center gap-2">
          <h2 class="text-caption font-bold uppercase text-fg-muted">
            {{ cat }}
          </h2>
          <span class="text-caption text-fg-subtle"
            >{{ catOn(cat) }}/{{ catTotal(cat) }} on</span
          >
          <div class="flex-1"></div>
          <button
            type="button"
            class="rounded border border-line-subtle px-2 py-0.5 text-caption text-fg-secondary hover:bg-surface-hover"
            @click="setCategory(cat, categoryState(cat) !== 'all')"
          >
            {{ categoryState(cat) === "all" ? "Disable all" : "Enable all" }}
          </button>
        </div>

        <ul class="flex flex-col gap-1">
          <li
            v-for="c in byCategory(cat)"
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
            <span v-if="c.owasp !== ''" class="text-caption text-fg-muted">{{
              c.owasp.split(" ")[0]
            }}</span>
          </li>
        </ul>
      </section>

      <p
        v-if="loaded && visibleCategories.length === 0"
        class="text-caption text-fg-subtle"
      >
        No checks match the filter.
      </p>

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
          <code>/favicon.ico</code> once per host to fingerprint the tech stack.
          Leave off for a purely passive, sends-nothing scan. Only use on
          targets you are authorized to test.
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
        </div>
      </section>

      <section class="rounded border border-line-subtle p-3">
        <div class="mb-1 font-bold">Custom weak secrets</div>
        <p class="mb-2 text-caption text-fg-muted">
          Target-specific signing secrets to try when cracking JWTs (one per
          line) — e.g. the company name, environment names, or strings leaked
          elsewhere in the engagement. Tried alongside the bundled list. No
          false positives: a secret is only reported when it actually verifies a
          token.
        </p>
        <textarea
          v-model="userSecretsText"
          rows="5"
          spellcheck="false"
          placeholder="acme-corp&#10;staging-signing-key&#10;Winter2026!"
          class="w-full rounded border border-line-subtle bg-surface-subtle px-2 py-1 font-mono text-caption"
          aria-label="Custom weak secrets, one per line"
          @change="persistSecrets"
        ></textarea>
      </section>
    </div>
  </div>
</template>
