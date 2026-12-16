import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

function resolveUnveilBin() {
  const candidates = [
    process.env.UNVEILZIP_BIN,
    join(root, "target", "debug", "unveilzip"),
    "/tmp/unveilzip-target-user/debug/unveilzip",
  ].filter(Boolean);
  return candidates.find((candidate) => existsSync(candidate)) ?? null;
}

function resolveChrome() {
  for (const name of ["google-chrome", "google-chrome-stable", "chromium"]) {
    const found = spawnSync("sh", ["-c", 'command -v "$1"', "sh", name], { encoding: "utf8" });
    const path = found.status === 0 ? found.stdout.trim() : "";
    if (path) return path;
  }
  return null;
}

function loadRealJobs() {
  const bin = resolveUnveilBin();
  if (!bin) return null;
  const dir = mkdtempSync(join(tmpdir(), "uz-real-"));
  const home = join(dir, "home");
  mkdirSync(join(home, "config"), { recursive: true });
  const zip = join(dir, "readme.zip");
  const photo = join(dir, "vacation.jpg");
  const targz = join(dir, "backup.tar.gz");
  const made = spawnSync("python3", ["-c", "import zipfile,sys; z=zipfile.ZipFile(sys.argv[1],'w'); z.writestr('readme.txt','hello'); z.close()", zip]);
  if (made.status !== 0) return null;
  writeFileSync(photo, Buffer.from([0xff, 0xd8, 0xff, 0xe0, ...Buffer.alloc(64), 0xff, 0xd9]));
  writeFileSync(targz, Buffer.from([0x1f, 0x8b, 0x08, 0x00]));
  const inspected = spawnSync(bin, ["--inspect-only", zip, photo, targz], {
    encoding: "utf8",
    env: { ...process.env, HOME: home, XDG_CONFIG_HOME: join(home, "config") },
  });
  if (inspected.status !== 0 || !inspected.stdout) return null;
  try {
    const jobs = JSON.parse(inspected.stdout).jobs || [];
    const byTitle = Object.fromEntries(jobs.map((job) => [job.title, job]));
    return {
      ascii: byTitle["readme.zip"] || null,
      photo: byTitle["vacation.jpg"] || null,
      targz: byTitle["backup.tar.gz"] || null,
    };
  } catch {
    return null;
  }
}

const real = loadRealJobs();
if (!real?.ascii || !real?.photo || !real?.targz) {
  console.error("verify_ui_i18n: could not inspect readme.zip, vacation.jpg, and backup.tar.gz");
  process.exit(1);
}
if (!real.photo.coverFormat || real.photo.kind === "polyglot" || real.photo.status !== "skipped") {
  console.error("verify_ui_i18n: vacation.jpg was not a plain photo", JSON.stringify({
    kind: real.photo.kind,
    status: real.photo.status,
    coverFormat: real.photo.coverFormat,
  }));
  process.exit(1);
}
if (real.targz.kind === "skipped" || real.targz.status === "skipped" || !real.targz.archiveFormat) {
  console.error("verify_ui_i18n: backup.tar.gz was not detected as an archive", JSON.stringify({
    kind: real.targz.kind,
    status: real.targz.status,
    archiveFormat: real.targz.archiveFormat,
  }));
  process.exit(1);
}
const realJob = real.ascii;
const htmlUrl = "file://" + join(root, "assets/index.html");
const i18n = JSON.parse(readFileSync(join(root, "assets/i18n.json"), "utf8"));
const proofDir = "/tmp/unveilzip-ui-proof";
mkdirSync(proofDir, { recursive: true });

const KEY_RE = /\b(?:status|filter|btn|nav|drop|queue|insp|vault|history|settings|modal|orb|toast|rail|app|msg|warn|err|pwSource|dialog|lang|pack)\.[a-z0-9_]+\b/i;
const PLACEHOLDER_RE = /\{[a-zA-Z_][a-zA-Z0-9_]*\}/;
const FORENSIC = [
  /\b0x[0-9a-fA-F]{4,}\b/,
  "DPAPI",
  "EOCD",
  "MOTW",
  "Zone.Identifier",
  "Zip Slip",
  "Polyglot",
  "zero-copy",
  "十六進位",
  "容器偏移",
  "解壓後端",
  "來源標記",
  "sevenz_builtin",
  "raw_split",
  "multi_disk",
  "rar_volume",
];

function settings(locale, extra = {}) {
  return {
    language: locale,
    theme: "light",
    orb_drop_mode: "auto",
    default_recipe_id: "standard-zip",
    ...extra,
    output_mode: "sibling_smart",
    fixed_output_dir: "",
    default_encoding: "auto",
    auto_extract_safe: false,
    extract_nested: true,
    max_nested_depth: 5,
    cleanup_intermediate_nested: true,
    recycle_sources: false,
    delete_sources_permanently: false,
    max_polyglot_scan_mb: 8,
    block_zip_slip: true,
    warn_executables: true,
    preserve_motw: true,
    max_compression_ratio: 100,
    watch_enabled: false,
    watch_dir: "",
    seven_zip_path: "",
  };
}

function member(name, extra = {}) {
  return {
    name,
    size: 128,
    isDir: false,
    encrypted: false,
    zipSlip: false,
    risky: false,
    symlink: false,
    ...extra,
  };
}

function field(partial, seeded, key, fallback) {
  if (Object.prototype.hasOwnProperty.call(partial, key)) return partial[key];
  if (seeded && Object.prototype.hasOwnProperty.call(seeded, key)) return seeded[key];
  return fallback;
}

function job(partial) {
  const seeded = realJob ? { ...realJob } : {};
  const members = partial.members || [member("readme.txt"), member("photo.jpg", { size: 400 })];
  return {
    ...seeded,
    id: partial.id,
    title: partial.title || "notes.zip",
    kind: partial.kind || "single",
    isDisguised: field(partial, seeded, "isDisguised", false),
    coverFormat: field(partial, seeded, "coverFormat", null),
    archiveFormat: partial.archiveFormat || "zip",
    archiveOffset: 0,
    totalBytes: partial.totalBytes || 2048,
    status: partial.status,
    statusMessage: partial.statusMessage || { key: "msg.entriesReady", vars: { count: "1" } },
    orderConfidence: "high",
    headerEncrypted: Boolean(partial.headerEncrypted),
    matchedLabel: partial.matchedLabel || null,
    detectedEncoding: "utf-8",
    selectedEncoding: "auto",
    hasLegacyEncoding: field(partial, seeded, "hasLegacyEncoding", false),
    warningMessages: partial.warningMessages || [],
    destPreview: partial.destPreview || "/tmp/out",
    outputDir: partial.outputDir || null,
    progress: partial.progress || 0,
    depth: field(partial, seeded, "depth", 0),
    parentTitle: partial.parentTitle || null,
    backend: "zip",
    nestedReports: partial.nestedReports || [],
    parts: partial.parts || [{ name: partial.title || "notes.zip", size: 2048, path: "/tmp/notes.zip" }],
    members,
    memberTotalCount: members.length,
  };
}

function queueState(locale) {
  const jobs = [
    job({
      id: "done1",
      title: "notes.zip",
      status: "done",
      outputDir: "/tmp/out",
      statusMessage: { key: "msg.extractedNested", vars: { dir: "/tmp/out", count: "1" } },
      depth: 0,
      nestedReports: [
        { depth: 1, title: "inner.zip", kind: "single", archive_format: "zip", parts_count: 1, status: "done", message: { key: "msg.extractedTo", vars: { dir: "/tmp/out/inner" } }, matched_password_label: null, output_dir: "/tmp/out/inner", cleaned_intermediate: true },
        { depth: 2, title: "again.zip", kind: "single", archive_format: "zip", parts_count: 1, status: "skipped_cycle", message: { key: "msg.nestedCycle", vars: {} }, matched_password_label: null, output_dir: null, cleaned_intermediate: false },
        { depth: 3, title: "deep.zip", kind: "single", archive_format: "zip", parts_count: 1, status: "depth_capped", message: { key: "msg.nestedDepthLimit", vars: { depth: "5" } }, matched_password_label: null, output_dir: null, cleaned_intermediate: false },
      ],
    }),
    job({ id: "ready1", status: "ready", title: "plain.zip", statusMessage: { key: "msg.entriesReady", vars: { count: "2" } } }),
    job({ id: "lockH", status: "locked", title: "secret.7z", archiveFormat: "7z", headerEncrypted: true, members: [], statusMessage: { key: "msg.passwordRequiredPreview", vars: {} } }),
    job({ id: "lockB", status: "locked", title: "secret.zip", headerEncrypted: false, members: [], statusMessage: { key: "msg.passwordRequired", vars: {} } }),
    job({
      id: "order1",
      status: "needs_order",
      title: "movie.part1.rar",
      kind: "rar_volume",
      archiveFormat: "rar5",
      members: [],
      statusMessage: { key: "msg.needsOrder", vars: {} },
      parts: [
        { name: "movie.part1.rar", size: 1000, path: "/tmp/movie.part1.rar" },
        { name: "movie.part2.rar", size: 1000, path: "/tmp/movie.part2.rar" },
        { name: "movie.part3.rar", size: 800, path: "/tmp/movie.part3.rar" },
      ],
    }),
    job({ id: "miss1", status: "incomplete", title: "solo.part1.rar", kind: "rar_volume", archiveFormat: "rar5", members: [], statusMessage: { key: "msg.missingPartsUnknown", vars: {} } }),
    job({ id: "warn1", status: "warning", title: "setup.zip", statusMessage: { key: "msg.entriesReady", vars: { count: "1" } }, warningMessages: [{ key: "warn.executables", vars: { count: "1" } }], members: [member("setup.exe", { risky: true })] }),
    job({ id: "skip1", status: "skipped", title: "photo.jpg", archiveFormat: null, members: [], statusMessage: { key: "msg.notArchive", vars: {} } }),
    job({ id: "run1", status: "extracting", title: "busy.zip", progress: 40, statusMessage: { key: "msg.entriesReady", vars: { count: "1" } } }),
    job({ id: "err1", status: "error", title: "broken.zip", members: [], statusMessage: { key: "msg.extractFailed", vars: {} } }),
    job({ id: "mask1", status: "ready", title: "clip.mp4", isDisguised: true, statusMessage: { key: "msg.entriesReady", vars: { count: "1" } } }),
    job({ id: "hide1", status: "ready", title: "cover.jpg", kind: "polyglot", coverFormat: "jpeg", statusMessage: { key: "msg.entriesReady", vars: { count: "1" } } }),
    job({ id: "child1", status: "locked", title: "inner.zip", parentTitle: "notes.zip", depth: 2, members: [], statusMessage: { key: "msg.passwordRequired", vars: {} } }),
    { ...real.ascii, id: "ascii1" },
    { ...real.photo, id: "photo1" },
    { ...real.targz, id: "targz1" },
  ];
  return boot(locale, {
    jobs,
    history: historyRows(),
    vault: vaultRows(false),
    recipes: [packRecipe()],
    packSources: [],
  });
}

function packRecipe() {
  return {
    schema_version: 1,
    id: "standard-zip",
    name: "standard-zip",
    builtin: true,
    pinned_slot: null,
    bundle_mode: "single_bundle",
    conflict_policy: "auto_suffix",
    password_policy: { type: "none" },
    verify_before_promote: true,
    auto_copy_share_card: false,
    stages: [{
      type: "compress",
      enabled: true,
      format: "zip",
      level: "normal",
      encrypt_headers: false,
      exclude_globs: [],
      strip_metadata: false,
      rar_recovery_pct: null,
    }],
  };
}

function historyRows() {
  return [{
    record_id: "h1",
    title: "notes.zip",
    disguise_label: "",
    output_dir: "/tmp/out",
    password_label: "pwSource.saved",
    nested_layers: [{ status: "done" }, { status: "skipped_cycle" }],
    blocked_count: 1,
    motw_preserved: true,
    sources_recycled: false,
    sources_deleted: false,
    status: "verified",
    created_utc: "2026-12-13T05:00:00Z",
  }];
}

function vaultRows(reveal) {
  return [
    {
      id: "pw1",
      label: "pwSource.saved",
      secret: reveal ? "dragon88" : "",
      masked: "••••••••",
      tags: [],
      pinned: false,
      hitCount: 2,
      lastUsed: "2026-12-13T05:00:00Z",
    },
    {
      id: "pw2",
      label: "pwSource.forum",
      secret: reveal ? "from-text" : "",
      masked: "••••••••",
      tags: ["pwSource.forum"],
      pinned: false,
      hitCount: 1,
      lastUsed: "2026-12-13T05:00:00Z",
    },
  ];
}

function boot(locale, extra = {}) {
  return {
    version: "0.1.0",
    systemLocale: locale,
    activeLocale: locale,
    translations: i18n,
    settings: settings(locale),
    sevenZipPath: "",
    builtinSevenZip: true,
    vaultScheme: "DPAPI",
    vaultLocked: false,
    extracting: false,
    miniOrb: false,
    jobs: [],
    vault: [],
    history: [],
    ...extra,
  };
}

function catalogWords(locale) {
  const words = new Set();
  for (const value of Object.values(i18n[locale] || {})) {
    for (const word of String(value).match(/[A-Za-z]{2,}/g) || []) words.add(word);
  }
  return words;
}

function dynamicStrings(state) {
  const out = [];
  const add = (value) => {
    if (typeof value === "string" && value.length >= 2) out.push(value);
  };
  for (const item of state.jobs || []) {
    add(item.title);
    add(item.destPreview);
    add(item.outputDir);
    add(item.parentTitle);
    add(item.coverFormat);
    for (const part of item.parts || []) {
      add(part.name);
      add(part.path);
    }
    for (const row of item.members || []) add(row.name);
    for (const layer of item.nestedReports || []) {
      add(layer.title);
      add(layer.output_dir);
    }
  }
  for (const row of state.vault || []) {
    add(row.label);
    add(row.secret);
    for (const tag of row.tags || []) add(tag);
  }
  for (const row of state.history || []) {
    add(row.title);
    add(row.output_dir);
    add(row.password_label);
    add(row.disguise_label);
  }
  for (const recipe of state.recipes || []) {
    add(recipe.name);
    add(recipe.id);
  }
  for (const src of state.packSources || []) {
    add(src.name);
    add(src.path);
  }
  return out;
}

function scrubLatin(raw, state, locale) {
  let text = raw;
  const pieces = dynamicStrings(state).sort((a, b) => b.length - a.length);
  for (const piece of pieces) text = text.split(piece).join(" ");
  text = text.replace(/v\d+\.\d+\.\d+/g, " ");
  text = text.replace(/\b(?:ZIP|RAR|7-Zip|7z|UnveilZip|KB|MB|GB|TB|B)\b/gi, " ");
  for (const word of catalogWords(locale)) {
    text = text.replace(new RegExp(`\\b${word.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`, "g"), " ");
  }
  return text;
}

function problemsFor(label, snap, state, locale) {
  const problems = [];
  const blobs = [snap.text, ...(snap.attrs || [])];
  const joined = blobs.join("\n");
  if (KEY_RE.test(joined)) problems.push(`${label}: raw i18n key in ${joined.match(KEY_RE)[0]}`);
  if (PLACEHOLDER_RE.test(joined)) problems.push(`${label}: unreplaced placeholder ${joined.match(PLACEHOLDER_RE)[0]}`);
  for (const item of FORENSIC) {
    if (typeof item === "string" ? joined.includes(item) : item.test(joined)) {
      problems.push(`${label}: forensic fragment ${item}`);
    }
  }
  if (snap.hex) problems.push(`${label}: hex box present`);
  if (snap.footer) problems.push(`${label}: forensic footer present`);
  if (locale !== "en_US") {
    const left = scrubLatin(joined, state, locale);
    const words = left.match(/[A-Za-z]{2,}/g) || [];
    if (words.length) problems.push(`${label}: English fragment ${[...new Set(words)].slice(0, 12).join(", ")}`);
  }
  return problems;
}

const chromeBin = resolveChrome();
if (!chromeBin) {
  console.error("verify_ui_i18n: google-chrome, google-chrome-stable, and chromium are not installed");
  process.exit(1);
}

const chrome = spawn(chromeBin, [
  "--headless=new",
  "--no-sandbox",
  "--disable-gpu",
  "--window-size=1280,800",
  `--user-data-dir=${proofDir}/chrome-profile`,
  "--remote-debugging-port=0",
], { stdio: ["ignore", "pipe", "pipe"] });

const stderr = [];
const port = await new Promise((resolve, reject) => {
  const timer = setTimeout(() => reject(new Error("chrome did not start\n" + stderr.join(""))), 15000);
  chrome.stderr.on("data", (buf) => {
    const text = buf.toString();
    stderr.push(text);
    const match = text.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
    if (match) {
      clearTimeout(timer);
      resolve(Number(match[1]));
    }
  });
  chrome.on("exit", (code) => reject(new Error("chrome exited " + code)));
});

await new Promise((r) => setTimeout(r, 200));
const pages = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
const page = pages.find((item) => item.type === "page");
const ws = new WebSocket(page.webSocketDebuggerUrl);
let seq = 0;
const pending = new Map();
ws.addEventListener("message", (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    pending.get(msg.id)(msg);
    pending.delete(msg.id);
  }
});
await new Promise((resolve, reject) => {
  ws.addEventListener("open", resolve);
  ws.addEventListener("error", () => reject(new Error("websocket failed")));
});
function send(method, params = {}) {
  const id = ++seq;
  ws.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve) => pending.set(id, resolve));
}
await send("Page.enable");
await send("Runtime.enable");
await send("Page.navigate", { url: htmlUrl });
await new Promise((r) => setTimeout(r, 400));

async function evalJson(expression) {
  const res = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (res.result?.exceptionDetails) {
    throw new Error(res.result.exceptionDetails.text + " " + (res.result.exceptionDetails.exception?.description || ""));
  }
  return res.result?.result?.value;
}

async function show(state) {
  const expr = `(() => {
    const state = ${JSON.stringify(state)};
    const boot = async () => state;
    // A fresh page load starts with no page-side orb or pack state. The page
    // is reused across locales, so reset it here the way a reload would.
    ui.orbRecipeMenu = false;
    ui.packDraft = null;
    ui.packRecipeId = null;
    ui.packRecipeTold = null;
    ui.packPreview = null;
    ui.packResult = null;
    ui.packPreviewSnap = null;
    ui.packResultSnap = null;
    ui.packDraftBody = null;
    ui.packDraftDirty = false;
    ui.packPreviewPending = 0;
    ui.packInsp = "check";
    ui.packPrompt = "";
    window.__packCalls = 0;
    window.__dropMode = "";
    window.pywebview = { api: {
      get_bootstrap_state: boot,
      parse_forum_text: async () => [],
      update_settings: async (patch) => {
        state.settings = Object.assign({}, state.settings, patch);
        return { state };
      },
      browse_files: async () => ({ cancelled: true, added_ids: [], duplicates: 0 }),
      browse_folder: async () => ({ cancelled: true, added_ids: [], duplicates: 0 }),
      extract_jobs_async: async (...args) => {
        window.__extractArgs = args;
        const next = JSON.parse(JSON.stringify(state));
        let started = false;
        for (const item of next.jobs || []) {
          if (item.status === "ready" || item.status === "warning") {
            item.status = "extracting";
            item.progress = 35;
            started = true;
          }
        }
        next.extracting = started;
        return { started, state: next };
      },
      toggle_mini_orb: async (enabled) => {
        state.miniOrb = enabled === undefined || enabled === null ? !state.miniOrb : Boolean(enabled);
        return { ok: true, miniOrb: state.miniOrb, state };
      },
      open_path: async () => true,
      set_drop_mode: async (mode) => {
        window.__dropMode = mode;
        return { ok: true, dropMode: mode };
      },
      preview_pack: async () => ({ diagnostics: [], names: [], outputCount: 0, layerCount: 0, totalBytes: 0, peakStagingBytes: 0, freeBytes: null, locked: [] }),
      add_pack_sources: async () => ({ cancelled: true }),
      clear_pack_sources: async () => ({ state }),
      set_pack_re_mask: async () => ({ state }),
      pack_jobs_async: async () => {
        window.__packCalls = (window.__packCalls || 0) + 1;
        return { started: true, status: "started", state };
      },
      cancel_pack: async () => ({ ok: true }),
      resolve_mixed_drop: async () => ({ ok: true, state }),
      copy_share_card: async () => ({ ok: false }),
      retry_job: async () => ({ ok: true, state }),
    } };
    window.dispatchEvent(new Event("pywebviewready"));
    return true;
  })()`;
  await evalJson(expr);
  await new Promise((r) => setTimeout(r, 40));
}

async function snap() {
  return evalJson(`(() => {
    const orbEl = document.getElementById("orbShell");
    const orbVisible = orbEl && !orbEl.classList.contains("hidden");
    const attrs = [];
    for (const el of document.querySelectorAll(orbVisible ? "#orbShell *" : "*:not(#orbShell):not(#orbShell *)")) {
      for (const name of ["title", "aria-label", "placeholder"]) {
        const value = el.getAttribute(name);
        if (value) attrs.push(value);
      }
    }
    const doneBtn = document.querySelector('[data-filter="done"]');
    const orbText = (id) => {
      const node = document.getElementById(id);
      if (!node) return "";
      if (node.closest(".hidden")) return "";
      if (node.offsetParent === null && getComputedStyle(node).position !== "fixed") return "";
      return node.textContent.trim();
    };
    return {
      text: document.body.innerText,
      attrs,
      orb: orbVisible ? {
        mode: orbText("orbModeLabel"),
        title: orbText("orbTitle"),
        sub: orbText("orbSub"),
        browse: orbText("orbBrowseBtn"),
        run: orbText("orbRunBtn"),
        runDisabled: Boolean(document.getElementById("orbRunBtn") && document.getElementById("orbRunBtn").disabled),
        review: Boolean(document.querySelector("#orbRunBtn.orb-review")),
        menu: [...document.querySelectorAll("#orbRecipeMenu .orb-pop-item")].map((el) => el.textContent.trim()),
        clipped: (() => {
          const bad = [];
          for (const el of document.querySelectorAll("#orbShell *")) {
            if (el.classList.contains("hidden") || el.closest(".hidden")) continue;
            const r = el.getBoundingClientRect();
            if (r.width === 0 || r.height === 0) continue;
            if (r.right > innerWidth + 0.5 || r.left < -0.5 || r.bottom > innerHeight + 0.5 || r.top < -0.5) {
              bad.push(el.id || el.className || el.tagName);
            }
            if (el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).textOverflow !== "ellipsis") {
              bad.push("overflow:" + (el.id || el.className || el.tagName));
            }
            if (el.scrollHeight > el.clientHeight + 1 && getComputedStyle(el).overflow === "visible") {
              bad.push("vclip:" + (el.id || el.className || el.tagName));
            }
          }
          return bad;
        })(),
      } : null,
      hex: document.querySelectorAll(".hex-box").length,
      footer: document.querySelectorAll(".insp-footer").length,
      encoding: document.querySelectorAll("#jobEncodingSel").length,
      partsTab: [...document.querySelectorAll("[data-insp-tab]")].some((el) => el.dataset.inspTab === "parts"),
      hexTab: [...document.querySelectorAll("[data-insp-tab]")].some((el) => el.dataset.inspTab === "hex"),
      openPrimary: !!document.querySelector("[data-open-path].btn-primary"),
      donePill: doneBtn ? doneBtn.textContent : "",
      activeFilter: (document.querySelector("[data-filter].active") || {}).dataset
        ? document.querySelector("[data-filter].active").dataset.filter
        : "",
      progress: document.querySelectorAll(".progress-fill").length,
      cards: Object.fromEntries([...document.querySelectorAll("[data-select-job]")].map((el) => [el.dataset.selectJob, el.innerText])),
      nestedTab: (document.querySelector('[data-insp-tab="nested"]') || {}).textContent || "",
      chain: (document.querySelector(".chain-list") || {}).innerText || "",
    };
  })()`);
}

async function openCompressStage(locale) {
  await click('[data-nav="pack"]');
  let view = await snap();
  if (!view.text.includes(i18n[locale]["pack.level"])) {
    await click(".pack-stage-head");
    view = await snap();
  }
  return view;
}

async function click(selector) {
  const ok = await evalJson(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; el.click(); return true; })()`);
  await new Promise((r) => setTimeout(r, 120));
  return ok;
}

const failures = [];
const shots = {};

async function checkUnzipSelection() {
  const members = Array.from({ length: 500 }, (_, entryIndex) => member(`file${entryIndex}.txt`, { entryIndex }));
  const pair = job({ id: "pair", status: "ready", members: members.slice(0, 2) });
  const large = { ...job({ id: "large", status: "ready", members }), memberTotalCount: 501, membersTruncated: true };
  for (const [item, button, expected] of [
    [pair, "extract-to", [["pair"], true, [1]]],
    [large, "extract-one", [["large"], false, null]],
  ]) {
    await show(boot("en_US", { jobs: [item] }));
    await click('[data-nav="queue"]');
    await click(`[data-select-job="${item.id}"]`);
    if (item === pair) await click('#memberTree input[type="checkbox"]');
    await evalJson("window.__extractArgs = null");
    await click(`[data-${button}="${item.id}"]`);
    const args = await evalJson("window.__extractArgs");
    if (JSON.stringify(args) !== JSON.stringify(expected)) {
      failures.push(`${button} sent ${args?.[2]?.length ?? "no"} selected indexes for ${item.id}, expected ${JSON.stringify(expected)}`);
    }
  }
}

await checkUnzipSelection();

for (const locale of ["zh_TW", "zh_CN", "en_US"]) {
  const state = queueState(locale);
  await show(state);
  await click('[data-nav="queue"]');
  await click('[data-filter="all"]');
  await click('[data-select-job="ready1"]');
  await click('[data-select-job="done1"]');
  let view = await snap();
  failures.push(...problemsFor(`${locale} queue`, view, state, locale));
  if (view.donePill !== `${i18n[locale]["filter.done"]} (1)`) {
    failures.push(`${locale}: done count text is ${JSON.stringify(view.donePill)}`);
  }
  if (!view.openPrimary) failures.push(`${locale}: Open Folder is not the primary button on a done job`);
  if (view.partsTab) failures.push(`${locale}: Split Parts tab shown for a one-part job`);
  if (view.encoding) failures.push(`${locale}: encoding dropdown shown for a UTF-8 job`);
  if (view.hexTab) failures.push(`${locale}: hex tab present`);
  const hiddenTag = i18n[locale]["queue.tagHidden"];
  const renamedTag = i18n[locale]["queue.tagRenamed"];
  const photoCard = view.cards.photo1 || "";
  const gzCard = view.cards.targz1 || "";
  if (!photoCard) failures.push(`${locale}: plain photo card missing`);
  if (photoCard.includes(hiddenTag)) failures.push(`${locale}: plain photo shows hidden-archive tag`);
  if (photoCard && !photoCard.includes(i18n[locale]["status.skipped"])) failures.push(`${locale}: plain photo is not marked as not an archive`);
  if (!gzCard) failures.push(`${locale}: tar.gz card missing`);
  if (gzCard.includes(renamedTag)) failures.push(`${locale}: tar.gz shows renamed-archive tag`);
  const badge1 = i18n[locale]["queue.nestedBadge"].replaceAll("{count}", "1");
  const badge3 = i18n[locale]["queue.nestedBadge"].replaceAll("{count}", "3");
  const doneCard = view.cards.done1 || "";
  if (!doneCard.includes(badge1)) failures.push(`${locale}: nested badge does not count only unpacked archives`);
  if (doneCard.includes(badge3)) failures.push(`${locale}: nested badge counts archives that did not unpack`);

  await click('[data-select-job="ascii1"]');
  view = await snap();
  failures.push(...problemsFor(`${locale} ascii-zip`, view, state, locale));
  if (view.encoding) failures.push(`${locale}: encoding picker shown for a plain ASCII zip`);

  await click('[data-select-job="order1"]');
  view = await snap();
  failures.push(...problemsFor(`${locale} parts`, view, state, locale));
  if (!view.partsTab) failures.push(`${locale}: Split Parts tab missing for a multi-part job`);

  await click('[data-select-job="lockH"]');
  failures.push(...problemsFor(`${locale} locked-header`, await snap(), state, locale));
  await click('[data-select-job="lockB"]');
  view = await snap();
  failures.push(...problemsFor(`${locale} locked-body`, view, state, locale));
  if (!view.text.includes(i18n[locale]["insp.lockedBodySub"])) {
    failures.push(`${locale}: saved passwords exist but the locked archive does not say none matched`);
  }
  await click('[data-select-job="warn1"]');
  failures.push(...problemsFor(`${locale} warning`, await snap(), state, locale));
  await click('[data-select-job="err1"]');
  failures.push(...problemsFor(`${locale} error`, await snap(), state, locale));
  await click('[data-select-job="done1"]');
  await click('[data-insp-tab="nested"]');
  view = await snap();
  failures.push(...problemsFor(`${locale} nested`, view, state, locale));
  const layer1 = i18n[locale]["insp.nestedDepth"].replaceAll("{depth}", "1");
  const layerTimes = view.chain.split(layer1).length - 1;
  if (layerTimes !== 1) failures.push(`${locale}: Layer 1 shown ${layerTimes} times`);
  if (!view.nestedTab.includes("(1)")) failures.push(`${locale}: nested tab count is ${JSON.stringify(view.nestedTab)}`);
  if (view.nestedTab.includes("(3)")) failures.push(`${locale}: nested tab counts archives that did not unpack`);

  await click('[data-nav="vault"]');
  view = await snap();
  failures.push(...problemsFor(`${locale} vault`, view, state, locale));
  const savedNote = i18n[locale]["pwSource.saved"];
  const forumNote = i18n[locale]["pwSource.forum"];
  if (!view.text.includes(forumNote)) failures.push(`${locale}: password from text is not translated`);
  if (view.text.includes("pwSource.forum") || view.text.includes("pwSource.saved")) {
    failures.push(`${locale}: password screen shows a raw source key`);
  }
  await evalJson(`(() => {
    const el = document.getElementById("vaultSort");
    el.value = "label";
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  })()`);
  const sorted = await evalJson(`(() => [...document.querySelectorAll("tbody tr")].map((row) => row.innerText))()`);
  const locTag = locale.replaceAll("_", "-");
  const expectedFirst = [savedNote, forumNote].sort((a, b) => a.localeCompare(b, locTag))[0];
  if (!sorted.length || !sorted[0].includes(expectedFirst)) {
    failures.push(`${locale}: password sort uses raw keys, first row is ${JSON.stringify(sorted[0] || "")}`);
  }
  await evalJson(`(() => {
    const el = document.getElementById("vaultSearch");
    el.value = ${JSON.stringify(savedNote)};
    el.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  })()`);
  view = await snap();
  if (!view.text.includes(savedNote)) failures.push(`${locale}: searching the visible password note found nothing`);
  if (view.text.includes(forumNote)) failures.push(`${locale}: password search matched a raw key instead of the note`);
  await evalJson(`(() => {
    const el = document.getElementById("vaultSearch");
    if (!el) return false;
    el.value = "";
    el.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  })()`);

  await click('[data-nav="history"]');
  view = await snap();
  failures.push(...problemsFor(`${locale} history`, view, state, locale));
  const hist1 = i18n[locale]["history.nestedCount"].replaceAll("{count}", "1");
  const hist2 = i18n[locale]["history.nestedCount"].replaceAll("{count}", "2");
  if (!view.text.includes(hist1)) failures.push(`${locale}: history nested count ignored unpacked archives`);
  if (view.text.includes(hist2)) failures.push(`${locale}: history nested count includes archives that did not unpack`);
  await click('[data-nav="settings"]');
  failures.push(...problemsFor(`${locale} settings`, await snap(), state, locale));
  const packView = await openCompressStage(locale);
  failures.push(...problemsFor(`${locale} pack`, packView, state, locale));
  if (!packView.text.includes(i18n[locale]["pack.level"])) {
    failures.push(`${locale}: compress stage is missing pack.level`);
  }
  await click('[data-pack-tab="output"]');
  failures.push(...problemsFor(`${locale} pack-output`, await snap(), state, locale));
  await click('[data-pack-tab="check"]');
  failures.push(...problemsFor(`${locale} pack-check`, await snap(), state, locale));
  await click("#btnPasteForum");
  failures.push(...problemsFor(`${locale} modal`, await snap(), state, locale));
  await click("#btnCloseForum");

  const locked = boot(locale, { vaultLocked: true, jobs: [], vault: [], history: [] });
  await show(locked);
  failures.push(...problemsFor(`${locale} vault-locked`, await snap(), locked, locale));

  // The orb window is 470x96 logical pixels. Render the page at that size so
  // the clipping check below measures the real orb layout, not a desktop one.
  await send("Emulation.setDeviceMetricsOverride", { width: 470, height: 96, deviceScaleFactor: 1, mobile: false });
  const orbViewport = await evalJson(`JSON.stringify({ w: innerWidth, h: innerHeight })`);
  if (orbViewport !== '{"w":470,"h":96}') {
    failures.push(`${locale}: orb viewport is ${orbViewport}, expected 470x96`);
  }
  const orb = boot(locale, {
    miniOrb: true,
    jobs: state.jobs,
    vault: [],
    history: [],
    recipes: [packRecipe()],
    packSources: [{ name: "notes.txt", path: "/tmp/notes.txt", bytes: 10 }],
  });
  await show(orb);
  let orbView = await snap();
  failures.push(...problemsFor(`${locale} orb`, orbView, orb, locale));
  if (orbView.orb) {
    if (orbView.orb.clipped.length) failures.push(`${locale}: orb clips at 470x96: ${orbView.orb.clipped.join(", ")}`);
    if (orbView.orb.title !== i18n[locale]["orb.title"]) failures.push(`${locale}: orb title is ${JSON.stringify(orbView.orb.title)}`);
    if (orbView.orb.mode !== i18n[locale]["orb.mode.auto"]) failures.push(`${locale}: orb starts in ${JSON.stringify(orbView.orb.mode)}, not Auto`);
    if (orbView.orb.run !== i18n[locale]["btn.unveil"]) failures.push(`${locale}: auto orb run button is ${JSON.stringify(orbView.orb.run)}`);
  } else {
    failures.push(`${locale}: orb boot did not render #orbShell contents`);
  }

  await click("#orbModeBtn");
  orbView = await snap();
  failures.push(...problemsFor(`${locale} orb-unveil`, orbView, orb, locale));
  if (orbView.orb && orbView.orb.mode !== i18n[locale]["orb.mode.unveil"]) {
    failures.push(`${locale}: mode toggle did not reach Unveil, shows ${JSON.stringify(orbView.orb.mode)}`);
  }
  await click("#orbModeBtn");
  orbView = await snap();
  failures.push(...problemsFor(`${locale} orb-pack`, orbView, orb, locale));
  if (orbView.orb) {
    if (orbView.orb.mode !== i18n[locale]["orb.mode.pack"]) failures.push(`${locale}: mode toggle did not reach Pack, shows ${JSON.stringify(orbView.orb.mode)}`);
    if (orbView.orb.run !== i18n[locale]["btn.pack"]) failures.push(`${locale}: pack orb run button is ${JSON.stringify(orbView.orb.run)}`);
    if (orbView.orb.sub !== packRecipe().name) failures.push(`${locale}: pack orb does not show the recipe name, shows ${JSON.stringify(orbView.orb.sub)}`);
    if (orbView.orb.clipped.length) failures.push(`${locale}: pack orb clips at 470x96: ${orbView.orb.clipped.join(", ")}`);
  }
  await click("#orbSub");
  orbView = await snap();
  if (!orbView.orb || !orbView.orb.menu.includes(packRecipe().name)) {
    failures.push(`${locale}: recipe popover did not list recipes, shows ${JSON.stringify((orbView.orb || {}).menu)}`);
  }
  await click("#orbSub");

  if (locale === "zh_TW" || locale === "en_US") {
    const shot = await send("Page.captureScreenshot", { format: "png" });
    const path = join(proofDir, `${locale}-orb.png`);
    writeFileSync(path, Buffer.from(shot.result.data, "base64"));
    shots[`${locale}-orb`] = path;
  }

  const readyPack = await evalJson(`(async () => {
    window.__packCalls = 0;
    window.__dropMode = "";
    document.getElementById("orbRunBtn").click();
    await new Promise((r) => setTimeout(r, 200));
    return {
      calls: window.__packCalls || 0,
      orbHidden: document.getElementById("orbShell").classList.contains("hidden"),
      appHidden: document.getElementById("appShell").classList.contains("hidden"),
      dropMode: window.__dropMode || "",
    };
  })()`);
  if (readyPack.calls < 1 || readyPack.orbHidden || !readyPack.appHidden || readyPack.dropMode) {
    failures.push(`${locale}: ready pack click did not stay on the orb and call pack_jobs_async: ${JSON.stringify(readyPack)}`);
  }

  const orbIdle = boot(locale, {
    miniOrb: true,
    jobs: [],
    vault: [],
    history: [],
    recipes: [packRecipe()],
    packSources: [],
  });
  await show(orbIdle);
  await click("#orbModeBtn");
  await click("#orbModeBtn");
  orbView = await snap();
  failures.push(...problemsFor(`${locale} orb-idle`, orbView, orbIdle, locale));
  if (!orbView.orb) {
    failures.push(`${locale}: idle pack with no files did not render the orb`);
  } else {
    if (orbView.orb.sub !== packRecipe().name) {
      failures.push(`${locale}: idle pack with no files hides the recipe, shows ${JSON.stringify(orbView.orb.sub)}`);
    }
    if (orbView.orb.review || orbView.orb.run === i18n[locale]["orb.reviewPill"]) {
      failures.push(`${locale}: idle pack with no files shows the Review pill`);
    }
    if (orbView.orb.run !== i18n[locale]["btn.pack"]) {
      failures.push(`${locale}: idle pack run button is ${JSON.stringify(orbView.orb.run)}`);
    }
    if (!orbView.orb.runDisabled) failures.push(`${locale}: idle pack with no files left Run enabled`);
    if (orbView.orb.clipped.length) failures.push(`${locale}: idle pack orb clips at 470x96: ${orbView.orb.clipped.join(", ")}`);
  }
  await click("#orbSub");
  orbView = await snap();
  if (!orbView.orb || !orbView.orb.menu.includes(packRecipe().name)) {
    failures.push(`${locale}: idle pack with no files did not list the recipe, shows ${JSON.stringify((orbView.orb || {}).menu)}`);
  }
  const subStay = await evalJson(`(async () => {
    window.__dropMode = "";
    document.getElementById("orbSub").dispatchEvent(new MouseEvent("dblclick", { bubbles: true, cancelable: true }));
    await new Promise((r) => setTimeout(r, 150));
    return {
      orbHidden: document.getElementById("orbShell").classList.contains("hidden"),
      dropMode: window.__dropMode || "",
    };
  })()`);
  if (subStay.orbHidden || subStay.dropMode) {
    failures.push(`${locale}: double-click on the recipe subtitle left the orb: ${JSON.stringify(subStay)}`);
  }
  const orbRestore = await evalJson(`(async () => {
    window.__dropMode = "";
    document.getElementById("orbTitle").dispatchEvent(new MouseEvent("dblclick", { bubbles: true, cancelable: true }));
    await new Promise((r) => setTimeout(r, 150));
    return {
      orbHidden: document.getElementById("orbShell").classList.contains("hidden"),
      appShown: !document.getElementById("appShell").classList.contains("hidden"),
      tab: ui.activeTab,
      dropMode: window.__dropMode || "",
    };
  })()`);
  if (!orbRestore.orbHidden || !orbRestore.appShown || orbRestore.tab !== "pack" || orbRestore.dropMode !== "pack") {
    failures.push(`${locale}: double-click on the orb did not restore the pack tab: ${JSON.stringify(orbRestore)}`);
  }

  const orbHold = boot(locale, {
    miniOrb: true,
    jobs: state.jobs,
    vault: [],
    history: [],
    recipes: [{ ...packRecipe(), password_policy: { type: "prompt_each_time" } }],
    packSources: [{ name: "notes.txt", path: "/tmp/notes.txt", bytes: 10 }],
  });
  await show(orbHold);
  await click("#orbModeBtn");
  await click("#orbModeBtn");
  orbView = await snap();
  failures.push(...problemsFor(`${locale} orb-review`, orbView, orbHold, locale));
  if (orbView.orb) {
    if (!orbView.orb.review) failures.push(`${locale}: paused pack job does not show the Review pill`);
    if (orbView.orb.run !== i18n[locale]["orb.reviewPill"]) failures.push(`${locale}: review pill label is ${JSON.stringify(orbView.orb.run)}`);
    if (orbView.orb.sub !== i18n[locale]["orb.review.password"]) failures.push(`${locale}: review sub is ${JSON.stringify(orbView.orb.sub)}`);
    if (orbView.orb.clipped.length) failures.push(`${locale}: review orb clips at 470x96: ${orbView.orb.clipped.join(", ")}`);
  }
  await click("#orbSub");
  orbView = await snap();
  if (!orbView.orb || !orbView.orb.menu.includes(packRecipe().name)) {
    failures.push(`${locale}: password hold blocked the recipe menu, shows ${JSON.stringify((orbView.orb || {}).menu)}`);
  }
  await click("#orbSub");
  // The Review pill expands onto the pack tab with the password field ready.
  await evalJson(`window.__dropMode = ""`);
  await click("#orbRunBtn");
  const expanded = await evalJson(`(() => ({
    tab: ui.activeTab,
    orbHidden: document.getElementById("orbShell").classList.contains("hidden"),
    appShown: !document.getElementById("appShell").classList.contains("hidden"),
    passwordField: Boolean(document.getElementById("packPassword")),
    dropMode: window.__dropMode || "",
  }))()`);
  if (expanded.tab !== "pack" || !expanded.orbHidden || !expanded.appShown || !expanded.passwordField || expanded.dropMode !== "pack") {
    failures.push(`${locale}: review pill did not expand onto the pack tab with a password field: ${JSON.stringify(expanded)}`);
  }

  const orbWarn = boot(locale, {
    miniOrb: true,
    jobs: [],
    vault: [],
    history: [],
    recipes: [packRecipe()],
    packSources: [{ name: "notes.txt", path: "/tmp/notes.txt", bytes: 10 }],
  });
  await show(orbWarn);
  await click("#orbModeBtn");
  await click("#orbModeBtn");
  await evalJson(`(() => {
    rememberPackPreview({ diagnostics: [{ severity: "warning", message: { key: "pack.failed", vars: {} } }] }, packInputSnapshot(ensurePackDraft()), packSourcesKey());
    renderAll();
    return true;
  })()`);
  orbView = await snap();
  failures.push(...problemsFor(`${locale} orb-warning`, orbView, orbWarn, locale));
  if (!orbView.orb || !orbView.orb.review || orbView.orb.run !== i18n[locale]["orb.reviewPill"]) {
    failures.push(`${locale}: warning diagnostic did not show the Review pill: ${JSON.stringify((orbView.orb || {}).run)}`);
  }
  if (orbView.orb && orbView.orb.sub !== i18n[locale]["orb.review.check"]) {
    failures.push(`${locale}: warning review sub is ${JSON.stringify(orbView.orb.sub)}`);
  }
  await evalJson(`window.__dropMode = ""; window.__packCalls = 0`);
  await click("#orbRunBtn");
  const warned = await evalJson(`(() => ({
    tab: ui.activeTab,
    insp: ui.packInsp,
    orbHidden: document.getElementById("orbShell").classList.contains("hidden"),
    appShown: !document.getElementById("appShell").classList.contains("hidden"),
    dropMode: window.__dropMode || "",
    calls: window.__packCalls || 0,
  }))()`);
  if (warned.tab !== "pack" || warned.insp !== "check" || !warned.orbHidden || !warned.appShown || warned.dropMode !== "pack" || warned.calls !== 0) {
    failures.push(`${locale}: warning Review pill did not expand onto the pack check: ${JSON.stringify(warned)}`);
  }

  const orbMixed = boot(locale, {
    miniOrb: true,
    jobs: state.jobs,
    vault: [],
    history: [],
    recipes: [packRecipe()],
    settings: settings(locale, { orb_drop_mode: "pack" }),
    pendingMixedDrop: { count: 3 },
  });
  await show(orbMixed);
  orbView = await snap();
  failures.push(...problemsFor(`${locale} orb-mixed`, orbView, orbMixed, locale));
  if (orbView.orb) {
    if (orbView.orb.browse !== i18n[locale]["orb.mixedUnveil"]) failures.push(`${locale}: mixed-drop unveil button is ${JSON.stringify(orbView.orb.browse)}`);
    if (orbView.orb.run !== i18n[locale]["orb.mixedPack"]) failures.push(`${locale}: mixed-drop pack button is ${JSON.stringify(orbView.orb.run)}`);
    if (!orbView.orb.sub.includes(i18n[locale]["pack.mixedDrop"].replaceAll("{count}", "3"))) {
      failures.push(`${locale}: mixed-drop orb sub does not count the drop`);
    }
    if (orbView.orb.clipped.length) failures.push(`${locale}: mixed-drop orb clips at 470x96: ${orbView.orb.clipped.join(", ")}`);
  }
  await click("#orbSub");
  orbView = await snap();
  if ((orbView.orb && orbView.orb.menu.length) || await evalJson(`ui.orbRecipeMenu === true`)) {
    failures.push(`${locale}: mixed drop opened the recipe menu`);
  }

  await send("Emulation.clearDeviceMetricsOverride");

  const shellVisibility = () => evalJson(`(() => ({
    appHidden: document.getElementById("appShell").classList.contains("hidden"),
    orbHidden: document.getElementById("orbShell").classList.contains("hidden"),
  }))()`);
  const shellView = await shellVisibility();
  if (!shellView.appHidden || shellView.orbHidden) {
    failures.push(`${locale}: orb boot did not hide #appShell`);
  }
  // A pack arrival clears the Rust orb flag and sends focus_tab. The page
  // must re-read boot state, not render chrome from the stale miniOrb: true.
  await evalJson(`(() => {
    window.pywebview.api.get_bootstrap_state = async () => Object.assign(${JSON.stringify(orb)}, { miniOrb: false });
    return true;
  })()`);
  await evalJson(`window.__unveilEvent("focus_tab", { tab: "pack" })`);
  const revealedView = await shellVisibility();
  if (revealedView.appHidden) failures.push(`${locale}: focus_tab after the orb flag cleared left #appShell hidden`);
  if (!revealedView.orbHidden) failures.push(`${locale}: focus_tab after the orb flag cleared left #orbShell visible`);

  const noSaved = boot(locale, {
    vault: [],
    jobs: [job({ id: "lock0", status: "locked", title: "secret.zip", headerEncrypted: false, members: [], statusMessage: { key: "msg.passwordRequired", vars: {} } })],
  });
  await show(noSaved);
  await click('[data-nav="queue"]');
  await click('[data-select-job="lock0"]');
  view = await snap();
  failures.push(...problemsFor(`${locale} locked-none-saved`, view, noSaved, locale));
  if (!view.text.includes(i18n[locale]["insp.lockedEnter"])) failures.push(`${locale}: locked archive with no saved passwords does not ask for a password`);
  if (view.text.includes(i18n[locale]["insp.lockedBodySub"])) failures.push(`${locale}: locked archive with no saved passwords says none matched`);

  const readyOnly = boot(locale, {
    jobs: [job({ id: "go1", status: "ready", title: "busy.zip", members: [member("readme.txt")] })],
  });
  await show(readyOnly);
  await click('[data-nav="queue"]');
  await click('[data-filter="ready"]');
  await click("#btnExtractAll");
  view = await snap();
  if (view.activeFilter !== "all") failures.push(`${locale}: unzip left the filter on ${view.activeFilter}`);
  if (!view.progress) failures.push(`${locale}: extracting job hid its progress bar`);
  if (!(view.cards.go1 || "").includes("busy.zip")) failures.push(`${locale}: extracting job left the screen`);
  if (view.text.includes(i18n[locale]["queue.emptyTitle"])) failures.push(`${locale}: unzip said there are no files`);
  await click('[data-filter="done"]');
  view = await snap();
  if (view.text.includes(i18n[locale]["queue.emptyTitle"])) failures.push(`${locale}: empty filter says there are no files`);
  if (!view.text.includes(i18n[locale]["queue.filterEmptyTitle"])) failures.push(`${locale}: empty filter is not described as empty`);

  if (locale === "zh_TW" || locale === "en_US") {
    await show(state);
    await openCompressStage(locale);
    const shot = await send("Page.captureScreenshot", { format: "png" });
    const path = join(proofDir, `${locale}.png`);
    writeFileSync(path, Buffer.from(shot.result.data, "base64"));
    shots[locale] = path;
  }
}

ws.close();
chrome.kill();

if (failures.length) {
  console.error(failures.join("\n"));
  process.exit(1);
}
console.log("verify_ui_i18n: ok");
console.log(shots.zh_TW);
console.log(shots.en_US);
console.log(shots["zh_TW-orb"]);
console.log(shots["en_US-orb"]);
