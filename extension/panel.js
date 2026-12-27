import {
  backendUrl, explain, findings as loadFindings, normalizeBackend, ready,
  removeWorkaround, saveWorkaround,
} from "./lib/backend.js";
import { parseRepositoryUrl } from "./lib/github.js";
import { reviewRepository } from "./lib/review.js";

const $ = (id) => document.getElementById(id);
let target = null;
let busy = false;

/** Build an element. Text is always set as text, never parsed as HTML. */
function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === null || value === undefined) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "class") node.className = value;
    else node[key] = value;
  }
  node.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}
function link(url, text) {
  const safe = typeof url === "string" && url.startsWith("https://");
  return safe ? el("a", { href: url, target: "_blank", rel: "noreferrer" }, text) : el("span", {}, text);
}
/** replaceChildren that skips absent parts, as el() does. */
const fill = (node, ...children) =>
  node.replaceChildren(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
const say = (text) => { $("status").textContent = text; };

// ------------------------------------------------------------------ rendering

const CHECK = { pass: ["good", "Passed"], fail: ["bad", "Failed"], unknown: ["warn", "Not known"] };
const checkList = (checks) => el("ul", { class: "checks" }, checks.map((c) =>
  el("li", {}, el("span", { class: CHECK[c.status][0] }, CHECK[c.status][1]), ` ${c.detail}`)));

function command(text) {
  const button = el("button", { type: "button", onclick: async () => {
    await navigator.clipboard.writeText(text);
    button.textContent = "Copied";
    setTimeout(() => { button.textContent = "Copy"; }, 1500);
  } }, "Copy");
  return el("div", { class: "command" }, el("code", {}, text), button);
}

function pathList(detail) {
  return el("ol", { class: "path" },
    el("li", {}, "Your project"),
    detail.path.map((step) => el("li", {},
      el("code", {}, `${step.name} ${step.version || "(version unknown)"}`),
      step.requested ? el("span", { class: "muted" }, ` requested as ${step.requested}`) : null)));
}

function remedySection(remedy) {
  const label = remedy.kind === "unresolved" ? "No fix found yet"
    : remedy.validated ? "What to change" : "What to change (not fully checked)";
  return [
    el("h4", {}, label),
    el("p", {}, remedy.summary),
    remedy.command && command(remedy.command),
    remedy.checks.length
      ? el("details", {}, el("summary", {}, "Checks"), checkList(remedy.checks)) : null,
  ];
}

function explanationSection(result) {
  const cited = result.citations.map((c) =>
    el("li", {}, `${c.id}: `, link(c.source_url, c.title), ` (${c.source_name})`));
  return el("div", { class: "explanation" },
    el("p", { class: "muted" }, result.mode === "generated"
      ? `Written by ${result.model.name} from the sources below`
      : "The model was not used; this is the stored evidence"),
    el("p", {}, result.text),
    result.workaround && el("p", {}, `Workaround: ${result.workaround}`),
    result.conditions.length
      ? [el("h4", {}, "Confirm yourself"), el("ul", {}, result.conditions.map((c) => el("li", {}, c)))]
      : null,
    result.action === "upgrade" ? el("p", {},
      `Suggested: ${result.package || "?"} ${result.version || ""} `,
      el("span", { class: result.action_validated ? "good" : "bad" },
        result.action_validated ? "passed every check" : "did not pass the checks")) : null,
    !result.action_validated && result.checks.length ? checkList(result.checks) : null,
    result.warnings.map((w) => el("p", { class: "warn" }, w)),
    cited.length ? [el("h4", {}, "Sources"), el("ul", {}, cited)] : null);
}

function workaroundForm(finding) {
  const field = (name, label, type = "text") => {
    const id = `${name}-${finding.id}`;
    return [el("label", { htmlFor: id }, label),
      el("input", { id, name, type, required: true, minLength: 5 })];
  };
  const message = el("p", { class: "bad", role: "alert" });
  return el("details", {}, el("summary", {}, "Record a workaround"),
    el("form", { onsubmit: async (event) => {
      event.preventDefault();
      try {
        await saveWorkaround(finding.id, Object.fromEntries(new FormData(event.target)));
        await refresh();
      } catch (error) { message.textContent = error.message; }
    } },
    field("note", "What you did"),
    field("condition", "What must stay true for it to work"),
    field("source_url", "Link to the vendor's instructions", "url"),
    el("div", { class: "row" }, el("button", {}, "Save workaround")), message));
}

function findingCard(finding) {
  const { detail } = finding;
  const closed = finding.state === "closed";
  const affected = finding.decision === "affected";
  const output = el("div");
  const explainButton = el("button", { type: "button", onclick: async () => {
    explainButton.disabled = true;
    explainButton.textContent = "Reading the evidence…";
    try {
      output.replaceChildren(explanationSection(await explain(finding.id)));
    } catch (error) {
      output.replaceChildren(el("p", { class: "bad" }, error.message));
    }
    explainButton.disabled = false;
    explainButton.textContent = "Explain again";
  } }, "Explain with sources");

  const head = [
    el("h3", {}, `${finding.package} ${finding.version || ""}`),
    el("div", { class: "tags" },
      closed ? el("span", { class: "good" }, "Closed")
        : el("span", { class: affected ? "bad" : "warn" }, affected ? "Affected" : "Cannot tell yet"),
      finding.state === "mitigated" && el("span", { class: "warn" }, "Workaround in place"),
      detail.severity && el("span", {}, `${detail.severity.toLowerCase()} severity`),
      detail.in_kev && el("span", { class: "bad" }, "Known to be exploited"),
      detail.dev && el("span", { class: "muted" }, "Development only"),
      link(detail.references[0], detail.cve_ids[0] || finding.advisory_key)),
  ];
  if (closed) return el("article", { class: "finding" }, head, el("p", {}, finding.last_change));
  return el("article", { class: "finding" }, head,
    detail.summary && el("p", {}, detail.summary),
    pathList(detail),
    el("p", { class: "muted" }, detail.intervals.length
      ? `Affected versions: ${detail.intervals.join(", ")}` : detail.reason),
    el("p", { class: "muted" }, finding.last_change),
    remedySection(detail.remedy),
    finding.workaround && [
      el("h4", {}, "Recorded workaround"),
      el("p", {}, finding.workaround.note),
      el("p", { class: "muted" }, `Holds only while: ${finding.workaround.condition} `,
        link(finding.workaround.source_url, "Source")),
    ],
    el("div", { class: "row" }, explainButton,
      finding.state === "mitigated" && el("button", { type: "button", onclick: async () => {
        try { await removeWorkaround(finding.id); await refresh(); }
        catch (error) { say(error.message); }
      } }, "Remove workaround")),
    finding.state === "open" && workaroundForm(finding),
    output);
}

const PAGE = 25;
/** The first cards, then a button that adds the next ones. */
function paged(items) {
  const cards = items.slice(0, PAGE).map(findingCard);
  const rest = items.slice(PAGE);
  if (!rest.length) return cards;
  const more = el("button", { type: "button", onclick: () => {
    const next = paged(rest);
    more.replaceWith(...next);
    next[0].querySelector("button, a")?.focus();
  } }, `Show ${Math.min(PAGE, rest.length)} more of ${rest.length}`);
  return [...cards, more];
}

function renderFindings(list) {
  const current = list.filter((f) => f.state !== "closed");
  const closed = list.filter((f) => f.state === "closed");
  const groups = new Map();
  for (const finding of current) {
    groups.set(finding.file_path, [...(groups.get(finding.file_path) || []), finding]);
  }
  $("findings").replaceChildren(
    ...[...groups].map(([file, items]) => el("section", {}, el("h2", {}, file), ...paged(items))),
    ...(closed.length ? [el("details", {}, el("summary", {}, `Closed findings (${closed.length})`),
      closed.map(findingCard))] : []));
}

function renderSummary(review) {
  const current = review.findings.filter((f) => f.state !== "closed");
  const affected = current.filter((f) => f.decision === "affected");
  const undetermined = current.length - affected.length;
  const copies = new Set(affected.map((f) => `${f.file_path}|${f.path_key}`)).size;
  const checked = review.files.reduce((n, f) => n + f.instance_count, 0);
  const unchecked = [...review.skipped,
    ...review.files.flatMap((f) => f.not_checked.map((n) => ({ ...n, entry: `${f.file_path}: ${n.entry}` })))];
  let title;
  if (!review.files.length) title = "No supported dependency files were checked";
  else if (copies) title = `${copies} installed ${copies === 1 ? "copy needs" : "copies need"} a change`;
  else if (undetermined || unchecked.length) title = "No confirmed matches, but some entries are undecided";
  else title = "No known affected versions found";
  const changes = Object.entries(review.changes).map(([name, n]) => `${n} ${name}`).join(", ");
  $("summary").hidden = false;
  fill($("summary"),
    el("strong", {}, title),
    review.files.length ? el("p", {}, `${checked} packages in ${review.files.length} file(s), `
      + `${affected.length} confirmed finding(s), ${undetermined} undecided.`)
      : el("p", {}, "Supported: package-lock.json, package.json and requirements.txt."),
    changes ? el("p", { class: "muted" }, `Since the last review: ${changes}.`) : null);
  $("unchecked").hidden = !unchecked.length;
  $("unchecked").firstElementChild.textContent = `Not checked (${unchecked.length})`;
  $("unchecked").lastElementChild.replaceChildren(
    ...unchecked.slice(0, 100).map((u) => el("li", {}, el("code", {}, u.entry), ` ${u.reason}`)));
}

// -------------------------------------------------------------------- actions

async function refresh() {
  if (target) renderFindings(await loadFindings(target.repository));
}

async function runReview() {
  if (!target || busy) return;
  const started = target;
  busy = true;
  $("review").disabled = true;
  try {
    const review = await reviewRepository(started, say);
    if (target?.repository !== started.repository) return; // the user moved on
    $("revision").textContent = `Revision ${review.revision.slice(0, 12)} (${review.label})`;
    renderSummary(review);
    renderFindings(review.findings);
    say("");
  } catch (error) {
    say(error.message);
  } finally {
    busy = false;
    $("review").disabled = !target;
  }
}

async function follow(url) {
  const next = parseRepositoryUrl(url || "");
  if (next?.repository === target?.repository && next?.refPath === target?.refPath) return;
  const sameRepository = next && next.repository === target?.repository;
  target = next;
  $("repository").textContent = next ? next.repository : "Open a GitHub repository to review it";
  $("review").disabled = !next || busy;
  $("watch-label").hidden = !next;
  if (sameRepository) return;
  $("revision").textContent = "";
  $("summary").hidden = true;
  $("unchecked").hidden = true;
  $("findings").replaceChildren();
  say("");
  if (!next) return;
  const { watched = [] } = await chrome.storage.local.get("watched");
  $("watch").checked = watched.includes(next.repository);
  try {
    const stored = await loadFindings(next.repository);
    if (target !== next || !stored.length) return;
    renderFindings(stored);
    say("Showing the last review.");
  } catch (error) { say(error.message); }
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  await follow(tab?.url);
}

$("review").addEventListener("click", runReview);
$("watch").addEventListener("change", async (event) => {
  const { watched = [] } = await chrome.storage.local.get("watched");
  const others = watched.filter((r) => r !== target.repository);
  await chrome.storage.local.set({
    watched: event.target.checked ? [...others, target.repository] : others,
  });
});
$("settings").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await chrome.storage.local.set({ backend: normalizeBackend($("backend").value) });
    await ready();
    $("settings-status").textContent = "Connected.";
  } catch (error) { $("settings-status").textContent = error.message; }
});
$("backend").value = await backendUrl();

const pinned = new URLSearchParams(location.search).get("url"); // open one page in a normal tab
if (pinned) {
  await follow(pinned);
} else {
  chrome.tabs.onActivated.addListener(activeTab);
  chrome.tabs.onUpdated.addListener((_id, change, tab) => {
    if (change.url && tab.active) activeTab();
  });
  await activeTab();
}
