"use strict";

const byId = (id) => document.getElementById(id);
const login = byId("login");
const dashboard = byId("dashboard");
const filters = byId("filters");
const results = byId("results");
const pagination = byId("pagination");
const signIn = byId("sign-in");
const tokenField = byId("token");
const views = {
  overview: ["Overview", "Recent retained security activity and database availability."],
  observations: ["Observations", "Suspicious log observations by descending record ID. Timestamps show ingestion in UTC."],
  decisions: ["Response Decisions", "Recorded policy decisions and simulations. Actual firewall enforcement is unavailable."],
  notifications: ["Notifications", "Retained queue and delivery outcomes. Live delivery status is unavailable. Provider acceptance does not confirm human receipt."],
  health: ["System Health", "Readability and latest recorded activity. An empty history cannot establish system safety."],
};
const filterLabels = {rule_family: "Rule family", outcome: "Simulation outcome", state: "Delivery state"};
const terms = {
  ssh_authentication: "SSH authentication", web_sql_injection: "Web SQL injection",
  web_directory_traversal: "Web directory traversal", openssh: "OpenSSH", web_access: "Web access",
  sql_injection_attempt: "SQL injection attempt", ssh_failed_password: "SSH failed password",
  provider_accepted: "Provider accepted", simulated: "Simulated", not_run: "Not run",
  uncertain: "Uncertain", pending: "Pending", attempted: "Attempted",
};
const tones = {readable: "good", reachable: "good", provider_accepted: "good", pending: "warning", uncertain: "warning", unavailable: "warning"};
const columns = {
  observations: ["ID", "Ingested (UTC)", "Detection", "Source address", "Log source"],
  decisions: ["Observation", "Decided (UTC)", "Detection / source", "Decision / mode", "Simulation", "Reason / threshold"],
  notifications: ["Intent", "Detection", "Delivery state", "Attempts", "Created / updated (UTC)", "Next attempt (UTC)"],
};
const pageSize = 25;
let view = "overview";
let filterOptions = {};
let pages = {};
let revision = 0;
let request;
let expiryTimer;
let expiresAt = 0;
let sessionAction = false;
let logoutPending = false;
let visit = 0;

function node(tag, value, className) {
  const el = document.createElement(tag);
  if (value !== undefined) el.textContent = value;
  if (className) el.className = className;
  return el;
}

function label(value) {
  if (value == null) return "Unavailable";
  if (Object.hasOwn(terms, value)) return terms[value];
  const text = value.replaceAll("_", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function stamp(value) {
  return value == null ? "Unavailable" : value.replace("T", " ").replace(/\+00:00$/, "");
}

async function api(path, {method = "GET", body, signal} = {}) {
  const headers = {"X-Cybekon-Session": "1"};
  if (body !== undefined) headers["Content-Type"] = "text/plain";
  const timeout = AbortSignal.timeout(7000);
  const response = await fetch(`/api/v1/${path}`, {
    method, headers, body, signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    mode: "same-origin", credentials: "same-origin", cache: "no-store", redirect: "error",
  });
  const data = JSON.parse(await response.text(), (key, value, context) => {
    // Keep 64-bit SQLite IDs exact, including the cursor sent back to the API.
    if (typeof value !== "number" || Number.isSafeInteger(value)) return value;
    if (context?.source) return context.source;
    throw new Error("This browser cannot read the record ID exactly.");
  });
  if (!response.ok) throw Object.assign(new Error(data.error), {status: response.status});
  return data;
}

function status(id, message, error = false) {
  byId(id).textContent = message;
  byId(id).classList.toggle("error", error);
}

function closeView(message = "", focus = true) {
  clearTimeout(expiryTimer);
  request?.abort();
  expiresAt = 0;
  pages = {};
  filterOptions = {};
  results.replaceChildren();
  filters.replaceChildren();
  status("view-status", "");
  dashboard.hidden = true;
  byId("startup").hidden = true;
  login.hidden = false;
  tokenField.value = "";
  status("login-status", message);
  if (focus) (logoutPending ? signIn : tokenField).focus();
}

function expire() {
  closeView("Your session ended. Sign in again to continue.");
}

async function openSession(currentVisit) {
  const session = await api("session");
  if (currentVisit !== visit) return;
  expiresAt = Date.now() + session.expires_in * 1000;
  expiryTimer = setTimeout(expire, session.expires_in * 1000);
  filterOptions = session.filters;
  for (const name of Object.keys(filterOptions)) pages[name] = {values: {}, cursors: [null], next: null};
  byId("startup").hidden = true;
  login.hidden = true;
  dashboard.hidden = false;
  selectView("overview");
}

async function restoreSession() {
  const currentVisit = visit;
  byId("startup").hidden = false;
  try {
    await openSession(currentVisit);
  } catch (error) {
    if (currentVisit !== visit) return;
    const message = error.status === 401 ? "" : "Could not reach the local session service. Check the API and try again.";
    closeView(message, false);
  }
}

byId("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (sessionAction) return;
  if (logoutPending) {
    await signOut();
    return;
  }
  const token = tokenField.value.trim();
  tokenField.value = "";
  if (!/^[0-9a-f]{64}$/.test(token)) {
    status("login-status", "Enter the 64-character lowercase hexadecimal access token.", true);
    tokenField.focus();
    return;
  }
  sessionAction = true;
  signIn.disabled = true;
  status("login-status", "Signing in…");
  let issued = false;
  const currentVisit = visit;
  try {
    await api("session/login", {method: "POST", body: token});
    issued = true;
    if (currentVisit === visit) await openSession(currentVisit);
  } catch (error) {
    if (currentVisit !== visit) return;
    let message = "Sign-in failed. Check that the local API and credential file are available.";
    if (error.status === 401) message = issued ?
      "The browser did not accept the secure loopback session cookie. Check its cookie settings and use a supported browser." :
      "The access token was rejected.";
    if (error.message === "session_capacity") message = "All local sessions are in use. Sign out of another session or wait for it to expire.";
    status("login-status", message, true);
    tokenField.focus();
  } finally {
    sessionAction = false;
    signIn.disabled = false;
  }
});

async function signOut() {
  if (sessionAction) return;
  sessionAction = true;
  logoutPending = true;
  tokenField.disabled = true;
  signIn.disabled = true;
  signIn.textContent = "Retry sign out";
  closeView("Signing out…", false);
  try {
    await api("session/logout", {method: "POST"});
    logoutPending = false;
    tokenField.disabled = false;
    signIn.textContent = "Sign in";
    status("login-status", "Signed out.");
    tokenField.focus();
  } catch {
    status("login-status", "Sign-out could not be confirmed. Retry once the local API is available.", true);
  } finally {
    sessionAction = false;
    signIn.disabled = false;
    if (logoutPending) signIn.focus();
  }
}

function selectView(name) {
  view = name;
  const [title, description] = views[name];
  byId("view-title").textContent = title;
  byId("view-description").textContent = description;
  for (const button of byId("navigation").querySelectorAll("button")) {
    if (button.dataset.view === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  filters.replaceChildren();
  filters.hidden = !pages[name];
  if (pages[name]) {
    for (const [key, choices] of Object.entries(filterOptions[name])) {
      const wrapper = node("div", undefined, "filter");
      const caption = node("label", filterLabels[key]);
      const select = node("select");
      select.id = `filter-${key}`;
      select.name = key;
      caption.htmlFor = select.id;
      select.add(new Option("All", ""));
      for (const choice of choices) select.add(new Option(label(choice), choice));
      select.value = pages[name].values[key] || "";
      wrapper.append(caption, select);
      filters.append(wrapper);
    }
  }
  byId("view-title").focus();
  refresh();
}

function summary(entries, className = "summary") {
  const list = node("dl", undefined, className);
  for (const [name, value, tone] of entries) {
    const entry = node("div");
    entry.append(node("dt", name), node("dd", value, tone));
    list.append(entry);
  }
  results.append(list);
}

function table(caption, headings, rows) {
  const wrapper = node("div", undefined, "table-scroll");
  wrapper.setAttribute("role", "region");
  wrapper.setAttribute("aria-label", caption);
  wrapper.tabIndex = 0;
  const grid = node("table");
  grid.append(node("caption", caption));
  const header = grid.createTHead().insertRow();
  for (const heading of headings) {
    const cell = node("th", heading);
    cell.scope = "col";
    header.append(cell);
  }
  const body = grid.createTBody();
  for (const row of rows) {
    const line = body.insertRow();
    row.forEach(([value, detail, tone], index) => {
      const cell = node(index ? "td" : "th", value ?? "Unavailable", tone);
      if (!index) cell.scope = "row";
      if (detail) cell.append(node("span", detail, "detail"));
      line.append(cell);
    });
  }
  wrapper.append(grid);
  results.append(wrapper);
}

const rowFor = {
  observations: (item) => [
    [item.id, null, "numeric"], [stamp(item.ingested_at), null, "numeric"],
    [label(item.rule), label(item.rule_family)], [item.source_address, null, "numeric"], [label(item.log_source)],
  ],
  decisions: (item) => [
    [item.observation_id, null, "numeric"], [stamp(item.decided_at), null, "numeric"],
    [label(item.rule_family), item.source_address ?? "Source unavailable"],
    [label(item.decision), label(item.mode)], [label(item.outcome)],
    [label(item.reason), item.threshold == null ? "Threshold unavailable" :
      `${item.observation_count ?? "Unavailable"} observed · threshold ${item.threshold} in ${item.window_seconds ?? "unknown"} s`],
  ],
  notifications: (item) => [
    [item.id, item.observation_id == null ? "Observation unavailable" : `Observation ${item.observation_id}`],
    [label(item.rule_family)], [label(item.state), item.failure_category && label(item.failure_category), tones[item.state]],
    [item.attempts, null, "numeric"], [stamp(item.created_at), `Updated ${stamp(item.updated_at)}`, "numeric"],
    [stamp(item.next_attempt_at), null, "numeric"],
  ],
};

function renderPage(name, page, data) {
  const count = data.items.length;
  page.next = data.next_before_id;
  const range = page.cursors.at(-1) === null ? "Newest retained range" : "Older retained range";
  status("view-status", `${range} · ${count} ${count === 1 ? "record" : "records"} on this page`);
  if (count) {
    results.append(node("p", "Scroll the table to see all columns.", "table-tip"));
    table(views[name][0], columns[name], data.items.map(rowFor[name]));
  } else {
    const filtered = Object.values(page.values).some(Boolean);
    const message = page.next !== null ? "No records match in this range. Choose Older to keep looking." :
      filtered ? "No matching retained records in this range." : "No retained records in this range.";
    results.append(node("p", message, "empty"));
  }
}

function renderHealth(health) {
  summary([
    ["Local API", "Reachable", tones.reachable], ["Database", label(health.database), tones[health.database]],
    ["SQLite schema", health.schema_version ?? "Unavailable"], ["Monitor liveness", label(health.monitor_liveness)],
    ["Live provider health", label(health.live_provider_health)], ["Actual firewall enforcement", label(health.firewall_enforcement)],
  ], "summary health-summary");
}

function renderActivity(name, health, latest, observations) {
  const {latest_observation: observation, latest_decision: decision, latest_notification: notification} = latest;
  if (name === "health") renderHealth(health);
  else summary([
    ["Observations in newest retained page", observations.next_before_id === null ? observations.items.length : `${pageSize}+`],
    ["Latest recorded decision", decision ? label(decision.decision) : "No retained record"],
    ["Latest recorded notification", notification ? label(notification.state) : "No retained record", tones[notification?.state]],
    ["Database", label(health.database), tones[health.database]],
  ]);
  if (name === "overview") {
    results.append(node("p", "The observation count checks the newest 25 retained records. No time window or lifetime total is available. Monitor liveness is unknown.", "muted"));
  }
  const activity = [
    ["Observation", observation, observation?.ingested_at, observation && label(observation.rule)],
    ["Response decision", decision, decision?.decided_at, decision && `${label(decision.decision)} · ${label(decision.outcome)}`],
    ["Notification", notification, notification?.updated_at, notification && label(notification.state)],
  ];
  table("Latest retained activity", ["History", "Recorded activity", "Timestamp (UTC)"], activity.map(
    ([kind, item, time, detail]) => [[kind], [detail ?? "No retained record"], [item ? stamp(time) : "—", null, "numeric"]],
  ));
}

function pageButtons(page, busy) {
  pagination.hidden = !page;
  byId("first").setAttribute("aria-disabled", busy || !page || page.cursors.at(-1) === null);
  byId("previous").setAttribute("aria-disabled", busy || !page || page.cursors.length === 1);
  byId("next").setAttribute("aria-disabled", busy || !page || page.next === null);
}

async function refresh() {
  revision += 1;
  results.replaceChildren();
  results.setAttribute("aria-busy", "true");
  status("view-status", "Loading…");
  pageButtons(pages[view], true);
  if (request) return;

  // Keep only the newest queued view while the single-connection server is answering.
  let requestedRevision;
  do {
    requestedRevision = revision;
    const name = view;
    const page = pages[name];
    request = new AbortController();
    const options = {signal: request.signal};
    const current = () => !dashboard.hidden && requestedRevision === revision;
    try {
      if (page) {
        const query = new URLSearchParams({limit: pageSize});
        const cursor = page.cursors.at(-1);
        if (cursor !== null) query.set("before_id", cursor);
        for (const [key, value] of Object.entries(page.values)) if (value) query.set(key, value);
        const data = await api(`${name}?${query}`, options);
        if (current()) renderPage(name, page, data);
      } else {
        const health = await api("health", options);
        if (!current()) continue;
        const latest = await api("overview", options);
        if (!current()) continue;
        const observations = name === "overview" ? await api(`observations?limit=${pageSize}`, options) : null;
        if (current()) {
          status("view-status", "Snapshot loaded · Refresh for current retained state");
          renderActivity(name, health, latest, observations);
        }
      }
    } catch (error) {
      if (error.status === 401 && !dashboard.hidden) {
        expire();
      } else if (error.message === "credential_unavailable" && !dashboard.hidden) {
        closeView("The local credential file is unavailable. Sign in again when it has been restored.");
      } else if (current()) {
        if (page) page.next = null;
        const stateUnavailable = error.message === "state_unavailable";
        status("view-status", stateUnavailable ? "The retained database is unavailable or busy. Try Refresh." :
          "Could not load this view. Check the local API and try Refresh.", true);
        if (name === "health" && stateUnavailable) renderHealth({database: "unavailable", monitor_liveness: "unknown"});
      }
    } finally {
      request = undefined;
      if (current()) {
        results.setAttribute("aria-busy", "false");
        pageButtons(page, false);
      }
    }
  } while (!dashboard.hidden && requestedRevision !== revision);
}

byId("navigation").addEventListener("click", (event) => {
  const target = event.target.closest("button[data-view]");
  if (target && target.dataset.view !== view) selectView(target.dataset.view);
});
filters.addEventListener("submit", (event) => event.preventDefault());
filters.addEventListener("change", (event) => {
  const page = pages[view];
  page.values[event.target.name] = event.target.value;
  page.cursors = [null];
  refresh();
});
pagination.addEventListener("click", (event) => {
  const button = event.target.closest("button");
  if (!button || button.getAttribute("aria-disabled") === "true") return;
  const page = pages[view];
  if (button.id === "first") page.cursors = [null];
  else if (button.id === "previous") page.cursors.pop();
  else {
    // Keep at most 32 recent cursor positions. Newest always clears the history.
    if (page.cursors.length === 32) page.cursors.shift();
    page.cursors.push(page.next);
  }
  refresh();
});
byId("refresh").addEventListener("click", refresh);
byId("sign-out").addEventListener("click", signOut);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && expiresAt && Date.now() >= expiresAt) expire();
});
window.addEventListener("pagehide", () => {
  visit += 1;
  if (!dashboard.hidden) closeView("", false);
  tokenField.value = "";
});
window.addEventListener("pageshow", (event) => {
  if (event.persisted && !logoutPending) restoreSession();
});
restoreSession();
