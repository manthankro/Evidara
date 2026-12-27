const $ = (selector) => document.querySelector(selector);
const reportSection = $("#report-section");
const reportError = $("#report-error");
const findingsRoot = $("#findings");
const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
// Partial/provisional state is computed server-side (analyst coverage) and
// delivered as report.partial — a single source of truth, no duplicated list.
let reportLoadVersion = 0;
let bookingVersion = 0;
let unlockCode = null;
let toastTimer = null;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function chip(text, kind) { return el("span", `chip ${kind}`, text); }

function toast(text) {
  const box = $("#toast");
  box.textContent = text;
  box.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { box.hidden = true; }, 2600);
}

function say(node, text, isError = false) {
  node.textContent = text;
  node.classList.toggle("error", isError);
}

/* ---------- tabs ---------- */
const tabs = [$("#tab-site"), $("#tab-code")];
function selectTab(tab) {
  tabs.forEach((item) => {
    const active = item === tab;
    item.setAttribute("aria-selected", String(active));
    item.tabIndex = active ? 0 : -1;
    $("#" + item.getAttribute("aria-controls")).hidden = !active;
  });
}
tabs.forEach((tab, index) => {
  tab.addEventListener("click", () => selectTab(tab));
  tab.addEventListener("keydown", (event) => {
    if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
    const next = tabs[(index + (event.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
    selectTab(next);
    next.focus();
  });
});

/* ---------- report ---------- */
function renderFinding(item) {
  const card = el("article", `finding ${item.severity}${item.locked ? " is-locked" : ""}`);
  const chips = el("div", "chips");
  chips.append(chip(item.severity, item.severity));
  chips.append(item.locked ? chip("Locked", "locked") : chip(`${item.confidence} confidence`, "proof"));
  card.append(chips, el("h4", "", item.title), el("p", "", item.explanation));
  if (!item.locked) {
    const fix = el("div", "fix");
    fix.append(el("strong", "", "What to do"), el("span", "", item.fix));
    card.append(fix, el("p", "owner", `Best next contact: ${item.owner}`));
  }
  return card;
}

function renderAnalysis(analysis) {
  const box = $("#analyst");
  if (!analysis) { box.hidden = true; return; }
  box.hidden = false;
  const lang = $("#analyst-lang");
  const risk = $("#risk-badge");
  risk.className = `risk ${analysis.risk_level}`;
  risk.textContent = `${analysis.risk_level} risk`;
  const draw = () => {
    const hi = lang.value === "hi";
    $("#analyst-headline").textContent = hi ? analysis.headline_hi : analysis.headline_en;
    $("#analyst-summary").replaceChildren(...(hi ? analysis.summary_hi : analysis.summary_en).map((line) => el("p", "", line)));
  };
  lang.value = "en";
  lang.onchange = draw;
  draw();
  $("#analyst-fix").replaceChildren(...analysis.fix_first.map((step) => {
    const item = el("li");
    const body = el("div");
    const chips = el("div", "chips");
    chips.append(chip(step.severity, step.severity), chip(`${step.confidence} confidence`, "proof"), chip(step.effort, "info"));
    body.append(el("strong", "", step.title), chips, el("p", "owner", `Next contact: ${step.owner}`));
    item.append(el("span", "rank", String(step.rank)), body);
    return item;
  }));
  $("#analyst-notes").textContent = [...analysis.coverage.notes.map((note) => `Not fully checked: ${note.replace(/\.$/, "")}.`), ...analysis.limits].join(" ");
}

async function showBooking(domain, report) {
  const version = ++bookingVersion;
  const link = $("#book-link");
  link.hidden = true;
  try {
    const { booking_email: email } = await (await fetch("/api/config")).json();
    if (version !== bookingVersion || !email) return;
    // The report ID is sent only for locked reports, so the operator can issue the unlock code.
    const body = report.locked ? `Report ID: ${report.id}` : "";
    link.href = `mailto:${email}?subject=${encodeURIComponent(`Audit request: ${domain}`)}&body=${encodeURIComponent(body)}`;
    link.hidden = false;
  } catch { /* The report still works without booking. */ }
}

function renderReport(report) {
  reportError.hidden = true;
  document.title = `${report.domain} report — Evidara`;
  $("#report-title").textContent = report.domain;
  $("#report-meta").textContent = `Scanned ${new Date(report.created_at).toLocaleString()} · Link expires ${new Date(report.expires_at).toLocaleDateString()}`;
  const incomplete = report.partial ?? report.analysis?.coverage?.partial ?? false;
  $("#score").textContent = report.score;
  $("#grade-label").textContent = `${incomplete ? "Provisional grade" : "Grade"} ${report.grade}`;
  const ring = $("#score-ring");
  ring.dataset.grade = String(report.grade).toLowerCase();
  ring.style.setProperty("--pct", String(report.score));
  const count = report.findings.length;
  $("#finding-count").textContent = count === 0 ? "No findings" : `${count} finding${count === 1 ? "" : "s"}`;

  // Downloads rely on the HttpOnly unlock cookie (no secret in the URL).
  $("#export-link").href = `/api/scans/${report.id}/export.json`;
  $("#pdf-link").href = `/api/scans/${report.id}/export.pdf`;
  $("#export-link").hidden = Boolean(report.locked);
  $("#pdf-link").hidden = Boolean(report.locked);

  const unlock = $("#unlock-box");
  unlock.hidden = !report.locked;
  if (report.locked) {
    $("#unlock-text").textContent = `You can see the top ${report.free_issue_count} issues in full. ${report.locked_count} more finding${report.locked_count === 1 ? " is" : "s are"} locked. Book the full audit, then enter the code we send you.`;
    say($("#unlock-error"), report.unlock_invalid ? "That code did not match this report." : "", true);
    $("#unlock-form").onsubmit = async (event) => {
      event.preventDefault();
      const code = $("#unlock-code").value.trim();
      if (!code) return;
      try {
        const response = await fetch(`/api/scans/${encodeURIComponent(report.id)}/unlock`, {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code }),
        });
        if (response.ok) {
          unlockCode = null;
          location.hash = `report=${report.id}`;
        } else {
          say($("#unlock-error"), response.status === 429
            ? "Too many wrong attempts. Please try again later."
            : "That code did not match this report.", true);
        }
      } catch {
        say($("#unlock-error"), "We could not reach Evidara. Check your connection and try again.", true);
      }
    };
  }

  $("#coverage-note").textContent = incomplete
    ? "Partial results: one or more checks could not complete. The score only reflects observed findings; unavailable checks are not passes."
    : "Selected checks completed. A high score does not establish that the site is secure.";

  const filter = $("#severity-filter");
  filter.value = "all";
  filter.onchange = () => {
    findingsRoot.querySelectorAll(".finding").forEach((card) => {
      card.hidden = filter.value !== "all" && !(filter.value === "high"
        ? card.classList.contains("high") || card.classList.contains("critical")
        : card.classList.contains(filter.value));
    });
  };
  findingsRoot.replaceChildren(...(count ? report.findings.map(renderFinding) : [el("p", "empty-state", "No findings were returned. Keep your website and email settings under review.")]));

  $("#print-report").onclick = () => window.print();
  $("#copy-link").onclick = async () => {
    try { await navigator.clipboard.writeText(`${location.origin}/#report=${report.id}`); toast("Report link copied"); }
    catch { toast("Copy was unavailable in this browser"); }
  };
  reportSection.hidden = false;
  showBooking(report.domain, report);
  renderAnalysis(report.analysis);
  history.replaceState(null, "", `/#report=${report.id}`);
  reportSection.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
  $("#report-title").focus({ preventScroll: true });
}

function showReportError(text) {
  $("#report-error-message").textContent = text;
  reportError.hidden = false;
  reportError.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
}

/* ---------- scanning ---------- */
async function runScan({ endpoint, body, button, idle, note }) {
  const version = ++reportLoadVersion;
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  button.replaceChildren(el("span", "spinner"), document.createTextNode(" Checking…"));
  try {
    const response = await fetch(endpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    let payload = {};
    try { payload = await response.json(); } catch { /* Use the generic message below. */ }
    if (version !== reportLoadVersion) return; // superseded by a newer navigation/scan
    if (!response.ok) throw new Error(typeof payload.detail === "string" ? payload.detail : "The scan could not be completed. Check the address and try again.");
    say(note, "Your report is ready.");
    unlockCode = null;
    renderReport(payload);
  } catch (error) {
    if (version === reportLoadVersion) {
      say(note, error instanceof TypeError ? "We could not reach Evidara. Check your connection and try again." : error.message, true);
    }
  } finally {
    button.disabled = false;
    button.removeAttribute("aria-busy");
    button.replaceChildren(document.createTextNode(idle + " "), el("span", "", "→"));
    button.lastChild.setAttribute("aria-hidden", "true");
  }
}

function needConsent(checkbox, note) {
  if (checkbox.checked) return false;
  say(note, "Please confirm you have permission before scanning.", true);
  checkbox.focus();
  return true;
}

const siteForm = $("#scan-form");
siteForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const note = $("#form-message");
  const address = siteForm.url.value.trim();
  if (!address) { say(note, "Enter your website address, for example yourbusiness.in.", true); siteForm.url.focus(); return; }
  if (needConsent($("#consent"), note)) return;
  say(note, "Checking public settings. This usually takes under a minute…");
  runScan({ endpoint: "/api/scans", body: { url: address, consent: true, deep: $("#deep").checked }, button: $("#submit-button"), idle: "Run my free scan", note });
});

const codeForm = $("#code-form");
codeForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const note = $("#code-message");
  let address = $("#repo-url").value.trim();
  if (!address) { say(note, "Enter your GitHub repository, for example github.com/you/your-app.", true); $("#repo-url").focus(); return; }
  if (/^(www\.)?github\.com\//i.test(address)) address = `https://${address}`;
  if (needConsent($("#code-consent"), note)) return;
  say(note, "Fetching and checking the code. This can take a minute…");
  runScan({ endpoint: "/api/code-scans", body: { repo_url: address, consent: true }, button: $("#code-button"), idle: "Scan my code", note });
});

$("#proof-button").addEventListener("click", async () => {
  const box = $("#proof-steps");
  box.replaceChildren();
  const address = siteForm.url.value.trim();
  if (!address) { box.append(el("p", "", "Enter your website address above first.")); return; }
  try {
    const response = await fetch("/api/verification", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: address, consent: true }) });
    const data = await response.json();
    if (!response.ok) { box.append(el("p", "", typeof data.detail === "string" ? data.detail : "Proof steps are unavailable.")); return; }
    box.append(el("p", "", `Option 1: add a DNS ${data.dns_type} record named ${data.dns_name} with the value ${data.dns_value}`),
               el("p", "", `Option 2: publish a text file at ${data.file_path} containing only ${data.file_content}`));
  } catch { box.append(el("p", "", "We could not reach Evidara.")); }
});

/* ---------- open a report from its link ---------- */
async function loadReportFromHash() {
  const version = ++reportLoadVersion;
  const params = new URLSearchParams(location.hash.slice(1));
  const reportId = params.get("report");
  unlockCode = params.get("unlock");
  if (!reportId) { if (location.hash.length <= 1) reportSection.hidden = true; return; }
  reportSection.hidden = true;
  reportError.hidden = true;
  try {
    const response = await fetch(`/api/scans/${encodeURIComponent(reportId)}${unlockCode ? `?unlock=${encodeURIComponent(unlockCode)}` : ""}`);
    if (version !== reportLoadVersion) return;
    if (!response.ok) {
      showReportError(response.status === 503
        ? "Report storage is temporarily unavailable. Please try again later."
        : "This report could not be found or has expired. Check the link or return to the home page.");
      return;
    }
    const report = await response.json();
    if (version !== reportLoadVersion) return;
    // Legacy links may carry ?unlock= in the hash. Exchange it once for the
    // HttpOnly cookie, then renderReport strips it from the visible URL.
    if (unlockCode && report.locked === false) {
      const legacyCode = unlockCode;
      unlockCode = null;
      try {
        await fetch(`/api/scans/${encodeURIComponent(report.id)}/unlock`, {
          method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code: legacyCode }),
        });
      } catch { /* Downloads fall back to the locked view; the report itself is already shown. */ }
      if (version !== reportLoadVersion) return;
    }
    renderReport(report);
  } catch {
    if (version === reportLoadVersion) showReportError("We could not reach Evidara. Check your connection and try again.");
  }
}
/* Hide the API-docs footer link when docs are disabled on this deployment. */
async function loadConfigHints() {
  try {
    const data = await (await fetch("/api/config")).json();
    if (data.docs_enabled === false) {
      const link = $("#docs-link");
      if (link) link.hidden = true;
    }
  } catch { /* Keep the default link; the API itself decides access. */ }
}
loadConfigHints();
window.addEventListener("hashchange", loadReportFromHash);
loadReportFromHash();
