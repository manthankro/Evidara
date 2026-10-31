const form = document.querySelector("#scan-form");
const message = document.querySelector("#form-message");
const submit = document.querySelector("#submit-button");
const reportSection = document.querySelector("#report-section");
const reportError = document.querySelector("#report-error");
const findingsRoot = document.querySelector("#findings");
let reportLoadVersion = 0;

function esc(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[char]);
}

function renderReport(report) {
  reportError.hidden = true;
  document.querySelector("#report-title").textContent = report.domain;
  document.querySelector("#report-meta").textContent = `Scanned ${new Date(report.created_at).toLocaleString()} · ${report.elapsed_ms} ms · Link expires ${new Date(report.expires_at).toLocaleDateString()}`;
  document.querySelector("#score").textContent = report.score;
  document.querySelector("#grade-label").textContent = `Grade ${report.grade}`;
  const findingCount = report.findings.length;
  document.querySelector("#finding-count").textContent = findingCount === 0 ? "No findings returned" : `${findingCount} findings`;
  document.querySelector("#export-link").href = `/api/scans/${report.id}/export.json`;
  const incomplete = report.findings.some(item => ["dns_lookup_incomplete", "http_reachable", "redirect_limit", "http_status", "tls"].includes(item.check_id));
  document.querySelector("#coverage-note").textContent = incomplete
    ? "Partial results: one or more checks could not complete. The score only reflects observed findings; unavailable checks are not passes."
    : "Selected checks completed. A high score does not establish that the site is secure.";
  document.querySelector("#print-report").onclick = () => window.print();
  const filter = document.querySelector("#severity-filter");
  filter.value = "all";
  filter.onchange = () => {
    findingsRoot.querySelectorAll(".finding").forEach(card => {
      card.hidden = filter.value !== "all" && !(filter.value === "high"
        ? card.classList.contains("high") || card.classList.contains("critical")
        : card.classList.contains(filter.value));
    });
  };
  document.querySelector("#pdf-link").href = `/api/scans/${report.id}/export.pdf`;
  if (incomplete) document.querySelector("#grade-label").textContent = `Provisional grade ${report.grade}`;
  findingsRoot.innerHTML = report.findings.map((item) => `
    <article class="finding ${esc(item.severity)}">
      <div class="finding-top"><span class="severity ${esc(item.severity)}">${esc(item.severity)}</span><span class="confidence">${esc(item.confidence)} confidence</span></div>
      <h4>${esc(item.title)}</h4><p>${esc(item.explanation)}</p>
      <div class="fix"><strong>What to do</strong><span>${esc(item.fix)}</span></div>
      <div class="owner">Best next contact: ${esc(item.owner)}</div>
    </article>`).join("") || '<p class="empty-state">No findings were returned. Keep your website and email settings under review.</p>';
  reportSection.hidden = false;
  document.querySelector("#copy-link").onclick = async () => {
    try { await navigator.clipboard.writeText(location.origin + `/#report=${report.id}`); message.textContent = "Report link copied."; }
    catch { message.textContent = "Copy was unavailable in this browser."; }
  };
  history.replaceState(null, "", `/#report=${report.id}`);
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  reportSection.scrollIntoView({behavior:reduceMotion ? "auto" : "smooth", block:"start"});
}

function showReportError(messageText) {
  document.querySelector("#report-error-message").textContent = messageText;
  reportError.hidden = false;
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  reportError.scrollIntoView({behavior:reduceMotion ? "auto" : "smooth", block:"start"});
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  reportLoadVersion += 1;
  message.textContent = "Checking public settings. This usually takes under a minute…";
  submit.disabled = true;
  submit.setAttribute("aria-busy", "true");
  submit.innerHTML = '<span class="spinner"></span> Checking…';
  try {
    const response = await fetch("/api/scans", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({url:form.url.value, consent:document.querySelector("#consent").checked})});
    let payload = {};
    try { payload = await response.json(); } catch { /* Use the safe generic message below. */ }
    if (!response.ok) {
      const detail = typeof payload.detail === "string" ? payload.detail : "The scan could not be completed. Check the address and try again.";
      throw new Error(detail);
    }
    message.textContent = "Your report is ready.";
    renderReport(payload);
  } catch (error) {
    message.textContent = error instanceof TypeError
      ? "We could not reach KavachScan. Check your connection and try again."
      : error.message;
  }
  finally { submit.disabled = false; submit.removeAttribute("aria-busy"); submit.innerHTML = 'Run my free scan <span>→</span>'; }
});

async function loadReportFromHash() {
  const version = ++reportLoadVersion;
  const reportId = new URLSearchParams(location.hash.slice(1)).get("report");
  reportSection.hidden = true;
  reportError.hidden = true;
  if (!reportId) return;
  try {
    const response = await fetch(`/api/scans/${encodeURIComponent(reportId)}`);
    if (version !== reportLoadVersion) return;
    if (!response.ok) {
      showReportError(response.status === 503
        ? "Report storage is temporarily unavailable. Please try again later."
        : "This report could not be found or has expired. Check the link or return to the home page.");
      return;
    }
    const report = await response.json();
    if (version === reportLoadVersion) renderReport(report);
  } catch {
    if (version === reportLoadVersion) showReportError("We could not reach KavachScan. Check your connection and try again.");
  }
}
window.addEventListener("hashchange", loadReportFromHash);
loadReportFromHash();
