const form = document.querySelector("#scan-form");
const message = document.querySelector("#form-message");
const submit = document.querySelector("#submit-button");
const reportSection = document.querySelector("#report-section");
const findingsRoot = document.querySelector("#findings");

function esc(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"})[char]);
}

function renderReport(report) {
  document.querySelector("#report-title").textContent = report.domain;
  document.querySelector("#report-meta").textContent = `Scanned ${new Date(report.created_at).toLocaleString()} · ${report.elapsed_ms} ms`;
  document.querySelector("#score").textContent = report.score;
  document.querySelector("#grade-label").textContent = `Grade ${report.grade}`;
  document.querySelector("#finding-count").textContent = `${report.findings.length} findings`;
  document.querySelector("#export-link").href = `/api/scans/${report.id}/export.json`;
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
  reportSection.scrollIntoView({behavior:"smooth", block:"start"});
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  message.textContent = "Checking public settings. This usually takes under a minute…";
  submit.disabled = true;
  submit.innerHTML = '<span class="spinner"></span> Checking…';
  try {
    const response = await fetch("/api/scans", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({url:form.url.value, consent:document.querySelector("#consent").checked})});
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.detail || "The scan could not be completed.");
    message.textContent = "Your report is ready.";
    renderReport(payload);
  } catch (error) { message.textContent = error.message; }
  finally { submit.disabled = false; submit.innerHTML = 'Run my free scan <span>→</span>'; }
});

const reportId = new URLSearchParams(location.hash.slice(1)).get("report");
if (reportId) {
  fetch(`/api/scans/${encodeURIComponent(reportId)}`).then((response) => response.ok ? response.json() : null)
    .then((report) => report && renderReport(report)).catch(() => {});
}
