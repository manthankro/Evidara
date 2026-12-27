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
let currentAnalysis = null;

/* ---------- UI language (chrome strings; findings stay in English) ---------- */
const STRINGS = {
  en: {
    nav_how: "How it works", nav_checks: "What we check", nav_scan: "Free scan",
    eyebrow_verified: "Verified security checks", hero_title: "Know where your website stands.",
    hero_lede: "Evidence-backed checks of your public website, code and email settings. Every finding shows what we saw, how sure we are and how to fix it.",
    trust_owner: "Owner permission required", trust_readonly: "Read-only checks", trust_evidence: "Evidence for every finding",
    example_caption: "Example finding", tab_website: "Website", tab_code: "Code on GitHub",
    scan_h2: "Check a website", site_label: "Website address",
    consent_site: "I own this website or have explicit permission to check it. I understand this is a limited, public, read-only snapshot.",
    deep_summary: "Deep checks for owners",
    deep_text: "Prove you control the domain to also check for exposed .env and .git files, source maps, unsafe CORS and what a real browser sees.",
    proof_button: "Get proof steps", deep_consent: "I added the proof. Run deep checks.",
    scan_submit: "Run my free scan",
    site_fine: "Checks public settings, page code and a few same-site scripts. No login attempts, exploit tests or private pages.",
    code_h2: "Scan your code", repo_label: "Public GitHub repository",
    consent_code: "I own this code or have permission to scan it.", code_submit: "Scan my code",
    code_fine: "Looks for secrets, risky code patterns and known vulnerable packages. The code is downloaded temporarily and not kept.",
    report_eyebrow: "Your security snapshot", btn_pdf: "Download PDF", btn_json: "Download JSON",
    btn_print: "Print", btn_copy: "Copy link", btn_delete: "Delete report",
    unlock_title: "Unlock the full report", findings_title: "All findings",
    how_title: "From address to evidence in three steps.",
    step1_t: "Tell us what to check", step2_t: "We look, read-only", step3_t: "You get a report with proof",
    checks_eyebrow: "What we check", checks_title: "Useful guidance, without the jargon.",
    feat_web_t: "Web protections", feat_cert_t: "Certificates and email", feat_secrets_t: "Secrets and code",
    feat_deep_t: "Deep checks for owners", privacy_t: "Your permission. Your report.",
    privacy_p: "We scan only after you confirm authorization. We store findings and consent time, not passwords or page contents. Anyone with the unique link can read a report for 90 days, then it is deleted automatically. You can also delete a report early with the Delete report button.",
    checking: "Checking…",
  },
  hi: {
    nav_how: "यह कैसे काम करता है", nav_checks: "हम क्या जाँचते हैं", nav_scan: "मुफ़्त जाँच",
    eyebrow_verified: "सत्यापित सुरक्षा जाँच", hero_title: "जानिए आपकी वेबसाइट कहाँ खड़ी है।",
    hero_lede: "आपकी सार्वजनिक वेबसाइट, कोड और ईमेल सेटिंग्स की साक्ष्य-आधारित जाँच। हर निष्कर्ष में दिखाया जाता है कि हमने क्या देखा, कितना निश्चित हैं और कैसे सुधारें।",
    trust_owner: "मालिक की अनुमति आवश्यक", trust_readonly: "केवल-पढ़ने वाली जाँच", trust_evidence: "हर निष्कर्ष के साथ प्रमाण",
    example_caption: "उदाहरण निष्कर्ष", tab_website: "वेबसाइट", tab_code: "GitHub पर कोड",
    scan_h2: "वेबसाइट जाँचें", site_label: "वेबसाइट का पता",
    consent_site: "मेरे पास इस वेबसाइट का स्वामित्व है या इसे जाँचने की स्पष्ट अनुमति है। मैं समझता/समझती हूँ कि यह सीमित, सार्वजनिक, केवल-पढ़ने वाला स्नैपशॉट है।",
    deep_summary: "मालिकों के लिए गहन जाँच",
    deep_text: "डोमेन नियंत्रण साबित करके उजागर .env और .git फ़ाइलें, सोर्स मैप, असुरक्षित CORS और असली ब्राउज़र में दिखने वाला दृश्य भी जाँचें।",
    proof_button: "प्रमाण चरण प्राप्त करें", deep_consent: "मैंने प्रमाण जोड़ा है। गहन जाँच चलाएँ।",
    scan_submit: "मेरी मुफ़्त जाँच चलाएँ",
    site_fine: "सार्वजनिक सेटिंग्स, पृष्ठ कोड और कुछ समान-साइट स्क्रिप्ट्स जाँचता है। कोई लॉगिन प्रयास, शोषण परीक्षण या निजी पृष्ठ नहीं।",
    code_h2: "अपना कोड स्कैन करें", repo_label: "सार्वजनिक GitHub रिपॉज़िटरी",
    consent_code: "मेरा कोड मेरा है या मुझे इसे स्कैन करने की अनुमति है।", code_submit: "मेरा कोड स्कैन करें",
    code_fine: "गुप्त कुंजियाँ, जोखिमपूर्ण कोड पैटर्न और ज्ञात कमज़ोर पैकेज खोजता है। कोड अस्थायी रूप से डाउनलोड होता है और रखा नहीं जाता।",
    report_eyebrow: "आपका सुरक्षा स्नैपशॉट", btn_pdf: "PDF डाउनलोड", btn_json: "JSON डाउनलोड",
    btn_print: "प्रिंट", btn_copy: "लिंक कॉपी करें", btn_delete: "रिपोर्ट हटाएँ",
    unlock_title: "पूरी रिपोर्ट अनलॉक करें", findings_title: "सभी निष्कर्ष",
    how_title: "पते से प्रमाण तक तीन चरणों में।",
    step1_t: "बताइए क्या जाँचें", step2_t: "हम देखते हैं, केवल-पढ़ते हुए", step3_t: "प्रमाण सहित रिपोर्ट पाएँ",
    checks_eyebrow: "हम क्या जाँचते हैं", checks_title: "बिना अस्पष्ट शब्दों के उपयोगी मार्गदर्शन।",
    feat_web_t: "वेब सुरक्षा", feat_cert_t: "प्रमाणपत्र और ईमेल", feat_secrets_t: "गुप्त कुंजियाँ और कोड",
    feat_deep_t: "मालिकों के लिए गहन जाँच", privacy_t: "आपकी अनुमति। आपकी रिपोर्ट।",
    privacy_p: "हम केवल आपकी पुष्टि के बाद स्कैन करते हैं। हम निष्कर्ष और सहमति का समय रखते हैं, पासवर्ड या पृष्ठ सामग्री नहीं। अद्वितीय लिंक रखने वाला कोई भी 90 दिनों तक रिपोर्ट पढ़ सकता है, फिर उसे स्वतः हटा दिया जाता है। आप Delete report बटन से रिपोर्ट पहले भी हटा सकते हैं।",
    checking: "जाँच चल रही है…",
  },
  mr: {
    nav_how: "हे कसे काम करते", nav_checks: "आम्ही काय तपासतो", nav_scan: "मोफत तपासणी",
    eyebrow_verified: "पडताळलेले सुरक्षा तपास", hero_title: "तुमची वेबसाइट कुठे आहे ते जाणून घ्या.",
    hero_lede: "तुमच्या सार्वजनिक वेबसाइट, कोड आणि ईमेल सेटिंग्जची पुराव्याधारित तपासणी. प्रत्येक निष्कर्षात आम्ही काय पाहिले, किती खात्री आहे आणि कसे दुरुस्त करायचे ते दाखवले जाते.",
    trust_owner: "मालकाची परवानगी आवश्यक", trust_readonly: "फक्त-वाचन तपासणी", trust_evidence: "प्रत्येक निष्कर्षासोबत पुरावा",
    example_caption: "उदाहरण निष्कर्ष", tab_website: "वेबसाइट", tab_code: "GitHub वरील कोड",
    scan_h2: "वेबसाइट तपासा", site_label: "वेबसाइटचा पत्ता",
    consent_site: "ही वेबसाइट माझी आहे किंवा ती तपासण्याची मला स्पष्ट परवानगी आहे. ही मर्यादित, सार्वजनिक, फक्त-वाचन तपासणी आहे हे मला समजते.",
    deep_summary: "मालकांसाठी सखोल तपासण्या",
    deep_text: "डोमेनवरील नियंत्रण सिद्ध करून उघड्या .env आणि .git फाइल्स, सोर्स मॅप्स, असुरक्षित CORS आणि खऱ्या ब्राउझरला दिसणारे दृश्य देखील तपासा.",
    proof_button: "पुराव्याच्या पायऱ्या मिळवा", deep_consent: "मी पुरावा जोडला आहे. सखोल तपासण्या चालवा.",
    scan_submit: "माझी मोफत तपासणी चालवा",
    site_fine: "सार्वजनिक सेटिंग्ज, पृष्ठ कोड आणि काही समान-साइट स्क्रिप्ट्स तपासते. कोणतेही लॉगिन प्रयत्न, शोषण चाचण्या किंवा खाजगी पृष्ठे नाहीत.",
    code_h2: "तुमचा कोड स्कॅन करा", repo_label: "सार्वजनिक GitHub रेपॉझिटरी",
    consent_code: "हा कोड माझा आहे किंवा तो स्कॅन करण्याची मला परवानगी आहे.", code_submit: "माझा कोड स्कॅन करा",
    code_fine: "गुप्त की, जोखमी कोड पॅटर्न आणि ज्ञात असुरक्षित पॅकेजेस शोधते. कोड तात्पुरता डाउनलोड केला जातो आणि ठेवला जात नाही.",
    report_eyebrow: "तुमचा सुरक्षा स्नॅपशॉट", btn_pdf: "PDF डाउनलोड", btn_json: "JSON डाउनलोड",
    btn_print: "छापा", btn_copy: "लिंक कॉपी करा", btn_delete: "अहवाल हटवा",
    unlock_title: "पूर्ण अहवाल अनलॉक करा", findings_title: "सर्व निष्कर्ष",
    how_title: "पत्त्यापासून पुराव्यापर्यंत तीन पायऱ्यांत.",
    step1_t: "काय तपासायचे सांगा", step2_t: "आम्ही पाहतो, फक्त-वाचन", step3_t: "पुराव्यासह अहवाल मिळवा",
    checks_eyebrow: "आम्ही काय तपासतो", checks_title: "अवघड शब्दांशिवाय उपयुक्त मार्गदर्शन.",
    feat_web_t: "वेब संरक्षण", feat_cert_t: "प्रमाणपत्रे आणि ईमेल", feat_secrets_t: "गुप्त की आणि कोड",
    feat_deep_t: "मालकांसाठी सखोल तपासण्या", privacy_t: "तुमची परवानगी. तुमचा अहवाल.",
    privacy_p: "आम्ही फक्त तुमच्या परवानगीनंतरच स्कॅन करतो. आम्ही निष्कर्ष आणि संमतीची वेळ ठेवतो, पासवर्ड किंवा पृष्ठ मजकूर नाही. अद्वितीय लिंक असलेला कोणीही 90 दिवस अहवाल वाचू शकतो, नंतर तो आपोआप हटवला जातो. Delete report बटणाने अहवाल लवकरही हटवू शकता.",
    checking: "तपासणी सुरू आहे…",
  },
};
let uiLang = "en";
try { uiLang = localStorage.getItem("evidara-lang") || "en"; } catch { /* private mode */ }
function t(key) { return STRINGS[uiLang]?.[key] || STRINGS.en[key] || key; }
function applyLang(lang) {
  uiLang = STRINGS[lang] ? lang : "en";
  document.documentElement.lang = uiLang;
  document.querySelectorAll("[data-i18n]").forEach((node) => { node.textContent = t(node.dataset.i18n); });
  const picker = $("#lang-select");
  if (picker) picker.value = uiLang;
  try { localStorage.setItem("evidara-lang", uiLang); } catch { /* private mode */ }
  if (currentAnalysis) renderAnalysis(currentAnalysis);
}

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
  currentAnalysis = analysis || null;
  const box = $("#analyst");
  if (!analysis) { box.hidden = true; return; }
  box.hidden = false;
  const lang = $("#analyst-lang");
  const risk = $("#risk-badge");
  risk.className = `risk ${analysis.risk_level}`;
  risk.textContent = `${analysis.risk_level} risk`;
  const draw = () => {
    const suffix = lang.value === "hi" ? "hi" : lang.value === "mr" ? "mr" : "en";
    $("#analyst-headline").textContent = analysis[`headline_${suffix}`] || analysis.headline_en;
    $("#analyst-summary").replaceChildren(...(analysis[`summary_${suffix}`] || analysis.summary_en).map((line) => el("p", "", line)));
  };
  lang.value = ["hi", "mr"].includes(uiLang) ? uiLang : "en";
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
  $("#delete-report").onclick = async () => {
    if (!window.confirm("Delete this report permanently? This cannot be undone.")) return;
    try {
      const response = await fetch(`/api/scans/${encodeURIComponent(report.id)}`, { method: "DELETE" });
      if (response.status === 204) {
        reportSection.hidden = true;
        history.replaceState(null, "", "/");
        toast("Report deleted");
      } else if (response.status === 402) {
        toast("Unlock this report before deleting it.");
      } else if (response.status === 404) {
        toast("Report not found — it may already be deleted or expired.");
      } else {
        toast("The report could not be deleted. Try again later.");
      }
    } catch { toast("We could not reach Evidara. Check your connection and try again."); }
  };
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
async function pollScanJob(jobId, version, note) {
  const startedAt = Date.now();
  while (Date.now() - startedAt < 180000) {
    if (version !== reportLoadVersion) return null;
    await new Promise((resolve) => setTimeout(resolve, 1500));
    if (version !== reportLoadVersion) return null;
    const response = await fetch(`/api/scan-jobs/${encodeURIComponent(jobId)}`);
    if (!response.ok) throw new Error("The scan could not be tracked. Please try again.");
    const job = await response.json();
    if (job.status === "done" && job.report_id) {
      const reportResponse = await fetch(`/api/scans/${encodeURIComponent(job.report_id)}`);
      const report = await reportResponse.json().catch(() => ({}));
      if (!reportResponse.ok) throw new Error(typeof report.detail === "string" ? report.detail : "The report could not be loaded.");
      return report;
    }
    if (job.status === "failed") throw new Error(job.error || "The scan could not be completed.");
    say(note, `${t("checking")} ${Math.round((Date.now() - startedAt) / 1000)}s`);
  }
  throw new Error("The scan is taking longer than expected. Please try again.");
}

async function runScan({ endpoint, body, button, idle, note, asyncJob = false }) {
  const version = ++reportLoadVersion;
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  button.replaceChildren(el("span", "spinner"), document.createTextNode(` ${t("checking")}`));
  try {
    const response = await fetch(endpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    let payload = {};
    try { payload = await response.json(); } catch { /* Use the generic message below. */ }
    if (version !== reportLoadVersion) return; // superseded by a newer navigation/scan
    if (!response.ok) throw new Error(typeof payload.detail === "string" ? payload.detail : "The scan could not be completed. Check the address and try again.");
    if (asyncJob && response.status === 202 && payload.job_id) {
      payload = await pollScanJob(payload.job_id, version, note);
      if (payload === null) return; // superseded by a newer navigation/scan
    }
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
  runScan({ endpoint: "/api/scans/async", body: { url: address, consent: true, deep: $("#deep").checked }, button: $("#submit-button"), idle: t("scan_submit"), note, asyncJob: true });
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
  runScan({ endpoint: "/api/code-scans", body: { repo_url: address, consent: true }, button: $("#code-button"), idle: t("code_submit"), note });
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
$("#lang-select")?.addEventListener("change", (event) => applyLang(event.target.value));
applyLang(uiLang);
window.addEventListener("hashchange", loadReportFromHash);
loadReportFromHash();
