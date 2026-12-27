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
let currentReportId = null;
let githubPrEnabled = false;

/* ---------- UI language (chrome + report view; findings arrive localized from the server) ---------- */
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
    enter_site: "Enter your website address, for example yourbusiness.in.",
    checking_site: "Checking public settings. This usually takes under a minute…",
    enter_repo: "Enter your GitHub repository, for example github.com/you/your-app.",
    checking_code: "Fetching and checking the code. This can take a minute…",
    enter_site_first: "Enter your website address above first.",
    proof_unavailable: "Proof steps are unavailable.",
    proof_option1: "Option 1: add a DNS {type} record named {name} with the value {value}",
    proof_option2: "Option 2: publish a text file at {path} containing only {content}",
    proof_network: "We could not reach Evidara.",
    fixpack_guided_title: "Guided fixes (follow the steps)", fixpack_pr_button: "Open fix PR on GitHub",
    fixpack_pr_checking: "Opening pull request…", fixpack_pr_failed: "The pull request could not be created. Check the GitHub App installation and try again.",
    fixpack_view_pr: "View pull request", fixpack_install_prompt: "Enter your Evidara GitHub App installation ID (GitHub Settings → Installations → your repo → Installation ID):",
    monitor_button: "Monitor weekly", monitor_done: "Weekly monitor created. Save your manage token:",
    monitor_token_prompt: "Copy and keep this monitor manage token (shown once):", monitor_failed: "The monitor could not be created. Try again later.",
    grade_note: "A snapshot of selected signals, not a guarantee.", fix_first_title: "Fix these first",
    fixpack_eyebrow: "Automatic fixes", fixpack_title: "Verified fix pack",
    fixpack_button: "Generate fix pack (.patch)", fixpack_checking: "Building your fix pack…",
    fixpack_none: "No automatic fixes are available for this repo yet. Guided fixes are listed in the findings below.",
    fixpack_download: "Download .patch", fixpack_failed: "The fix pack could not be generated. Try again later.",
    fixpack_verified: "Every fix was verified by re-scanning the patched code. Review it, then apply with: git apply evidara-fix.patch",
    fixpack_partial: "Some fixes could not be verified automatically — review those carefully before applying.",
    fixpack_truncated: "The patch is very large and was truncated here.",
    lang_label: "Language",
    what_to_do: "What to do", best_contact: "Best next contact", next_contact: "Next contact",
    locked_word: "Locked", confidence_word: "confidence", scanned_word: "Scanned", expires_word: "Link expires",
    grade_word: "Grade", provisional_word: "Provisional grade", no_findings: "No findings",
    finding_word: "finding", findings_word: "findings", risk_word: "risk",
    empty_state: "No findings were returned. Keep your website and email settings under review.",
    coverage_partial: "Partial results: one or more checks could not complete. The score only reflects observed findings; unavailable checks are not passes.",
    coverage_complete: "Selected checks completed. A high score does not establish that the site is secure.",
    not_fully_checked: "Not fully checked",
    report_ready: "Your report is ready.", err_network: "We could not reach Evidara. Check your connection and try again.",
    err_scan_failed: "The scan could not be completed. Check the address and try again.",
    err_scan_timeout: "The scan is taking longer than expected. Please try again.",
    err_report_load: "The report could not be loaded.",
    err_consent_first: "Please confirm you have permission before scanning.",
    err_storage: "Report storage is temporarily unavailable. Please try again later.",
    err_report_missing: "This report could not be found or has expired. Check the link or return to the home page.",
    delete_confirm: "Delete this report permanently? This cannot be undone.", deleted_toast: "Report deleted",
    unlock_first_toast: "Unlock this report before deleting it.",
    not_found_toast: "Report not found — it may already be deleted or expired.",
    delete_failed: "The report could not be deleted. Try again later.", link_copied: "Report link copied",
    copy_unavailable: "Copy was unavailable in this browser",
    unlock_invalid: "That code did not match this report.", unlock_too_many: "Too many wrong attempts. Please try again later.",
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
    enter_site: "अपना वेबसाइट पता डालें, उदाहरण के लिए yourbusiness.in।",
    checking_site: "सार्वजनिक सेटिंग्स जाँची जा रही हैं। इसमें आमतौर पर एक मिनट से कम समय लगता है…",
    enter_repo: "अपनी GitHub रिपॉज़िटरी डालें, उदाहरण के लिए github.com/you/your-app।",
    checking_code: "कोड डाउनलोड और जाँचा जा रहा है। इसमें एक मिनट लग सकता है…",
    enter_site_first: "पहले ऊपर अपना वेबसाइट पता डालें।",
    proof_unavailable: "प्रमाण चरण उपलब्ध नहीं हैं।",
    proof_option1: "विकल्प 1: {name} नाम का DNS {type} रिकॉर्ड {value} मान के साथ जोड़ें",
    proof_option2: "विकल्प 2: {path} पर केवल {content} वाली पाठ फ़ाइल प्रकाशित करें",
    proof_network: "हम Evidara तक नहीं पहुँच सके।",
    fixpack_guided_title: "निर्देशित सुधार (चरणों का पालन करें)", fixpack_pr_button: "GitHub पर फ़िक्स PR खोलें",
    fixpack_pr_checking: "पुल अनुरोध खोला जा रहा है…", fixpack_pr_failed: "पुल अनुरोध नहीं बनाया जा सका। GitHub App स्थापना जाँचकर फिर प्रयास करें।",
    fixpack_view_pr: "पुल अनुरोध देखें", fixpack_install_prompt: "अपना Evidara GitHub App स्थापना ID डालें (GitHub Settings → Installations → आपका रेपो → Installation ID):",
    monitor_button: "साप्ताहिक निगरानी", monitor_done: "साप्ताहिक मॉनिटर बनाया गया। अपना manage token सहेजें:",
    monitor_token_prompt: "इस मॉनिटर manage token को कॉपी करके रखें (एक बार दिखाया गया):", monitor_failed: "मॉनिटर नहीं बनाया जा सका। बाद में फिर प्रयास करें।",
    grade_note: "चुने गए संकेतों का स्नैपशॉट, गारंटी नहीं।", fix_first_title: "पहले ये ठीक करें",
    fixpack_eyebrow: "स्वचालित सुधार", fixpack_title: "सत्यापित फ़िक्स पैक",
    fixpack_button: "फ़िक्स पैक बनाएँ (.patch)", fixpack_checking: "आपका फ़िक्स पैक बन रहा है…",
    fixpack_none: "इस रेपो के लिए अभी कोई स्वचालित सुधार उपलब्ध नहीं है। निर्देशित सुधार नीचे निष्कर्षों में सूचीबद्ध हैं।",
    fixpack_download: ".patch डाउनलोड करें", fixpack_failed: "फ़िक्स पैक नहीं बनाया जा सका। बाद में फिर प्रयास करें।",
    fixpack_verified: "हर सुधार पैच किए कोड की पुनः जाँच से सत्यापित हुआ। समीक्षा करें, फिर लागू करें: git apply evidara-fix.patch",
    fixpack_partial: "कुछ सुधार स्वचालित रूप से सत्यापित नहीं हुए — लागू करने से पहले ध्यान से समीक्षा करें।",
    fixpack_truncated: "पैच बहुत बड़ा है और यहाँ छोटा कर दिया गया है।",
    lang_label: "भाषा",
    what_to_do: "क्या करें", best_contact: "अगला सर्वोत्तम संपर्क", next_contact: "अगला संपर्क",
    locked_word: "लॉक", confidence_word: "विश्वास", scanned_word: "स्कैन किया गया", expires_word: "लिंक समाप्त",
    grade_word: "ग्रेड", provisional_word: "अस्थायी ग्रेड", no_findings: "कोई निष्कर्ष नहीं",
    finding_word: "निष्कर्ष", findings_word: "निष्कर्ष", risk_word: "जोखिम",
    empty_state: "कोई निष्कर्ष नहीं लौटाया गया। अपनी वेबसाइट और ईमेल सेटिंग्स की समीक्षा करते रहें।",
    coverage_partial: "आंशिक परिणाम: एक या अधिक जाँच पूरी नहीं हो सकीं। स्कोर केवल देखे गए निष्कर्षों को दर्शाता है; अनुपलब्ध जाँचें पास नहीं हैं।",
    coverage_complete: "चुनी हुई जाँचें पूरी हुईं। उच्च स्कोर यह स्थापित नहीं करता कि साइट सुरक्षित है।",
    not_fully_checked: "पूरी तरह जाँचा नहीं गया",
    report_ready: "आपकी रिपोर्ट तैयार है।", err_network: "हम Evidara तक नहीं पहुँच सके। अपना कनेक्शन जाँचकर फिर प्रयास करें।",
    err_scan_failed: "स्कैन पूरा नहीं हो सका। पता जाँचकर फिर प्रयास करें।",
    err_scan_timeout: "स्कैन में अपेक्षा से अधिक समय लग रहा है। कृपया फिर प्रयास करें।",
    err_report_load: "रिपोर्ट लोड नहीं हो सकी।",
    err_consent_first: "स्कैन से पहले कृपया अनुमति की पुष्टि करें।",
    err_storage: "रिपोर्ट भंडारण अस्थायी रूप से अनुपलब्ध है। बाद में फिर प्रयास करें।",
    err_report_missing: "यह रिपोर्ट नहीं मिली या समाप्त हो गई है। लिंक जाँचें या होम पृष्ठ पर लौटें।",
    delete_confirm: "क्या इस रिपोर्ट को स्थायी रूप से हटाएँ? यह वापस नहीं आएगी।", deleted_toast: "रिपोर्ट हटा दी गई",
    unlock_first_toast: "हटाने से पहले रिपोर्ट अनलॉक करें।",
    not_found_toast: "रिपोर्ट नहीं मिली — वह पहले ही हटाई जा चुकी हो सकती है या समाप्त हो गई हो।",
    delete_failed: "रिपोर्ट हटाई नहीं जा सकी। बाद में फिर प्रयास करें।", link_copied: "रिपोर्ट लिंक कॉपी हुई",
    copy_unavailable: "इस ब्राउज़र में कॉपी उपलब्ध नहीं थी",
    unlock_invalid: "वह कोड इस रिपोर्ट से मेल नहीं खाता।", unlock_too_many: "बहुत अधिक गलत प्रयास। बाद में फिर प्रयास करें।",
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
    enter_site: "तुमचा वेबसाइट पत्ता घाला, उदाहरणार्थ yourbusiness.in.",
    checking_site: "सार्वजनिक सेटिंग्ज तपासत आहोत. याला साधारणपणे एक मिनिटापेक्षा कमी वेळ लागतो…",
    enter_repo: "तुमची GitHub रेपॉझिटरी घाला, उदाहरणार्थ github.com/you/your-app.",
    checking_code: "कोड डाउनलोड आणि तपासत आहोत. याला एक मिनिट लागू शकतो…",
    enter_site_first: "आधी वर तुमचा वेबसाइट पत्ता घाला.",
    proof_unavailable: "पुराव्याच्या पायऱ्या उपलब्ध नाहीत.",
    proof_option1: "पर्याय 1: {name} नावाची DNS {type} नोंद {value} मूल्यासह घाला",
    proof_option2: "पर्याय 2: {path} वर फक्त {content} असलेली मजकूर फाईल प्रकाशित करा",
    proof_network: "आम्हाला Evidara शी संपर्क साधता आला नाही.",
    fixpack_guided_title: "मार्गदर्शित दुरुस्त्या (पायऱ्या पाळा)", fixpack_pr_button: "GitHub वर फिक्स PR उघडा",
    fixpack_pr_checking: "पुल विनंती उघडत आहोत…", fixpack_pr_failed: "पुल विनंती बनवता आली नाही. GitHub App स्थापना तपासून पुन्हा प्रयत्न करा.",
    fixpack_view_pr: "पुल विनंती पहा", fixpack_install_prompt: "तुमचा Evidara GitHub App स्थापना ID घाला (GitHub Settings → Installations → तुमचे रेपो → Installation ID):",
    monitor_button: "साप्ताहिक निरीक्षण", monitor_done: "साप्ताहिक मॉनिटर बनवला. तुमचा manage token जतन करा:",
    monitor_token_prompt: "हा मॉनिटर manage token कॉपी करून ठेवा (एकदाच दाखवला जातो):", monitor_failed: "मॉनिटर बनवता आला नाही. नंतर पुन्हा प्रयत्न करा.",
    grade_note: "निवडलेल्या संकेतांचा स्नॅपशॉट, हमी नाही.", fix_first_title: "आधी हे दुरुस्त करा",
    fixpack_eyebrow: "स्वयंचलित दुरुस्त्या", fixpack_title: "पडताळलेले फिक्स पॅक",
    fixpack_button: "फिक्स पॅक बनवा (.patch)", fixpack_checking: "तुमचे फिक्स पॅक बनवत आहोत…",
    fixpack_none: "या रेपोसाठी अद्याप कोणतीही स्वयंचलित दुरुस्ती उपलब्ध नाही. मार्गदर्शित दुरुस्त्या खालील निष्कर्षांमध्ये आहेत.",
    fixpack_download: ".patch डाउनलोड करा", fixpack_failed: "फिक्स पॅक बनवता आला नाही. नंतर पुन्हा प्रयत्न करा.",
    fixpack_verified: "प्रत्येक दुरुस्ती पॅच केलेल्या कोडच्या पुन्हा तपासणीने पडताळली गेली. तपासा, मग लागू करा: git apply evidara-fix.patch",
    fixpack_partial: "काही दुरुस्त्या स्वयंचलितपणे पडताळता आल्या नाहीत — लागू करण्यापूर्वी काळजीपूर्वक तपासा.",
    fixpack_truncated: "पॅच खूप मोठा आहे आणि इथे लहान केला आहे.",
    lang_label: "भाषा",
    what_to_do: "काय करावे", best_contact: "पुढील सर्वोत्तम संपर्क", next_contact: "पुढील संपर्क",
    locked_word: "लॉक", confidence_word: "खात्री", scanned_word: "स्कॅन केले", expires_word: "लिंक समाप्त",
    grade_word: "ग्रेड", provisional_word: "तात्पुरता ग्रेड", no_findings: "कोणतेही निष्कर्ष नाहीत",
    finding_word: "निष्कर्ष", findings_word: "निष्कर्ष", risk_word: "धोका",
    empty_state: "कोणतेही निष्कर्ष परत आले नाहीत. तुमची वेबसाइट आणि ईमेल सेटिंग्ज तपासत रहा.",
    coverage_partial: "अर्धवट निकाल: एक किंवा अधिक तपासण्या पूर्ण होऊ शकल्या नाहीत. स्कोअर फक्त दिसलेले निष्कर्ष दर्शवतो; अनुपलब्ध तपासण्या उत्तीर्ण नाहीत.",
    coverage_complete: "निवडलेल्या तपासण्या पूर्ण झाल्या. उच्च स्कोअर साइट सुरक्षित आहे हे सिद्ध करत नाही.",
    not_fully_checked: "पूर्ण तपासले नाही",
    report_ready: "तुमचा अहवाल तयार आहे.", err_network: "आम्हाला Evidara शी संपर्क साधता आला नाही. तुमचे कनेक्शन तपासून पुन्हा प्रयत्न करा.",
    err_scan_failed: "स्कॅन पूर्ण होऊ शकला नाही. पत्ता तपासून पुन्हा प्रयत्न करा.",
    err_scan_timeout: "स्कॅनला अपेक्षेपेक्षा जास्त वेळ लागत आहे. कृपया पुन्हा प्रयत्न करा.",
    err_report_load: "अहवाल लोड होऊ शकला नाही.",
    err_consent_first: "स्कॅनपूर्वी कृपया परवानगीची पुष्टी करा.",
    err_storage: "अहवाल साठवणूक तात्पुरती अनुपलब्ध आहे. नंतर पुन्हा प्रयत्न करा.",
    err_report_missing: "हा अहवाल सापडला नाही किंवा त्याची मुदत संपली आहे. लिंक तपासा किंवा मुख्य पृष्ठावर परता.",
    delete_confirm: "हा अहवाल कायमचा हटवायचा का? हे पूर्ववत होणार नाही.", deleted_toast: "अहवाल हटवला",
    unlock_first_toast: "हटवण्यापूर्वी अहवाल अनलॉक करा.",
    not_found_toast: "अहवाल सापडला नाही — तो आधीच हटवला गेला असू शकतो किंवा मुदत संपली असू शकते.",
    delete_failed: "अहवाल हटवता आला नाही. नंतर पुन्हा प्रयत्न करा.", link_copied: "अहवाल लिंक कॉपी झाली",
    copy_unavailable: "या ब्राउझरमध्ये कॉपी उपलब्ध नव्हती",
    unlock_invalid: "तो कोड या अहवालाशी जुळत नाही.", unlock_too_many: "खूप चुकीचे प्रयत्न. नंतर पुन्हा प्रयत्न करा.",
    checking: "तपासणी सुरू आहे…",
  },
};
let uiLang = "en";
try { uiLang = localStorage.getItem("evidara-lang") || "en"; } catch { /* private mode */ }
function t(key) { return STRINGS[uiLang]?.[key] || STRINGS.en[key] || key; }
const SEV_WORDS = {
  en: { critical: "critical", high: "high", medium: "medium", low: "low", info: "info" },
  hi: { critical: "गंभीर", high: "उच्च", medium: "मध्यम", low: "कमी", info: "जानकारी" },
  mr: { critical: "गंभीर", high: "उच्च", medium: "मध्यम", low: "कमी", info: "माहिती" },
};
const CONF_WORDS = {
  en: { high: "high", medium: "medium", low: "low", locked: "locked" },
  hi: { high: "उच्च", medium: "मध्यम", low: "कमी", locked: "लॉक" },
  mr: { high: "उच्च", medium: "मध्यम", low: "कमी", locked: "लॉक" },
};
const EFFORT_WORDS = {
  hi: {
    "Quick fix (usually under an hour)": "त्वरित सुधार (आमतौर पर एक घंटे से कम)",
    "Quick fix (DNS change)": "त्वरित सुधार (DNS बदलाव)",
    "Urgent: act today": "तत्काल: आज ही कार्रवाई करें",
    "Moderate (update and test)": "मध्यम (अपडेट और परीक्षण)",
    "Needs a developer (review the code)": "डेवलपर आवश्यक (कोड समीक्षा)",
    "Moderate (needs review)": "मध्यम (समीक्षा आवश्यक)",
  },
  mr: {
    "Quick fix (usually under an hour)": "झटपट दुरुस्ती (साधारणपणे एका तासापेक्षा कमी)",
    "Quick fix (DNS change)": "झटपट दुरुस्ती (DNS बदल)",
    "Urgent: act today": "तातडीचे: आजच कारवाई करा",
    "Moderate (update and test)": "मध्यम (अपडेट आणि चाचणी)",
    "Needs a developer (review the code)": "विकासक आवश्यक (कोड तपासणी)",
    "Moderate (needs review)": "मध्यम (तपासणी आवश्यक)",
  },
};
function sevWord(sev) { return SEV_WORDS[uiLang]?.[sev] || sev; }
function confWord(conf) { return CONF_WORDS[uiLang]?.[conf] || conf; }
function effortWord(text) { return EFFORT_WORDS[uiLang]?.[text] || text; }
// Finding-title fallback in the UI language, generated from evidara/i18n.py.
// The server normally sends fully localized findings; this map only guarantees
// titles still switch language if a report fetch ever returns English text.
const TITLE_WORDS = {
  hi: {
    "anonymous_sensitive_data": "एक एंडपॉइंट ने बिना लॉगिन के व्यक्तिगत या गोपनीय लगने वाले फ़ील्ड लौटाए",
    "api_server_errors": "एंडपॉइंट्स ने सर्वर त्रुटियाँ लौटाईं",
    "browser_check_unavailable": "ब्राउज़र-स्तर की जाँच नहीं चली",
    "browser_errors": "लोड के दौरान ब्राउज़र त्रुटियाँ आईं",
    "caa": "कोई CAA रिकॉर्ड नहीं मिला",
    "cms_hint": "WordPress उपयोग में लगता है",
    "code_cors_wildcard": "CORS हर मूल की अनुमति देता है",
    "code_debug_on": "कोड में डिबग मोड सक्षम है",
    "code_eval": "eval() या new Function() का उपयोग होता है",
    "code_hardcoded_secret": "कोड में गुप्त पासवर्ड या कुंजी लिखी लगती है",
    "code_html_injection": "चर से HTML डाला जाता है",
    "code_scan_scope": "यह कोड स्कैन क्या कवर करता है",
    "code_sql_concat": "डेटाबेस क्वेरी पाठ जोड़कर बनाई जाती है",
    "code_tls_disabled": "प्रमाणपत्र जाँच बंद है",
    "committed_env_file": "एक .env फ़ाइल रेपो में committed है",
    "cookie_flags": "एक कुकी में सुरक्षा फ़्लैग गायब हैं",
    "cors_reflects_origin": "कोई भी वेबसाइट यहाँ लॉगइन अनुरोध कर सकती है",
    "cors_wildcard_code": "CORS हर मूल की अनुमति देता है",
    "deep_check_incomplete": "गहरी जाँच पूरी नहीं हो सकी",
    "dependency_check_incomplete": "निर्भरताएँ पूरी तरह नहीं जाँची जा सकीं",
    "dkim": "सामान्य DKIM चयनकर्ता नहीं मिले",
    "dmarc": "DMARC नीति नहीं मिली",
    "dmarc_invalid": "DMARC नीति में समीक्षा आवश्यक है",
    "dmarc_monitoring": "DMARC केवल निगरानी मोड में है",
    "dns_lookup_incomplete": "एक DNS जाँच पूरी नहीं हो सकी",
    "dnssec": "DNSSEC पुष्टि नहीं हुई",
    "endpoints_observed": "पृष्ठ ने कुछ API एंडपॉइंट बुलाए",
    "exposed_env_file": "एक .env फ़ाइल सार्वजनिक रूप से डाउनलोड योग्य है",
    "exposed_git_folder": ".git फ़ोल्डर सार्वजनिक रूप से पठनीय है",
    "frame_protection": "क्लिकजैकिंग सुरक्षा नहीं मिली",
    "header_content-security-policy": "Content Security Policy नहीं मिली",
    "header_cross-origin-embedder-policy": "Cross-Origin Embedder Policy गायब है",
    "header_cross-origin-opener-policy": "Cross-Origin Opener Policy गायब है",
    "header_permissions-policy": "Browser feature policy गायब है",
    "header_referrer-policy": "Referrer policy गायब है",
    "header_strict-transport-security": "HTTPS को स्थायी रखने की सेटिंग गायब है",
    "header_x-content-type-options": "Content type सुरक्षा गायब है",
    "hsts_disabled": "HSTS बंद है या अमान्य है",
    "http_reachable": "वेबसाइट की जाँच नहीं हो सकी",
    "http_status": "वेबसाइट ने त्रुटि प्रतिक्रिया भेजी",
    "https": "वेबसाइट HTTPS से शुरू नहीं होती",
    "legacy_tls": "पुराना TLS प्रोटोकॉल सक्षम है",
    "mixed_content_hint": "एक असुरक्षित पृष्ठ संसाधन मिला",
    "mta_sts": "MTA-STS नहीं मिला",
    "mx": "कोई मेल एक्सचेंजर नहीं मिला",
    "nosniff_invalid": "Content type सुरक्षा का मान असमर्थित है",
    "ownership_verified": "डोमेन स्वामित्व सत्यापित हुआ",
    "public_source_maps": "स्रोत मानचित्र सार्वजनिक रूप से उपलब्ध हैं",
    "redirect_limit": "बहुत अधिक रीडायरेक्ट",
    "request_loop": "पृष्ठ एक ही अनुरोध कई बार दोहराता है",
    "secret_check_incomplete": "सार्वजनिक कोड केवल आंशिक रूप से जाँचा गया",
    "security_txt": "कोई security.txt संपर्क नहीं मिला",
    "security_txt_invalid": "security.txt की समीक्षा आवश्यक है",
    "server_disclosure": "सर्वर तकनीक प्रकट होती है",
    "slow_api": "कुछ एंडपॉइंट धीरे जवाब देते हैं",
    "spf": "SPF रिकॉर्ड नहीं मिला",
    "spf_multiple": "एक से अधिक SPF रिकॉर्ड मिले",
    "spf_permissive": "SPF हर प्रेषक की अनुमति देता है",
    "tls": "TLS जाँच पूरी नहीं हो सकी",
    "tls_certificate_invalid": "TLS प्रमाणपत्र सत्यापन विफल रहा",
    "tls_expired": "TLS प्रमाणपत्र समाप्त लगता है",
    "tls_expiry": "TLS प्रमाणपत्र जल्द समाप्त होगा",
    "tls_rpt": "TLS रिपोर्टिंग नहीं मिली",
    "tls_valid": "TLS प्रमाणपत्र वर्तमान में वैध है",
    "tls_weak_cipher": "कमजोर TLS सिफ़र का उपयोग हुआ",
    "vulnerable_dependency": "कमजोर निर्भरता मिली",
    "vulnerable_dependency_more": "और कमजोर पैकेज मिले"
  },
  mr: {
    "anonymous_sensitive_data": "एका अंतिम बिंदूने लॉगिनशिवाय वैयक्तिक किंवा गुप्त दिसणारे फील्ड पाठवले",
    "api_server_errors": "अंतिम बिंदूंनी सर्व्हर त्रुटी पाठवल्या",
    "browser_check_unavailable": "ब्राउझर-स्तर तपासणी चालली नाही",
    "browser_errors": "लोड होताना ब्राउझर त्रुटी आल्या",
    "caa": "CAA नोंद सापडली नाही",
    "cms_hint": "WordPress वापरात असल्याचे दिसते",
    "code_cors_wildcard": "CORS प्रत्येक उगमाला परवानगी देतो",
    "code_debug_on": "कोडमध्ये डीबग मोड सक्षम आहे",
    "code_eval": "eval() किंवा new Function() वापरले जाते",
    "code_hardcoded_secret": "कोडमध्ये गुप्त पासवर्ड किंवा की लिहिली असल्याचे दिसते",
    "code_html_injection": "चलमधून HTML घातले जाते",
    "code_scan_scope": "हे कोड स्कॅन काय व्यापते",
    "code_sql_concat": "डेटाबेस क्वेरी मजकूर जोडून बनवली जाते",
    "code_tls_disabled": "प्रमाणपत्र तपासणी बंद आहे",
    "committed_env_file": ".env फाईल रेपोमध्ये कमिट केली आहे",
    "cookie_flags": "एका कुकीमध्ये सुरक्षा ध्वज गायब आहेत",
    "cors_reflects_origin": "कोणतीही वेबसाइट इथे लॉगिन विनंत्या करू शकते",
    "cors_wildcard_code": "CORS प्रत्येक उगमाला परवानगी देतो",
    "deep_check_incomplete": "सखोल तपासणी पूर्ण होऊ शकली नाही",
    "dependency_check_incomplete": "अवलंबित्व पूर्ण तपासता आले नाही",
    "dkim": "सामान्य DKIM निवडक सापडले नाहीत",
    "dmarc": "DMARC धोरण सापडले नाही",
    "dmarc_invalid": "DMARC धोरण तपासणी आवश्यक आहे",
    "dmarc_monitoring": "DMARC फक्त निरीक्षण मोडमध्ये आहे",
    "dns_lookup_incomplete": "एका DNS तपासणी पूर्ण होऊ शकली नाही",
    "dnssec": "DNSSEC पुष्टी झाली नाही",
    "endpoints_observed": "पृष्ठाने काही API अंतिम बिंदू बोलावले",
    "exposed_env_file": ".env फाईल सार्वजनिकपणे डाउनलोड होऊ शकते",
    "exposed_git_folder": ".git फोल्डर सार्वजनिकपणे वाचता येतो",
    "frame_protection": "क्लिकजॅकिंग सुरक्षा सापडली नाही",
    "header_content-security-policy": "Content Security Policy सापडली नाही",
    "header_cross-origin-embedder-policy": "Cross-Origin Embedder Policy गायब आहे",
    "header_cross-origin-opener-policy": "Cross-Origin Opener Policy गायब आहे",
    "header_permissions-policy": "Browser feature policy गायब आहे",
    "header_referrer-policy": "Referrer policy गायब आहे",
    "header_strict-transport-security": "HTTPS कायम ठेवण्याची सेटिंग गायब आहे",
    "header_x-content-type-options": "Content type सुरक्षा गायब आहे",
    "hsts_disabled": "HSTS बंद आहे किंवा अवैध आहे",
    "http_reachable": "वेबसाइट तपासता आली नाही",
    "http_status": "वेबसाइटने त्रुटी प्रतिसाद पाठवला",
    "https": "वेबसाइट HTTPS वरून सुरू होत नाही",
    "legacy_tls": "जुना TLS प्रोटोकॉल सक्षम आहे",
    "mixed_content_hint": "एक असुरक्षित पृष्ठ संसाधन सापडले",
    "mta_sts": "MTA-STS सापडला नाही",
    "mx": "मेल एक्सचेंजर सापडला नाही",
    "nosniff_invalid": "Content type सुरक्षा मूल्य असमर्थित आहे",
    "ownership_verified": "डोमेन मालकी पडताळली",
    "public_source_maps": "स्रोत नकाशे सार्वजनिकपणे उपलब्ध आहेत",
    "redirect_limit": "खूप जास्त रीडायरेक्ट",
    "request_loop": "पृष्ठ एकच विनंती अनेकदा करतो",
    "secret_check_incomplete": "सार्वजनिक कोड फक्त अंशतः तपासला गेला",
    "security_txt": "security.txt संपर्क सापडला नाही",
    "security_txt_invalid": "security.txt तपासणी आवश्यक आहे",
    "server_disclosure": "सर्व्हर तंत्रज्ञान उघड होते",
    "slow_api": "काही अंतिम बिंदू हळूहळू प्रतिसाद देतात",
    "spf": "SPF नोंद सापडली नाही",
    "spf_multiple": "एकापेक्षा जास्त SPF नोंदी सापडल्या",
    "spf_permissive": "SPF प्रत्येक पाठवणाऱ्याला परवानगी देतो",
    "tls": "TLS तपासणी पूर्ण होऊ शकली नाही",
    "tls_certificate_invalid": "TLS प्रमाणपत्र पडताळणी अयशस्वी झाली",
    "tls_expired": "TLS प्रमाणपत्र कालबाह्य झाल्याचे दिसते",
    "tls_expiry": "TLS प्रमाणपत्र लवकर कालबाह्य होणार आहे",
    "tls_rpt": "TLS अहवाल सापडला नाही",
    "tls_valid": "TLS प्रमाणपत्र सध्या वैध आहे",
    "tls_weak_cipher": "कमकुवत TLS सायफर वापरला गेला",
    "vulnerable_dependency": "कमकुवत अवलंबित्व सापडले",
    "vulnerable_dependency_more": "आणखी कमकुवत पॅकेजेस सापडले"
  },
};
function displayTitle(checkId, title) {
  return TITLE_WORDS[uiLang]?.[checkId] || title;
}

function localeTag() { return uiLang === "hi" ? "hi-IN" : uiLang === "mr" ? "mr-IN" : "en"; }
function unlockText(report) {
  if (uiLang === "hi") {
    return `आप शीर्ष ${report.free_issue_count} समस्याएँ पूरी तरह देख सकते हैं। ${report.locked_count} और निष्कर्ष लॉक हैं। पूरी ऑडिट बुक करें, फिर हमारा भेजा कोड डालें।`;
  }
  if (uiLang === "mr") {
    return `तुम्ही शीर्ष ${report.free_issue_count} समस्या पूर्णपणे पाहू शकता. आणखी ${report.locked_count} निष्कर्ष लॉक आहेत. पूर्ण ऑडिट बुक करा, मग आम्ही पाठवलेला कोड घाला.`;
  }
  const issues = report.free_issue_count === 1 ? "issue" : "issues";
  const findings = report.locked_count === 1 ? "finding is" : "findings are";
  return `You can see the top ${report.free_issue_count} ${issues} in full. ${report.locked_count} more ${findings} locked. Book the full audit, then enter the code we send you.`;
}
function applyLang(lang) {
  uiLang = STRINGS[lang] ? lang : "en";
  document.documentElement.lang = uiLang;
  document.querySelectorAll("[data-i18n]").forEach((node) => { node.textContent = t(node.dataset.i18n); });
  const picker = $("#lang-select");
  if (picker) picker.value = uiLang;
  try { localStorage.setItem("evidara-lang", uiLang); } catch { /* private mode */ }
  if (currentAnalysis) renderAnalysis(currentAnalysis);
  // Re-fetch the open report so finding titles/explanations/fixes switch language too.
  // Any failure here leaves the UI language switched (titles fall back client-side).
  try {
    if (currentReportId && reportSection && !reportSection.hidden) {
      const reportId = currentReportId;
      const version = ++reportLoadVersion;
      fetch(`/api/scans/${encodeURIComponent(reportId)}?lang=${encodeURIComponent(uiLang)}`)
        .then((response) => (response.ok ? response.json() : null))
        .then((report) => { if (report && version === reportLoadVersion) renderReport(report, false); })
        .catch(() => { /* keep the current-language report on screen */ });
    }
  } catch { /* language switching itself must never fail */ }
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
  chips.append(chip(sevWord(item.severity), item.severity));
  chips.append(item.locked ? chip(t("locked_word"), "locked") : chip(`${confWord(item.confidence)} ${t("confidence_word")}`, "proof"));
  card.append(chips, el("h4", "", displayTitle(item.check_id, item.title)), el("p", "", item.explanation));
  if (!item.locked) {
    const fix = el("div", "fix");
    fix.append(el("strong", "", t("what_to_do")), el("span", "", item.fix));
    card.append(fix, el("p", "owner", `${t("best_contact")}: ${item.owner}`));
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
  risk.textContent = `${sevWord(analysis.risk_level)} ${t("risk_word")}`;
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
    chips.append(chip(sevWord(step.severity), step.severity), chip(`${confWord(step.confidence)} ${t("confidence_word")}`, "proof"), chip(effortWord(step.effort), "info"));
    body.append(el("strong", "", displayTitle(step.check_id, step.title)), chips, el("p", "owner", `${t("next_contact")}: ${step.owner}`));
    item.append(el("span", "rank", String(step.rank)), body);
    return item;
  }));
  $("#analyst-notes").textContent = [...analysis.coverage.notes.map((note) => `${t("not_fully_checked")}: ${note.replace(/\.$/, "")}.`), ...analysis.limits].join(" ");
}

async function showBooking(domain, report) {
  const version = ++bookingVersion;
  const link = $("#book-link");
  link.hidden = true;
  try {
    const configData = await (await fetch("/api/config")).json();
    githubPrEnabled = configData.github_pr_enabled === true;
    const { booking_email: email } = configData;
    if (version !== bookingVersion || !email) return;
    // The report ID is sent only for locked reports, so the operator can issue the unlock code.
    const body = report.locked ? `Report ID: ${report.id}` : "";
    link.href = `mailto:${email}?subject=${encodeURIComponent(`Audit request: ${domain}`)}&body=${encodeURIComponent(body)}`;
    link.hidden = false;
  } catch { /* The report still works without booking. */ }
}

function animateScore(target) {
  const number = $("#score");
  const ring = $("#score-ring");
  if (reduceMotion) {
    number.textContent = String(target);
    ring.style.setProperty("--pct", String(target));
    return;
  }
  const started = performance.now();
  const tick = (now) => {
    const progress = Math.min(1, (now - started) / 700);
    const eased = 1 - (1 - progress) ** 3;
    const value = Math.round(target * eased);
    number.textContent = String(value);
    ring.style.setProperty("--pct", String(value));
    if (progress < 1) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
}

function fixpackSummaryText(result) {
  const n = result.applied.length;
  if (uiLang === "hi") {
    return `स्कोर ${result.score_before} → ${result.score_after} · ${n} स्वचालित सुधार लागू ${result.verified ? "और पुनः जाँच से सत्यापित" : "(सत्यापन आंशिक)"}`;
  }
  if (uiLang === "mr") {
    return `स्कोअर ${result.score_before} → ${result.score_after} · ${n} स्वयंचलित दुरुस्त्या लागू ${result.verified ? "आणि पुन्हा तपासणीने पडताळल्या" : "(पडताळणी अंशतः)"}`;
  }
  return `Score ${result.score_before} → ${result.score_after} · ${n} automatic fix${n === 1 ? "" : "es"} applied${result.verified ? ", all verified by re-scan" : ", verification partial"}`;
}

function setupFixpack(report) {
  const card = $("#fixpack");
  const isCode = String(report.domain || "").startsWith("github.com/");
  card.hidden = !isCode;
  if (!isCode) return;
  const button = $("#fixpack-button");
  const download = $("#fixpack-download");
  const summary = $("#fixpack-summary");
  const appliedList = $("#fixpack-applied");
  const guidedBox = $("#fixpack-guided");
  const guidedTitle = $("#fixpack-guided-title");
  const prButton = $("#fixpack-pr-button");
  const prLink = $("#fixpack-pr-link");
  const note = $("#fixpack-note");
  summary.textContent = "";
  appliedList.replaceChildren();
  guidedBox.replaceChildren();
  guidedBox.hidden = true;
  guidedTitle.hidden = true;
  prLink.hidden = true;
  prButton.hidden = !githubPrEnabled;
  note.textContent = "";
  download.hidden = true;
  button.disabled = false;
  button.textContent = t("fixpack_button");
  button.onclick = async () => {
    button.disabled = true;
    button.textContent = t("fixpack_checking");
    try {
      const response = await fetch(`/api/scans/${encodeURIComponent(report.id)}/fix-pack`, { method: "POST" });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(typeof result.detail === "string" ? result.detail : t("fixpack_failed"));
      if (!result.applied || result.applied.length === 0) {
        summary.textContent = t("fixpack_none");
        return;
      }
      summary.textContent = fixpackSummaryText(result);
      appliedList.replaceChildren(...result.applied.map((entry) => {
        const item = el("li");
        const body = el("div");
        body.append(el("strong", "", entry.summary), el("p", "owner", `${entry.file}${entry.count > 1 ? ` ×${entry.count}` : ""}`));
        item.append(el("span", "rank", "✓"), body);
        return item;
      }));
      const patchBlob = new Blob([result.patch || ""], { type: "text/plain" });
      download.href = URL.createObjectURL(patchBlob);
      download.download = `evidara-fix-${String(report.id).slice(0, 8)}.patch`;
      download.textContent = t("fixpack_download");
      download.hidden = false;
      if (result.guided && result.guided.length > 0) {
        guidedBox.replaceChildren(...result.guided.map((entry) => {
          const block = el("div");
          block.append(el("p", "guide-title", `${entry.title}${entry.locations && entry.locations.length ? ` (${entry.locations.join(", ")})` : ""}`),
                       el("p", "", entry.steps));
          return block;
        }));
        guidedBox.hidden = false;
        guidedTitle.hidden = false;
      }
      note.textContent = (result.verified ? t("fixpack_verified") : t("fixpack_partial"))
        + (result.truncated ? ` ${t("fixpack_truncated")}` : "");
    } catch (error) {
      note.textContent = error instanceof TypeError ? t("err_network") : error.message;
    } finally {
      button.disabled = false;
      button.textContent = t("fixpack_button");
    }
  };
  prButton.onclick = async () => {
    const installationId = window.prompt(t("fixpack_install_prompt"), "");
    if (!installationId || !/^\d+$/.test(installationId.trim())) return;
    prButton.disabled = true;
    prButton.textContent = t("fixpack_pr_checking");
    try {
      const response = await fetch(`/api/scans/${encodeURIComponent(report.id)}/fix-pack/pr`, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ installation_id: installationId.trim(), consent: true }),
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(typeof result.detail === "string" ? result.detail : t("fixpack_pr_failed"));
      prLink.href = result.pr_url;
      prLink.textContent = t("fixpack_view_pr");
      prLink.hidden = false;
      summary.textContent = fixpackSummaryText({
        applied: (result.files_changed || []).map(() => ({})),
        score_before: result.score_before, score_after: result.score_after, verified: true,
      });
    } catch (error) {
      note.textContent = error instanceof TypeError ? t("err_network") : error.message;
    } finally {
      prButton.disabled = false;
      prButton.textContent = t("fixpack_pr_button");
    }
  };
}

function renderReport(report, scroll = true) {
  currentReportId = report.id;
  reportError.hidden = true;
  document.title = `${report.domain} — Evidara`;
  $("#report-title").textContent = report.domain;
  $("#report-meta").textContent = `${t("scanned_word")} ${new Date(report.created_at).toLocaleString(localeTag())} · ${t("expires_word")} ${new Date(report.expires_at).toLocaleDateString(localeTag())}`;
  const incomplete = report.partial ?? report.analysis?.coverage?.partial ?? false;
  animateScore(report.score);
  $("#grade-label").textContent = `${incomplete ? t("provisional_word") : t("grade_word")} ${report.grade}`;
  const ring = $("#score-ring");
  ring.dataset.grade = String(report.grade).toLowerCase();
  const count = report.findings.length;
  $("#finding-count").textContent = count === 0 ? t("no_findings") : `${count} ${count === 1 ? t("finding_word") : t("findings_word")}`;

  // Downloads rely on the HttpOnly unlock cookie (no secret in the URL).
  $("#export-link").href = `/api/scans/${encodeURIComponent(report.id)}/export.json?lang=${encodeURIComponent(uiLang)}`;
  $("#pdf-link").href = `/api/scans/${encodeURIComponent(report.id)}/export.pdf?lang=${encodeURIComponent(uiLang)}`;
  $("#export-link").hidden = Boolean(report.locked);
  $("#pdf-link").hidden = Boolean(report.locked);

  const unlock = $("#unlock-box");
  unlock.hidden = !report.locked;
  if (report.locked) {
    $("#unlock-text").textContent = unlockText(report);
    say($("#unlock-error"), report.unlock_invalid ? t("unlock_invalid") : "", true);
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
          say($("#unlock-error"), response.status === 429 ? t("unlock_too_many") : t("unlock_invalid"), true);
        }
      } catch {
        say($("#unlock-error"), t("err_network"), true);
      }
    };
  }

  $("#coverage-note").textContent = incomplete ? t("coverage_partial") : t("coverage_complete");

  const filter = $("#severity-filter");
  filter.value = "all";
  filter.onchange = () => {
    findingsRoot.querySelectorAll(".finding").forEach((card) => {
      card.hidden = filter.value !== "all" && !(filter.value === "high"
        ? card.classList.contains("high") || card.classList.contains("critical")
        : card.classList.contains(filter.value));
    });
  };
  findingsRoot.replaceChildren(...(count ? report.findings.map(renderFinding) : [el("p", "empty-state", t("empty_state"))]));

  $("#print-report").onclick = () => window.print();
  $("#delete-report").onclick = async () => {
    if (!window.confirm(t("delete_confirm"))) return;
    try {
      const response = await fetch(`/api/scans/${encodeURIComponent(report.id)}`, { method: "DELETE" });
      if (response.status === 204) {
        currentReportId = null;
        reportSection.hidden = true;
        history.replaceState(null, "", "/");
        toast(t("deleted_toast"));
      } else if (response.status === 402) {
        toast(t("unlock_first_toast"));
      } else if (response.status === 404) {
        toast(t("not_found_toast"));
      } else {
        toast(t("delete_failed"));
      }
    } catch { toast(t("err_network")); }
  };
  $("#monitor-report").onclick = async () => {
    try {
      const response = await fetch("/api/monitors", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: report.url, consent: true }),
      });
      const result = await response.json().catch(() => ({}));
      if (!response.ok || !result.manage_token) throw new Error(typeof result.detail === "string" ? result.detail : t("monitor_failed"));
      toast(t("monitor_done"));
      window.prompt(t("monitor_token_prompt"), result.manage_token);
    } catch (error) {
      toast(error instanceof TypeError ? t("err_network") : error.message);
    }
  };
  $("#copy-link").onclick = async () => {
    try { await navigator.clipboard.writeText(`${location.origin}/#report=${report.id}`); toast(t("link_copied")); }
    catch { toast(t("copy_unavailable")); }
  };
  reportSection.hidden = false;
  showBooking(report.domain, report);
  renderAnalysis(report.analysis);
  setupFixpack(report);
  history.replaceState(null, "", `/#report=${report.id}`);
  if (scroll) reportSection.scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
  if (scroll) $("#report-title").focus({ preventScroll: true });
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
      const reportResponse = await fetch(`/api/scans/${encodeURIComponent(job.report_id)}?lang=${encodeURIComponent(uiLang)}`);
      const report = await reportResponse.json().catch(() => ({}));
      if (!reportResponse.ok) throw new Error(typeof report.detail === "string" ? report.detail : t("err_report_load"));
      return report;
    }
    if (job.status === "failed") throw new Error(job.error || t("err_scan_failed"));
    say(note, `${t("checking")} ${Math.round((Date.now() - startedAt) / 1000)}s`);
  }
  throw new Error(t("err_scan_timeout"));
}

async function runScan({ endpoint, body, button, idle, note, asyncJob = false }) {
  const version = ++reportLoadVersion;
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  button.replaceChildren(el("span", "spinner"), document.createTextNode(` ${t("checking")}`));
  try {
    const response = await fetch(endpoint, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ lang: uiLang, ...body }) });
    let payload = {};
    try { payload = await response.json(); } catch { /* Use the generic message below. */ }
    if (version !== reportLoadVersion) return; // superseded by a newer navigation/scan
    if (!response.ok) throw new Error(typeof payload.detail === "string" ? payload.detail : t("err_scan_failed"));
    if (asyncJob && response.status === 202 && payload.job_id) {
      payload = await pollScanJob(payload.job_id, version, note);
      if (payload === null) return; // superseded by a newer navigation/scan
    }
    say(note, t("report_ready"));
    unlockCode = null;
    renderReport(payload);
  } catch (error) {
    if (version === reportLoadVersion) {
      say(note, error instanceof TypeError ? t("err_network") : error.message, true);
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
  say(note, t("err_consent_first"), true);
  checkbox.focus();
  return true;
}

const siteForm = $("#scan-form");
siteForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const note = $("#form-message");
  const address = siteForm.url.value.trim();
  if (!address) { say(note, t("enter_site"), true); siteForm.url.focus(); return; }
  if (needConsent($("#consent"), note)) return;
  say(note, t("checking_site"));
  runScan({ endpoint: "/api/scans/async", body: { url: address, consent: true, deep: $("#deep").checked }, button: $("#submit-button"), idle: t("scan_submit"), note, asyncJob: true });
});

const codeForm = $("#code-form");
codeForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const note = $("#code-message");
  let address = $("#repo-url").value.trim();
  if (!address) { say(note, t("enter_repo"), true); $("#repo-url").focus(); return; }
  if (/^(www\.)?github\.com\//i.test(address)) address = `https://${address}`;
  if (needConsent($("#code-consent"), note)) return;
  say(note, t("checking_code"));
  runScan({ endpoint: "/api/code-scans/async", body: { repo_url: address, consent: true }, button: $("#code-button"), idle: t("code_submit"), note, asyncJob: true });
});

$("#proof-button").addEventListener("click", async () => {
  const box = $("#proof-steps");
  box.replaceChildren();
  const address = siteForm.url.value.trim();
  if (!address) { box.append(el("p", "", t("enter_site_first"))); return; }
  try {
    const response = await fetch("/api/verification", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: address, consent: true }) });
    const data = await response.json();
    if (!response.ok) { box.append(el("p", "", typeof data.detail === "string" ? data.detail : t("proof_unavailable"))); return; }
    box.append(el("p", "", t("proof_option1").replace("{type}", data.dns_type).replace("{name}", data.dns_name).replace("{value}", data.dns_value)),
               el("p", "", t("proof_option2").replace("{path}", data.file_path).replace("{content}", data.file_content)));
  } catch { box.append(el("p", "", t("proof_network"))); }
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
    const query = new URLSearchParams({ lang: uiLang });
    if (unlockCode) query.set("unlock", unlockCode);
    const response = await fetch(`/api/scans/${encodeURIComponent(reportId)}?${query}`);
    if (version !== reportLoadVersion) return;
    if (!response.ok) {
      showReportError(response.status === 503 ? t("err_storage") : t("err_report_missing"));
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
    if (version === reportLoadVersion) showReportError(t("err_network"));
  }
}
/* Hide the API-docs footer link when docs are disabled on this deployment. */
async function loadConfigHints() {
  try {
    const data = await (await fetch("/api/config")).json();
    githubPrEnabled = data.github_pr_enabled === true;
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
