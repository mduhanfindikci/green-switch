const invoke = window.__TAURI__.core.invoke;
const listen = window.__TAURI__.event.listen;

let currentState = null;
let currentLang = "tr";

const I18N = {
  tr: {
    quit: "Çıkış",
    turnOn: "Aç",
    turnOff: "Kapat",
    waiting: "Bekleyin...",
    doorsTitle: "Kapılar",
    trustPill: "Sıfır VPN · Sıfır Kök Sertifika",
    btnTest: "Bağlantıyı Test Et",
    btnDiff: "Neler Değişti?",
    btnUninstall: "Tamamen Kaldır",
    btnRestore: "Ağı İlk Haline Döndür",
    back: "← Geri",
    sheetTest: "Bağlantı Testi",
    retest: "Tekrarla",
    sheetDiff: "Neler Değişti?",
    restoreShort: "Geri Yükle",
    sheetUninstall: "Tamamen Kaldır",
    appRunning: "Uygulama açık",
    appClosed: "Uygulama kapalı",
    onlyWhenAppOpen: "Sadece seçili uygulama açıkken çalıştır",
    testingTitle: "Bağlantı katmanları test ediliyor...",
    testingSub: "Sisteme dokunulmaz, diske tek bayt log yazılmaz (yaklaşık 5 sn).",
    localOk: "Yerel açım uygun",
    localWarn: "Ek kontrol gerekiyor",
    durationLabel: "Süre",
    diskLabel: "Disk yazımı",
    bytesUnit: "bayt",
    layersTitle: "Katman Sonuçları",
    lInternet: "İnternet",
    lDns: "DNS",
    lTls: "TLS / DPI",
    lUdp: "Ses / UDP",
    recTitle: "Öneri",
    testFailTitle: "Test tamamlanamadı",
    diffLoading: "Mevcut ağ durumu okunuyor...",
    diffSummary: "Anlık Özet",
    diffActiveTitle: "Şu An Dokunulan Ayarlar",
    diffActiveNone: "Şu an uygulanan hiçbir geçici ayar yok.",
    diffUntouchedTitle: "Dokunulmayan Güvenlik Garantileri",
    diffFailTitle: "Ağ durumu okunamadı",
    uninstallLoading: "Mac'teki Green Switch izleri taranıyor...",
    uninstallTitle: "Kalıntısız Tek Tıkla Kaldırma",
    uninstallDesc:
      "Bu işlem çalışan kapıyı kapatır, ağ ayarlarınızı ilk haline döndürür ve aşağıda listelenen Green Switch'e ait tüm izleri siler. Sistem dosyaları (/Library/PrivilegedHelperTools) için yönetici izni, kullanıcı dosyaları ise doğrudan standart kullanıcı yetkisiyle temizlenir. Mac'inizde hiçbir System Extension veya Kök Sertifika (Root CA) bırakılmaz.",
    ariaLanguage: "Dil seçimi",
    ariaControls: "Kontroller",
    checkedPaths: "Denetlenen Yollar",
    existingUnit: "mevcut",
    exists: "Mevcut",
    absent: "Yok",
    includeAppLabel: "/Applications/GreenSwitch.app paketini de sil",
    confirmUninstallBtn: "Uygulamayı ve Tüm İzlerini Sil",
    uninstallingBtn: "Temizleniyor ve doğrulanıyor...",
    uninstallDone: "✓ Tamamen Temizlendi",
    uninstallPartial: "Kısmi Temizlik",
    removedCount: "Silinen öğe sayısı",
    closeAppBtn: "Uygulamayı Kapat",
    uninstallFailTitle: "Kaldırma Tamamlanamadı",
    uninstallPlanFail: "Kaldırma planı okunamadı",
    postExitNote:
      "Uygulamayı Kapat dediğinizde WebKit kapanış önbellekleri de 1 saniye içinde otomatik süpürülür (0 bayt kalıntı).",
  },
  en: {
    quit: "Quit",
    turnOn: "Turn On",
    turnOff: "Turn Off",
    waiting: "Please wait...",
    doorsTitle: "Doors",
    trustPill: "Zero VPN · Zero Root CA",
    btnTest: "Test Connection",
    btnDiff: "What Changed?",
    btnUninstall: "Uninstall",
    btnRestore: "Restore Network",
    back: "← Back",
    sheetTest: "Connection Test",
    retest: "Re-test",
    sheetDiff: "What Changed?",
    restoreShort: "Restore",
    sheetUninstall: "Uninstall",
    appRunning: "App running",
    appClosed: "App closed",
    onlyWhenAppOpen: "Only run when selected app is open",
    testingTitle: "Testing connection layers...",
    testingSub: "Read-only probe — zero system changes, zero disk logs (~5 sec).",
    localOk: "Local bypass works",
    localWarn: "Extra review needed",
    durationLabel: "Duration",
    diskLabel: "Disk writes",
    bytesUnit: "bytes",
    layersTitle: "Layer Results",
    lInternet: "Internet",
    lDns: "DNS",
    lTls: "TLS / DPI",
    lUdp: "Voice / UDP",
    recTitle: "Recommendation",
    testFailTitle: "Test could not complete",
    diffLoading: "Inspecting current network state...",
    diffSummary: "Live Summary",
    diffActiveTitle: "Currently Touched Settings",
    diffActiveNone: "No temporary network settings are currently active.",
    diffUntouchedTitle: "Untouched Security Guarantees",
    diffFailTitle: "Could not read network state",
    uninstallLoading: "Scanning Green Switch traces on this Mac...",
    uninstallTitle: "Zero-Residue One-Click Uninstall",
    uninstallDesc:
      "This stops any active door, restores your network to its original state, and removes every Green Switch file listed below. Administrator approval is used only for system helper files (/Library/PrivilegedHelperTools); your user folder is cleaned strictly without root privileges. Zero System Extensions and zero Root CAs are ever installed.",
    ariaLanguage: "Language",
    ariaControls: "Controls",
    checkedPaths: "Audited Paths",
    existingUnit: "found",
    exists: "Found",
    absent: "None",
    includeAppLabel: "Also delete /Applications/GreenSwitch.app",
    confirmUninstallBtn: "Remove App and All Traces",
    uninstallingBtn: "Cleaning & verifying...",
    uninstallDone: "✓ Completely Cleaned",
    uninstallPartial: "Partial Cleanup",
    removedCount: "Removed items",
    closeAppBtn: "Close App",
    uninstallFailTitle: "Uninstall Failed",
    uninstallPlanFail: "Could not inspect uninstall plan",
    postExitNote:
      "When you click Close App, any WebKit shutdown cache folders are swept automatically within 1 second (0 bytes left).",
  },
};

function t(key) {
  return (I18N[currentLang] || I18N.tr)[key] || key;
}

const elStatusDot = document.getElementById("status-dot");
const elMasterBtn = document.getElementById("master-btn");
const elMasterLabel = document.getElementById("master-btn-label");
const elHeadline = document.getElementById("status-headline");
const elSubtext = document.getElementById("status-subtext");
const elErrorBanner = document.getElementById("error-banner");
const elErrorText = document.getElementById("error-text");
const elDoorsList = document.getElementById("doors-list");

const elTestContent = document.getElementById("test-content");
const elDiffContent = document.getElementById("diff-content");
const elUninstallContent = document.getElementById("uninstall-content");

function showView(viewId) {
  document.querySelectorAll(".view").forEach((el) => {
    const isActive = el.id === viewId;
    el.classList.toggle("active", isActive);
    el.setAttribute("aria-hidden", String(!isActive));
  });
  const activeEl = document.getElementById(viewId);
  if (activeEl) {
    const focusTarget =
      viewId === "view-main"
        ? document.getElementById("master-btn")
        : activeEl.querySelector("[data-back]");
    if (focusTarget) {
      focusTarget.focus();
    }
  }
}

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function applyStaticLabels() {
  document.documentElement.lang = currentLang;
  document.getElementById("btn-quit").textContent = t("quit");
  document.getElementById("lbl-doors-title").textContent = t("doorsTitle");
  document.getElementById("lbl-trust-pill").textContent = t("trustPill");
  document.getElementById("lbl-btn-test").textContent = t("btnTest");
  document.getElementById("lbl-btn-diff").textContent = t("btnDiff");
  document.getElementById("lbl-btn-uninstall").textContent = t("btnUninstall");
  document.getElementById("btn-restore-inline").textContent = t("btnRestore");
  document.getElementById("title-sheet-test").textContent = t("sheetTest");
  document.getElementById("btn-retest").textContent = t("retest");
  document.getElementById("title-sheet-diff").textContent = t("sheetDiff");
  document.getElementById("btn-diff-restore").textContent = t("restoreShort");
  document.getElementById("title-sheet-uninstall").textContent = t("sheetUninstall");
  document.querySelectorAll("[data-back]").forEach((b) => {
    b.textContent = t("back");
  });
  document.getElementById("lang-group").setAttribute("aria-label", t("ariaLanguage"));
  document.getElementById("control-bar").setAttribute("aria-label", t("ariaControls"));
  const trBtn = document.getElementById("lang-tr");
  const enBtn = document.getElementById("lang-en");
  trBtn.classList.toggle("active", currentLang === "tr");
  enBtn.classList.toggle("active", currentLang === "en");
  trBtn.setAttribute("aria-pressed", String(currentLang === "tr"));
  enBtn.setAttribute("aria-pressed", String(currentLang === "en"));
}

function renderState(state) {
  currentState = state;
  currentLang = state.language === "en" ? "en" : "tr";
  applyStaticLabels();

  const vs = state.visual_state || "gray";
  elStatusDot.className = `status-dot dot-${vs}`;
  elMasterBtn.className = `master-switch state-${vs}`;
  elMasterBtn.disabled = vs === "yellow";
  elMasterBtn.setAttribute("aria-pressed", String(Boolean(state.master_enabled)));

  if (vs === "yellow") {
    elMasterLabel.textContent = t("waiting");
  } else if (state.master_enabled) {
    elMasterLabel.textContent = t("turnOff");
  } else {
    elMasterLabel.textContent = t("turnOn");
  }

  elHeadline.textContent = state.status_headline;
  elSubtext.textContent = state.status_subtext;

  if (state.last_error) {
    elErrorText.textContent = state.last_error;
    elErrorBanner.classList.remove("hidden");
  } else {
    elErrorBanner.classList.add("hidden");
  }

  renderDoors(state.doors || []);
}

function renderDoors(doors) {
  elDoorsList.innerHTML = "";
  for (const door of doors) {
    const card = document.createElement("div");
    card.className = "door-card";

    const title = currentLang === "en" ? door.title_en : door.title_tr;
    const subtitle = currentLang === "en" ? door.subtitle_en : door.subtitle_tr;
    const hint = currentLang === "en" ? door.browser_hint_en : door.browser_hint_tr;
    const badgeClass = door.app_is_running ? "app-badge running" : "app-badge";
    const badgeText = door.app_is_running ? t("appRunning") : t("appClosed");

    card.innerHTML = `
      <div class="door-top">
        <div class="door-info">
          <div class="door-title-row">
            <span class="door-title">${escapeHtml(title)}</span>
            <span class="${badgeClass}">${escapeHtml(badgeText)}</span>
          </div>
          <span class="door-subtitle">${escapeHtml(subtitle)}</span>
        </div>
        <label class="toggle" aria-label="${escapeHtml(title)}">
          <input type="checkbox" role="switch" aria-checked="${door.enabled ? "true" : "false"}" class="door-enabled-toggle" data-door-id="${escapeHtml(door.id)}" ${door.enabled ? "checked" : ""} />
          <span class="toggle-slider"></span>
        </label>
      </div>
      <div class="door-auto-row">
        <label class="checkbox-row">
          <input type="checkbox" class="door-auto-toggle" data-door-id="${escapeHtml(door.id)}" ${door.only_when_app_running ? "checked" : ""} />
          <span>${escapeHtml(t("onlyWhenAppOpen"))}</span>
        </label>
        <p class="hint-text">${escapeHtml(hint)}</p>
      </div>
    `;

    const enabledInput = card.querySelector(".door-enabled-toggle");
    const autoInput = card.querySelector(".door-auto-toggle");

    const onChange = async () => {
      try {
        const updated = await invoke("set_door_preference", {
          doorId: door.id,
          enabled: enabledInput.checked,
          onlyWhenAppRunning: autoInput.checked,
        });
        renderState(updated);
      } catch (err) {
        showInlineError(String(err));
      }
    };

    enabledInput.addEventListener("change", onChange);
    autoInput.addEventListener("change", onChange);
    elDoorsList.appendChild(card);
  }
}

function showInlineError(msg) {
  elErrorText.textContent = msg;
  elErrorBanner.classList.remove("hidden");
}

function formatDiagnosticSummaryForLang(report) {
  if (currentLang !== "en") {
    return {
      headline: report.verdict.headline_tr,
      details: report.verdict.details_tr,
      nextStep: report.verdict.next_step_tr,
      internet: report.baseline.summary_tr,
      dns: report.dns.summary_tr,
      tls: report.tcp_tls.summary_tr,
      udp: report.udp_voice.summary_tr,
    };
  }

  const verdictMap = {
    internet_offline: "No internet connection detected.",
    no_block_detected: "No blocking detected for Discord on this network.",
    dns_block_only: "DNS blocking only — local encrypted Split-DNS is sufficient.",
    tls_dpi_local_bypass_works: "TLS (SNI) DPI detected — local fragmentation unlocks it directly!",
    dns_and_tls_dpi_local_bypass_works:
      "Both DNS and TLS (SNI) DPI detected — local split bypass works 100%!",
    strict_dpi_needs_advanced_desync: "Strict stateful DPI detected — simple splitting was not enough.",
    hard_ip_block_detected: "Direct IP-level block detected.",
  };

  return {
    headline: verdictMap[report.verdict.code] || report.verdict.headline_tr,
    details: report.verdict.local_bypass_feasible
      ? "Verified end-to-end TLS 1.3 handshake to real Discord servers with zero VPN, zero Root CA, and zero third-party relays."
      : "This ISP applies restrictions beyond standard local TLS fragmentation.",
    nextStep: report.verdict.local_bypass_feasible
      ? "Green Switch can unlock Discord locally while leaving banking, games, and normal browsing untouched."
      : "No hidden server or tunnel is used. Please check your ISP line conditions.",
    internet: report.baseline.internet_reachable
      ? `Healthy (Control DNS: ${report.baseline.control_dns_rtt_ms ?? "-"} ms, TLS: ${report.baseline.control_tls_rtt_ms ?? "-"} ms).`
      : "Control probes failed — please check your Wi-Fi/Ethernet connection.",
    dns: report.dns.any_dns_blocked_or_poisoned
      ? `ISP DNS poisoning/blocking detected; encrypted DoH (${report.dns.doh_provider_used || "DoH"}) resolved real Discord IPs.`
      : "System DNS matches encrypted DoH cleanly.",
    tls: report.tcp_tls.any_dpi_block
      ? report.tcp_tls.local_split_bypass_confirmed
        ? "SNI DPI TCP RST confirmed; RFC 8446 TLS record fragmentation succeeded with verified TLS 1.3."
        : "SNI DPI blocked standard and local split TLS handshakes."
      : "Direct TLS 1.3 handshake succeeded with no DPI interference.",
    udp: report.udp_voice.general_udp_stun_ok
      ? "General UDP/STUN is open; Discord voice works directly once DNS + TLS signaling are unlocked."
      : "UDP/STUN did not respond (firewall or ISP UDP restriction possible).",
  };
}

function formatDiffForLang(diff) {
  if (currentLang !== "en") {
    return {
      summary: diff.summary_tr,
      active: diff.active_changes_tr,
      untouched: diff.untouched_guarantees_tr,
    };
  }

  const active = [];
  if (diff.active_green_switch_utun) {
    active.push(
      `1 ephemeral virtual door interface (${diff.active_green_switch_utun}) — strictly scoped to non-public ${diff.active_split_cidr || "198.18.0.0/15"}.`
    );
  }
  if (diff.green_switch_sc_dns_active) {
    active.push("In-memory (RAM-only) Split-DNS active strictly for Discord domains.");
  }
  if (diff.managed_etc_resolver_files && diff.managed_etc_resolver_files.length > 0) {
    active.push(`Managed /etc/resolver files: ${diff.managed_etc_resolver_files.join(", ")}`);
  }

  const iface = diff.primary_interface_current || "physical interface";
  const untouched = [
    `Banking, games, and all other websites: UNTOUCHED (Direct via ${iface}).`,
    `System Global DNS: ${diff.global_dns_unchanged ? "UNTOUCHED" : "Updated externally by macOS"}.`,
    "System Proxy Settings (HTTP/HTTPS/SOCKS): UNTOUCHED.",
    "Root CA Certificates / TLS Decryption (MITM): 0 installed (NEVER ADDED).",
  ];

  const summary = diff.green_switch_clean
    ? "Zero Green Switch changes active (0 residue). Your network is in its normal state."
    : `Green Switch is applying ${active.length} narrow temporary door rule(s); the rest of your system is untouched.`;

  return { summary, active, untouched };
}

async function runConnectionTestView() {
  showView("view-test");
  elTestContent.innerHTML = `
    <div class="loading-box">
      <p><strong>${escapeHtml(t("testingTitle"))}</strong></p>
      <p style="margin-top:6px;">${escapeHtml(t("testingSub"))}</p>
    </div>
  `;

  try {
    const report = await invoke("run_connection_test", { doorId: "discord" });
    const text = formatDiagnosticSummaryForLang(report);
    const verdictBadge = report.verdict.local_bypass_feasible
      ? `<span class="badge-ok">${escapeHtml(t("localOk"))}</span>`
      : `<span class="badge-warn">${escapeHtml(t("localWarn"))}</span>`;

    elTestContent.innerHTML = `
      <div class="info-card">
        <h3>${escapeHtml(text.headline)}</h3>
        <p>${escapeHtml(text.details)}</p>
        <p style="margin-top:4px;">${verdictBadge} · ${escapeHtml(t("durationLabel"))}: ${Number(report.duration_ms)} ms · ${escapeHtml(t("diskLabel"))}: ${Number(report.disk_writes_performed)} ${escapeHtml(t("bytesUnit"))}</p>
      </div>
      <div class="info-card">
        <h3>${escapeHtml(t("layersTitle"))}</h3>
        <ul class="clean-list">
          <li><span class="${report.baseline.internet_reachable ? "badge-ok" : "badge-err"}">●</span><span><strong>${escapeHtml(t("lInternet"))}:</strong> ${escapeHtml(text.internet)}</span></li>
          <li><span class="${report.dns.any_dns_blocked_or_poisoned ? "badge-warn" : "badge-ok"}">●</span><span><strong>${escapeHtml(t("lDns"))}:</strong> ${escapeHtml(text.dns)}</span></li>
          <li><span class="${report.tcp_tls.local_split_bypass_confirmed || !report.tcp_tls.any_dpi_block ? "badge-ok" : "badge-err"}">●</span><span><strong>${escapeHtml(t("lTls"))}:</strong> ${escapeHtml(text.tls)}</span></li>
          <li><span class="${report.udp_voice.general_udp_stun_ok ? "badge-ok" : "badge-warn"}">●</span><span><strong>${escapeHtml(t("lUdp"))}:</strong> ${escapeHtml(text.udp)}</span></li>
        </ul>
      </div>
      <div class="info-card">
        <h3>${escapeHtml(t("recTitle"))}</h3>
        <p>${escapeHtml(text.nextStep)}</p>
      </div>
    `;
  } catch (err) {
    elTestContent.innerHTML = `
      <div class="info-card">
        <h3>${escapeHtml(t("testFailTitle"))}</h3>
        <p>${escapeHtml(String(err))}</p>
      </div>
    `;
  }
}

async function openWhatChangedView() {
  showView("view-diff");
  elDiffContent.innerHTML = `<div class="loading-box">${escapeHtml(t("diffLoading"))}</div>`;

  try {
    const rawDiff = await invoke("get_what_changed");
    const diff = formatDiffForLang(rawDiff);

    const activeHtml =
      diff.active.length === 0
        ? `<p><span class="badge-ok">✓</span> ${escapeHtml(t("diffActiveNone"))}</p>`
        : `<ul class="clean-list">${diff.active
            .map((item) => `<li><span class="badge-ok">•</span><span>${escapeHtml(item)}</span></li>`)
            .join("")}</ul>`;

    const untouchedHtml = `<ul class="clean-list">${diff.untouched
      .map((item) => `<li><span class="badge-ok">✓</span><span>${escapeHtml(item)}</span></li>`)
      .join("")}</ul>`;

    elDiffContent.innerHTML = `
      <div class="info-card">
        <h3>${escapeHtml(t("diffSummary"))}</h3>
        <p>${escapeHtml(diff.summary)}</p>
      </div>
      <div class="info-card">
        <h3>${escapeHtml(t("diffActiveTitle"))}</h3>
        ${activeHtml}
      </div>
      <div class="info-card">
        <h3>${escapeHtml(t("diffUntouchedTitle"))}</h3>
        ${untouchedHtml}
      </div>
    `;
  } catch (err) {
    elDiffContent.innerHTML = `
      <div class="info-card">
        <h3>${escapeHtml(t("diffFailTitle"))}</h3>
        <p>${escapeHtml(String(err))}</p>
      </div>
    `;
  }
}

async function openUninstallView() {
  showView("view-uninstall");
  elUninstallContent.innerHTML = `<div class="loading-box">${escapeHtml(t("uninstallLoading"))}</div>`;

  try {
    const plan = await invoke("get_uninstall_plan", { includeApp: true });
    const rows = plan.artifacts
      .map((a) => {
        const badge = a.exists
          ? `<span class="badge-warn">${escapeHtml(t("exists"))}</span>`
          : `<span class="badge-ok">${escapeHtml(t("absent"))}</span>`;
        return `<li>${badge}<span class="mono-path">${escapeHtml(a.path)}</span></li>`;
      })
      .join("");

    elUninstallContent.innerHTML = `
      <div class="info-card">
        <h3>${escapeHtml(t("uninstallTitle"))}</h3>
        <p>${escapeHtml(t("uninstallDesc"))}</p>
      </div>
      <div class="info-card">
        <h3>${escapeHtml(t("checkedPaths"))} (${Number(plan.existing_count)} ${escapeHtml(t("existingUnit"))})</h3>
        <ul class="clean-list">${rows}</ul>
      </div>
      <div class="info-card">
        <label class="checkbox-row">
          <input type="checkbox" id="chk-include-app" />
          <span>${escapeHtml(t("includeAppLabel"))}</span>
        </label>
        <button id="btn-confirm-uninstall" class="primary-danger-btn" type="button" style="margin-top:8px;">
          ${escapeHtml(t("confirmUninstallBtn"))}
        </button>
      </div>
    `;

    const confirmBtn = document.getElementById("btn-confirm-uninstall");
    const chkApp = document.getElementById("chk-include-app");
    confirmBtn.addEventListener("click", async () => {
      confirmBtn.disabled = true;
      confirmBtn.textContent = t("uninstallingBtn");
      try {
        const report = await invoke("execute_uninstall", {
          includeApp: Boolean(chkApp.checked),
        });
        const okClass = report.proof.clean ? "badge-ok" : "badge-warn";
        const proofSummary =
          currentLang === "en"
            ? report.proof.clean
              ? "Verified: 0 residual files, 0 daemons, 0 DNS entries, and 0 virtual routes remain."
              : `Remaining items: ${report.proof.residual_files.length} file(s), ${report.proof.residual_daemons.length} daemon(s).`
            : report.proof.summary_tr;

        elUninstallContent.innerHTML = `
          <div class="info-card">
            <h3><span class="${okClass}">${escapeHtml(report.proof.clean ? t("uninstallDone") : t("uninstallPartial"))}</span></h3>
            <p>${escapeHtml(proofSummary)}</p>
            <p style="margin-top:4px;">${escapeHtml(t("removedCount"))}: <strong>${Number(report.removed_paths.length)}</strong></p>
            <p style="margin-top:4px;">${escapeHtml(t("postExitNote"))}</p>
          </div>
          <div class="info-card">
            <button id="btn-finish-quit" class="small-action-btn" type="button" style="width:100%;padding:9px;text-align:center;">
              ${escapeHtml(t("closeAppBtn"))}
            </button>
          </div>
        `;
        document.getElementById("btn-finish-quit").addEventListener("click", () => {
          invoke("quit_app");
        });
      } catch (err) {
        confirmBtn.disabled = false;
        confirmBtn.textContent = t("confirmUninstallBtn");
        elUninstallContent.insertAdjacentHTML(
          "afterbegin",
          `<div class="info-card"><h3 class="badge-err">${escapeHtml(t("uninstallFailTitle"))}</h3><p>${escapeHtml(String(err))}</p></div>`
        );
      }
    });
  } catch (err) {
    elUninstallContent.innerHTML = `
      <div class="info-card">
        <h3>${escapeHtml(t("uninstallPlanFail"))}</h3>
        <p>${escapeHtml(String(err))}</p>
      </div>
    `;
  }
}

// Language switcher
document.querySelectorAll(".lang-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const lang = btn.dataset.lang === "en" ? "en" : "tr";
    try {
      const updated = await invoke("set_language", { language: lang });
      renderState(updated);
      // Refresh active sub-sheet in the new language if one is open
      if (document.getElementById("view-diff").classList.contains("active")) {
        openWhatChangedView();
      } else if (document.getElementById("view-uninstall").classList.contains("active")) {
        openUninstallView();
      }
    } catch (err) {
      showInlineError(String(err));
    }
  });
});

elMasterBtn.addEventListener("click", async () => {
  if (!currentState) return;
  try {
    const updated = await invoke("toggle_master_switch", {
      enable: !currentState.master_enabled,
    });
    renderState(updated);
  } catch (err) {
    showInlineError(String(err));
  }
});

document.getElementById("btn-restore-inline").addEventListener("click", async () => {
  try {
    await invoke("restore_network");
    const updated = await invoke("get_ui_state");
    renderState(updated);
  } catch (err) {
    showInlineError(String(err));
  }
});

document.getElementById("btn-test").addEventListener("click", runConnectionTestView);
document.getElementById("btn-retest").addEventListener("click", runConnectionTestView);
document.getElementById("btn-diff").addEventListener("click", openWhatChangedView);
document.getElementById("btn-diff-restore").addEventListener("click", async () => {
  try {
    await invoke("restore_network");
    await openWhatChangedView();
  } catch (err) {
    showInlineError(String(err));
  }
});
document.getElementById("btn-uninstall").addEventListener("click", openUninstallView);

document.getElementById("btn-quit").addEventListener("click", () => {
  invoke("quit_app");
});

document.querySelectorAll("[data-back]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    showView("view-main");
    try {
      const updated = await invoke("get_ui_state");
      renderState(updated);
    } catch (_) {}
  });
});

document.addEventListener("keydown", async (event) => {
  if (event.key === "Escape" && !document.getElementById("view-main").classList.contains("active")) {
    event.preventDefault();
    showView("view-main");
    try {
      const updated = await invoke("get_ui_state");
      renderState(updated);
    } catch (_) {}
  }
});

listen("state-changed", (event) => {
  if (event && event.payload) {
    renderState(event.payload);
  }
});

(async () => {
  try {
    const initial = await invoke("get_ui_state");
    renderState(initial);
  } catch (err) {
    showInlineError(`Could not load state: ${String(err)}`);
  }
})();
