const invoke = window.__TAURI__.core.invoke;
const listen = window.__TAURI__.event.listen;

let currentState = null;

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
    el.classList.toggle("active", el.id === viewId);
  });
}

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function renderState(state) {
  currentState = state;
  const vs = state.visual_state || "gray";

  elStatusDot.className = `status-dot dot-${vs}`;
  elMasterBtn.className = `master-switch state-${vs}`;
  elMasterBtn.disabled = vs === "yellow";
  elMasterBtn.setAttribute("aria-pressed", String(Boolean(state.master_enabled)));

  if (vs === "yellow") {
    elMasterLabel.textContent = "Bekleyin...";
  } else if (state.master_enabled) {
    elMasterLabel.textContent = "Kapat";
  } else {
    elMasterLabel.textContent = "Aç";
  }

  elHeadline.textContent = state.status_headline_tr;
  elSubtext.textContent = state.status_subtext_tr;

  if (state.last_error_tr) {
    elErrorText.textContent = state.last_error_tr;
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

    const badgeClass = door.app_is_running ? "app-badge running" : "app-badge";
    const badgeText = door.app_is_running ? "Uygulama açık" : "Uygulama kapalı";

    card.innerHTML = `
      <div class="door-top">
        <div class="door-info">
          <div class="door-title-row">
            <span class="door-title">${escapeHtml(door.title_tr)}</span>
            <span class="${badgeClass}">${badgeText}</span>
          </div>
          <span class="door-subtitle">${escapeHtml(door.subtitle_tr)}</span>
        </div>
        <label class="toggle" aria-label="${escapeHtml(door.title_tr)}">
          <input type="checkbox" class="door-enabled-toggle" data-door-id="${escapeHtml(door.id)}" ${door.enabled ? "checked" : ""} />
          <span class="toggle-slider"></span>
        </label>
      </div>
      <div class="door-auto-row">
        <label class="checkbox-row">
          <input type="checkbox" class="door-auto-toggle" data-door-id="${escapeHtml(door.id)}" ${door.only_when_app_running ? "checked" : ""} />
          <span>Sadece seçili uygulama açıkken çalıştır</span>
        </label>
        <p class="hint-text">${escapeHtml(door.browser_hint_tr)}</p>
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

async function runConnectionTestView() {
  showView("view-test");
  elTestContent.innerHTML = `
    <div class="loading-box">
      <p><strong>Bağlantı katmanları test ediliyor...</strong></p>
      <p style="margin-top:6px;">Sisteme dokunulmaz, diske tek bayt log yazılmaz (yaklaşık 5 sn).</p>
    </div>
  `;

  try {
    const report = await invoke("run_connection_test", { doorId: "discord" });
    const verdictBadge = report.verdict.local_bypass_feasible
      ? `<span class="badge-ok">Yerel açım uygun</span>`
      : `<span class="badge-warn">Ek kontrol gerekiyor</span>`;

    elTestContent.innerHTML = `
      <div class="info-card">
        <h3>${escapeHtml(report.verdict.headline_tr)}</h3>
        <p>${escapeHtml(report.verdict.details_tr)}</p>
        <p style="margin-top:4px;">${verdictBadge} · Süre: ${report.duration_ms} ms · Disk yazımı: ${report.disk_writes_performed} bayt</p>
      </div>
      <div class="info-card">
        <h3>Katman Sonuçları</h3>
        <ul class="clean-list">
          <li><span class="${report.baseline.internet_reachable ? "badge-ok" : "badge-err"}">●</span><span><strong>İnternet:</strong> ${escapeHtml(report.baseline.summary_tr)}</span></li>
          <li><span class="${report.dns.any_dns_blocked_or_poisoned ? "badge-warn" : "badge-ok"}">●</span><span><strong>DNS:</strong> ${escapeHtml(report.dns.summary_tr)}</span></li>
          <li><span class="${report.tcp_tls.local_split_bypass_confirmed || !report.tcp_tls.any_dpi_block ? "badge-ok" : "badge-err"}">●</span><span><strong>TLS / DPI:</strong> ${escapeHtml(report.tcp_tls.summary_tr)}</span></li>
          <li><span class="${report.udp_voice.general_udp_stun_ok ? "badge-ok" : "badge-warn"}">●</span><span><strong>Ses / UDP:</strong> ${escapeHtml(report.udp_voice.summary_tr)}</span></li>
        </ul>
      </div>
      <div class="info-card">
        <h3>Öneri</h3>
        <p>${escapeHtml(report.verdict.next_step_tr)}</p>
      </div>
    `;
  } catch (err) {
    elTestContent.innerHTML = `
      <div class="info-card">
        <h3>Test tamamlanamadı</h3>
        <p>${escapeHtml(String(err))}</p>
      </div>
    `;
  }
}

async function openWhatChangedView() {
  showView("view-diff");
  elDiffContent.innerHTML = `<div class="loading-box">Mevcut ağ durumu okunuyor...</div>`;

  try {
    const diff = await invoke("get_what_changed");
    const activeHtml =
      diff.active_changes_tr.length === 0
        ? `<p><span class="badge-ok">✓</span> Şu an uygulanan hiçbir geçici ayar yok.</p>`
        : `<ul class="clean-list">${diff.active_changes_tr
            .map((item) => `<li><span class="badge-ok">•</span><span>${escapeHtml(item)}</span></li>`)
            .join("")}</ul>`;

    const untouchedHtml = `<ul class="clean-list">${diff.untouched_guarantees_tr
      .map((item) => `<li><span class="badge-ok">✓</span><span>${escapeHtml(item)}</span></li>`)
      .join("")}</ul>`;

    elDiffContent.innerHTML = `
      <div class="info-card">
        <h3>Anlık Özet</h3>
        <p>${escapeHtml(diff.summary_tr)}</p>
      </div>
      <div class="info-card">
        <h3>Şu An Dokunulan Ayarlar</h3>
        ${activeHtml}
      </div>
      <div class="info-card">
        <h3>Dokunulmayan Güvenlik Garantileri</h3>
        ${untouchedHtml}
      </div>
    `;
  } catch (err) {
    elDiffContent.innerHTML = `
      <div class="info-card">
        <h3>Ağ durumu okunamadı</h3>
        <p>${escapeHtml(String(err))}</p>
      </div>
    `;
  }
}

async function openUninstallView() {
  showView("view-uninstall");
  elUninstallContent.innerHTML = `<div class="loading-box">Mac'teki Yeşil Anahtar izleri taranıyor...</div>`;

  try {
    const plan = await invoke("get_uninstall_plan", { includeApp: true });
    const rows = plan.artifacts
      .map((a) => {
        const badge = a.exists
          ? `<span class="badge-warn">Mevcut</span>`
          : `<span class="badge-ok">Yok</span>`;
        return `<li>${badge}<span class="mono-path">${escapeHtml(a.path)}</span></li>`;
      })
      .join("");

    elUninstallContent.innerHTML = `
      <div class="info-card">
        <h3>Kalıntısız Tek Tıkla Kaldırma</h3>
        <p>Bu işlem çalışan kapıyı kapatır, ağ ayarlarınızı ilk haline döndürür ve aşağıda listelenen Yeşil Anahtar'a ait tüm izleri siler. Mac'inizde hiçbir System Extension veya Kök Sertifika (Root CA) bırakılmaz.</p>
      </div>
      <div class="info-card">
        <h3>Denetlenen Yollar (${plan.existing_count} mevcut)</h3>
        <ul class="clean-list">${rows}</ul>
      </div>
      <div class="info-card">
        <label class="checkbox-row">
          <input type="checkbox" id="chk-include-app" />
          <span>/Applications/YesilAnahtar.app paketini de sil</span>
        </label>
        <button id="btn-confirm-uninstall" class="primary-danger-btn" type="button" style="margin-top:8px;">
          Uygulamayı ve Tüm İzlerini Sil
        </button>
      </div>
    `;

    const confirmBtn = document.getElementById("btn-confirm-uninstall");
    const chkApp = document.getElementById("chk-include-app");
    confirmBtn.addEventListener("click", async () => {
      confirmBtn.disabled = true;
      confirmBtn.textContent = "Temizleniyor ve doğrulanıyor...";
      try {
        const report = await invoke("execute_uninstall", {
          includeApp: Boolean(chkApp.checked),
        });
        const okClass = report.proof.clean ? "badge-ok" : "badge-warn";
        elUninstallContent.innerHTML = `
          <div class="info-card">
            <h3><span class="${okClass}">${report.proof.clean ? "✓ Tamamen Temizlendi" : "Kısmi Temizlik"}</span></h3>
            <p>${escapeHtml(report.proof.summary_tr)}</p>
            <p style="margin-top:6px;">Silinen öğe sayısı: <strong>${report.removed_paths.length}</strong></p>
          </div>
          <div class="info-card">
            <button id="btn-finish-quit" class="small-action-btn" type="button" style="width:100%;padding:9px;">
              Uygulamayı Kapat
            </button>
          </div>
        `;
        document.getElementById("btn-finish-quit").addEventListener("click", () => {
          invoke("quit_app");
        });
      } catch (err) {
        confirmBtn.disabled = false;
        confirmBtn.textContent = "Uygulamayı ve Tüm İzlerini Sil";
        elUninstallContent.insertAdjacentHTML(
          "afterbegin",
          `<div class="info-card"><h3 class="badge-err">Kaldırma Tamamlanamadı</h3><p>${escapeHtml(String(err))}</p></div>`
        );
      }
    });
  } catch (err) {
    elUninstallContent.innerHTML = `
      <div class="info-card">
        <h3>Kaldırma planı okunamadı</h3>
        <p>${escapeHtml(String(err))}</p>
      </div>
    `;
  }
}

// Event bindings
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

// Başlangıç yüklemesi ve Rust arka plan durum güncellemeleri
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
    showInlineError(`Durum yüklenemedi: ${String(err)}`);
  }
})();
