/* NetMap Studio by Barkasov v2.0 — Frontend Controller, SVG Renderer, Drag & Drop, Live Status, Diff, Patch Panel */

const PALETTES = {
  dark: {
    '--background': '#0f172a', '--card': '#1e293b', '--card-elev': '#253349',
    '--border': '#334155', '--foreground': '#f1f5f9', '--muted-foreground': '#94a3b8',
    '--primary': '#38bdf8', '--primary-foreground': '#0f172a', '--secondary': '#334155',
    '--chart-1': '#38bdf8', '--chart-2': '#34d399', '--chart-3': '#a78bfa',
    '--chart-4': '#fbbf24', '--chart-5': '#f472b6', '--chart-6': '#fb923c',
  },
  light: {
    '--background': '#f8fafc', '--card': '#ffffff', '--card-elev': '#f1f5f9',
    '--border': '#cbd5e1', '--foreground': '#0f172a', '--muted-foreground': '#475569',
    '--primary': '#2563eb', '--primary-foreground': '#ffffff', '--secondary': '#e2e8f0',
    '--chart-1': '#2563eb', '--chart-2': '#059669', '--chart-3': '#7c3aed',
    '--chart-4': '#d97706', '--chart-5': '#db2777', '--chart-6': '#ea580c',
  }
};

const CATS = {
  switch: { label: 'Коммутаторы', color: 'var(--chart-1)' },
  server: { label: 'Серверы', color: 'var(--chart-2)' },
  vm:     { label: 'VM', color: 'var(--chart-3)' },
  infra:  { label: 'iLO / Стойка', color: 'var(--chart-6)' },
  pc:     { label: 'ПК / Панели', color: 'var(--chart-4)' },
  comm:   { label: 'Связь / Wi-Fi', color: 'var(--chart-5)' },
};

let PROJECT = null;
let LAYOUT = null;
let LIVE_STATUS = {};   // ip -> {online, rtt, ttl}
let DIFF_DATA = null;   // result of compute_diff
let activeTab = 'diagram';
let activeCat = 'all';
let selectedId = null;
let editMode = false;
let dragMode = false;
let hidePwd = false;
let currentTheme = 'dark';
let zoom = 1;
let scanRunning = false;
let scanMergeWithCurrent = false;
let toastTimer = null;
let pwdModalMode = 'encrypt'; // 'encrypt' | 'decrypt-open' | 'decrypt-diff' | 'decrypt-merge'
let UNDO_STACK = [];
let REDO_STACK = [];
const MAX_UNDO = 30;
let selectedTableIds = new Set();
let editingManualLinkId = null;
let pendingNetDeleteCidr = null;
let pendingNodeDeleteId = null;
let IS_DIRTY = false;
let CLEAN_PROJECT_SNAPSHOT = null;
let CURRENT_PROJECT_PATH = '';
let CURRENT_PROJECT_FORMAT = ''; // 'json' | 'netmap' | ''
let RECENT_PROJECTS = [];
let AUTOSAVE_ENABLED = true;
let autosaveDebounceTimer = null;
let autosaveIntervalTimer = null;
let pendingAutosaveInfo = null;
let closeAfterEncryptSave = false;
const SUBNET_COLORS = ['var(--chart-1)', 'var(--chart-2)', 'var(--chart-3)', 'var(--chart-4)', 'var(--chart-5)', 'var(--chart-6)'];

function pushUndoSnapshot() {
  if (!PROJECT) return;
  UNDO_STACK.push(JSON.stringify(PROJECT));
  if (UNDO_STACK.length > MAX_UNDO) UNDO_STACK.shift();
  REDO_STACK = [];
  updateUndoRedoButtons();
  markProjectDirty();
}

function resetUndoHistory() {
  UNDO_STACK = [];
  REDO_STACK = [];
  updateUndoRedoButtons();
}

function updateUndoRedoButtons() {
  const u = document.getElementById('undo-btn');
  const r = document.getElementById('redo-btn');
  if (u) u.disabled = UNDO_STACK.length === 0;
  if (r) r.disabled = REDO_STACK.length === 0;
}

async function undoProject() {
  if (!UNDO_STACK.length || !PROJECT) return;
  REDO_STACK.push(JSON.stringify(PROJECT));
  PROJECT = JSON.parse(UNDO_STACK.pop());
  selectedTableIds.clear();
  updateUndoRedoButtons();
  syncDirtyWithSnapshot();
  await refreshLayoutAndRender(true);
  showToast('Действие отменено (Undo)');
}

async function redoProject() {
  if (!REDO_STACK.length || !PROJECT) return;
  UNDO_STACK.push(JSON.stringify(PROJECT));
  PROJECT = JSON.parse(REDO_STACK.pop());
  selectedTableIds.clear();
  updateUndoRedoButtons();
  syncDirtyWithSnapshot();
  await refreshLayoutAndRender(true);
  showToast('Действие возвращено (Redo)');
}

// ======================== DIRTY STATE, AUTO-SAVE & RECENT PROJECTS ========================

function getBaseProjectTitle() {
  return (PROJECT && PROJECT.meta && PROJECT.meta.title) ? PROJECT.meta.title : 'NetMap Studio by Barkasov';
}

function updateProjectTitleUi() {
  const baseTitle = getBaseProjectTitle();
  const titleEl = document.getElementById('proj-title');
  if (titleEl) titleEl.textContent = (IS_DIRTY && PROJECT ? '* ' : '') + baseTitle;
  const dirtyBadge = document.getElementById('proj-dirty-badge');
  if (dirtyBadge) dirtyBadge.classList.toggle('hidden', !(IS_DIRTY && PROJECT));
  const saveBtn = document.getElementById('save-menu-btn');
  if (saveBtn) saveBtn.classList.toggle('btn-dirty', !!(IS_DIRTY && PROJECT));
  const directItem = document.getElementById('save-direct-item');
  if (directItem) {
    const fileLabel = CURRENT_PROJECT_PATH ? CURRENT_PROJECT_PATH.split(/[\\/]/).pop() : '';
    const titleSpan = directItem.querySelector('span:first-child');
    if (titleSpan) {
      titleSpan.textContent = (fileLabel && (CURRENT_PROJECT_FORMAT === 'json' || CURRENT_PROJECT_FORMAT === 'netmap'))
        ? `💾 Сохранить (${fileLabel})`
        : '💾 Сохранить';
    }
  }
  const docPrefix = (IS_DIRTY && PROJECT) ? '* ' : '';
  document.title = baseTitle !== 'NetMap Studio by Barkasov'
    ? `${docPrefix}${baseTitle} — NetMap Studio by Barkasov`
    : `${docPrefix}NetMap Studio by Barkasov — Топология сети L2/L3`;
}

function setDirtyState(dirty) {
  IS_DIRTY = !!(dirty && PROJECT);
  updateProjectTitleUi();
  if (api()) {
    api().set_dirty_state(IS_DIRTY, getBaseProjectTitle(), CURRENT_PROJECT_PATH).catch(() => {});
  }
  if (IS_DIRTY) {
    if (AUTOSAVE_ENABLED) scheduleAutosave();
  } else {
    clearTimeout(autosaveDebounceTimer);
    autosaveDebounceTimer = null;
    const asBadge = document.getElementById('proj-autosave-badge');
    if (asBadge) asBadge.classList.add('hidden');
  }
}

function markProjectDirty() {
  if (!PROJECT) return;
  setDirtyState(true);
}

function markProjectClean(path = null, format = null) {
  if (path !== null) CURRENT_PROJECT_PATH = path || '';
  if (format !== null) CURRENT_PROJECT_FORMAT = format || '';
  CLEAN_PROJECT_SNAPSHOT = PROJECT ? JSON.stringify(PROJECT) : null;
  setDirtyState(false);
}

function syncDirtyWithSnapshot() {
  if (!PROJECT) { setDirtyState(false); return; }
  const isDirty = !CLEAN_PROJECT_SNAPSHOT || JSON.stringify(PROJECT) !== CLEAN_PROJECT_SNAPSHOT;
  setDirtyState(isDirty);
}

function scheduleAutosave(delayMs = 12000) {
  if (!AUTOSAVE_ENABLED || !IS_DIRTY || !PROJECT) return;
  clearTimeout(autosaveDebounceTimer);
  autosaveDebounceTimer = setTimeout(() => { runAutosaveNow(); }, delayMs);
}

async function runAutosaveNow() {
  if (!AUTOSAVE_ENABLED || !IS_DIRTY || !PROJECT || !api()) return null;
  try {
    const res = await api().autosave_project(PROJECT, CURRENT_PROJECT_PATH, CURRENT_PROJECT_FORMAT === 'netmap');
    if (res && res.ok) {
      const asBadge = document.getElementById('proj-autosave-badge');
      if (asBadge) {
        asBadge.textContent = `Автосохр. ${res.savedTime || ''}`.trim();
        asBadge.classList.remove('hidden');
      }
    }
    return res;
  } catch (_) {
    return null;
  }
}

function toggleAutosaveEnabled(enabled) {
  AUTOSAVE_ENABLED = !!enabled;
  try { localStorage.setItem('netmap_autosave_enabled', AUTOSAVE_ENABLED ? '1' : '0'); } catch (_) {}
  const cb = document.getElementById('autosave-enabled-toggle');
  if (cb) cb.checked = AUTOSAVE_ENABLED;
  if (AUTOSAVE_ENABLED && IS_DIRTY && PROJECT) {
    scheduleAutosave(2000);
    showToast('Автосохранение черновика включено');
  } else if (!AUTOSAVE_ENABLED) {
    clearTimeout(autosaveDebounceTimer);
    showToast('Автосохранение черновика отключено');
  }
}

function renderAutosaveRecoveryBanner(info) {
  pendingAutosaveInfo = info && info.exists ? info : null;
  const banner = document.getElementById('autosave-recovery-banner');
  const txt = document.getElementById('autosave-recovery-text');
  if (!banner || !txt) return;
  if (!pendingAutosaveInfo) {
    banner.classList.add('hidden');
    return;
  }
  const lock = pendingAutosaveInfo.encrypted ? '🔒 ' : '';
  const sub = pendingAutosaveInfo.subnet ? ` · ${pendingAutosaveInfo.subnet}` : '';
  const cnt = Number(pendingAutosaveInfo.nodesCount || 0);
  const ts = pendingAutosaveInfo.savedAt ? ` · ${pendingAutosaveInfo.savedAt}` : '';
  txt.textContent = `${lock}«${pendingAutosaveInfo.title || 'Черновик'}» (${cnt} узлов${sub}${ts})`;
  banner.classList.remove('hidden');
}

async function restoreAutosaveDraft() {
  if (!api()) return;
  const res = await api().restore_autosave();
  if (res.needsPassword) {
    pwdModalMode = 'decrypt-autosave';
    document.getElementById('pwd-modal-title').textContent = '🔒 Восстановить зашифрованный черновик';
    document.getElementById('pwd-modal-desc').textContent = 'Черновик автосохранения зашифрован (AES-256). Введите мастер-пароль:';
    document.getElementById('master-pwd-input').value = '';
    document.getElementById('modal-password').classList.remove('hidden');
    return;
  }
  if (res.error) { showToast(`Ошибка восстановления: ${res.error}`); return; }
  await applyRestoredAutosave(res);
}

async function applyRestoredAutosave(res) {
  PROJECT = res.project;
  LIVE_STATUS = {};
  DIFF_DATA = null;
  selectedTableIds.clear();
  resetUndoHistory();
  document.getElementById('diff-banner').classList.add('hidden');
  CURRENT_PROJECT_PATH = res.sourcePath || '';
  CURRENT_PROJECT_FORMAT = res.encrypted
    ? 'netmap'
    : (CURRENT_PROJECT_PATH.toLowerCase().endsWith('.json') ? 'json' : '');
  CLEAN_PROJECT_SNAPSHOT = null;
  renderAutosaveRecoveryBanner(null);
  setDirtyState(true);
  await refreshLayoutAndRender(false);
  showToast(`Черновик восстановлен (${PROJECT.nodes.length} узлов) — не забудьте сохранить`);
}

async function discardAutosaveDraft() {
  if (api()) await api().discard_autosave();
  renderAutosaveRecoveryBanner(null);
  showToast('Черновик автосохранения удалён');
}

function renderRecentProjects(list) {
  RECENT_PROJECTS = Array.isArray(list) ? list : [];

  // 1. Dropdown list inside "Открыть ▾"
  const menuList = document.getElementById('recent-menu-list');
  const clearBtn = document.getElementById('recent-menu-clear-btn');
  if (clearBtn) clearBtn.classList.toggle('hidden', RECENT_PROJECTS.length === 0);
  if (menuList) {
    if (!RECENT_PROJECTS.length) {
      menuList.innerHTML = '<div style="padding:6px 10px;font-size:11px;color:var(--muted-foreground);">Список пока пуст</div>';
    } else {
      menuList.innerHTML = RECENT_PROJECTS.map((item, idx) => {
        const extTag = item.format === 'netmap' ? '🔒 .netmap' : (item.format === 'html' ? '.html' : '.json');
        const subLine = `${item.basename || ''}${item.nodesCount ? ` · ${item.nodesCount} узлов` : ''}${item.exists === false ? ' · не найден' : ''}`;
        return `
          <div class="recent-menu-row">
            <button class="dropdown-item" title="${esc(item.path)}" onclick="openRecentProject(${idx})" ${item.exists === false ? 'style="opacity:0.55;"' : ''}>
              <span class="recent-item-main">
                <span class="recent-item-title">${esc(item.title || item.basename)}</span>
                <span class="recent-item-sub mono">${esc(subLine)}</span>
              </span>
              <span class="ext">${esc(extTag)}</span>
            </button>
            <button class="recent-remove-btn" title="Убрать из недавних" onclick="removeRecentProject(${idx}, event)">✕</button>
          </div>
        `;
      }).join('');
    }
  }

  // 2. Welcome screen card list
  const welcomeBox = document.getElementById('welcome-recent-box');
  const welcomeList = document.getElementById('welcome-recent-list');
  if (welcomeBox && welcomeList) {
    if (!RECENT_PROJECTS.length) {
      welcomeBox.classList.add('hidden');
      welcomeList.innerHTML = '';
    } else {
      welcomeBox.classList.remove('hidden');
      welcomeList.innerHTML = RECENT_PROJECTS.slice(0, 6).map((item, idx) => {
        const extTag = item.format === 'netmap' ? '🔒 .netmap' : (item.format === 'html' ? '.html' : '.json');
        const metaLine = `${item.subnet || item.basename}${item.nodesCount ? ` · ${item.nodesCount} узлов` : ''}${item.exists === false ? ' · файл удалён' : ''}`;
        return `
          <div class="recent-card${item.exists === false ? ' missing' : ''}" title="${esc(item.path)}" onclick="openRecentProject(${idx})">
            <div class="recent-item-main">
              <div class="recent-item-title">${esc(item.title || item.basename)}</div>
              <div class="recent-item-sub mono">${esc(metaLine)}</div>
            </div>
            <div style="display:flex;align-items:center;gap:4px;flex-shrink:0;">
              <span class="badge-pill mono">${esc(extTag)}</span>
              <button class="recent-remove-btn" title="Убрать из списка" onclick="removeRecentProject(${idx}, event)">✕</button>
            </div>
          </div>
        `;
      }).join('');
    }
  }
}

async function loadRecentProjects() {
  if (!api()) return;
  try {
    const list = await api().get_recent_projects();
    renderRecentProjects(list);
  } catch (_) {}
}

async function openRecentProject(idx) {
  document.getElementById('open-menu')?.classList.add('hidden');
  const item = RECENT_PROJECTS[idx];
  if (!item || !api()) return;
  const res = await api().open_project_by_path(item.path);
  if (res.needsPassword) {
    pwdModalMode = 'decrypt-open';
    document.getElementById('pwd-modal-title').textContent = '🔒 Открыть зашифрованный проект (.netmap)';
    document.getElementById('pwd-modal-desc').textContent = `Файл ${res.path} защищён AES-256. Введите мастер-пароль:`;
    document.getElementById('master-pwd-input').value = '';
    document.getElementById('modal-password').classList.remove('hidden');
    return;
  }
  if (res.error) {
    showToast(res.error);
    await loadRecentProjects();
    return;
  }
  PROJECT = res.project;
  LIVE_STATUS = {};
  DIFF_DATA = null;
  selectedTableIds.clear();
  resetUndoHistory();
  document.getElementById('diff-banner').classList.add('hidden');
  const fmt = res.importedHtml ? '' : (res.path.toLowerCase().endsWith('.netmap') ? 'netmap' : 'json');
  markProjectClean(res.importedHtml ? '' : res.path, fmt);
  if (res.recent) renderRecentProjects(res.recent);
  await refreshLayoutAndRender(false);
  showToast(res.importedHtml ? `HTML импортирован (${PROJECT.nodes.length} узлов)` : `Проект открыт (${PROJECT.nodes.length} узлов)`);
}

async function removeRecentProject(idx, e) {
  if (e) e.stopPropagation();
  const item = RECENT_PROJECTS[idx];
  if (!item || !api()) return;
  const list = await api().remove_recent_project(item.path);
  renderRecentProjects(list);
}

async function clearRecentProjects(e) {
  if (e) e.stopPropagation();
  if (!api()) return;
  const list = await api().clear_recent_projects();
  renderRecentProjects(list);
  showToast('Список недавних проектов очищен');
}

window.__onCloseRequested = function() {
  const desc = document.getElementById('unsaved-modal-desc');
  if (desc) {
    desc.textContent = `В проекте «${getBaseProjectTitle()}» есть несохранённые изменения. Сохранить перед выходом?`;
  }
  document.getElementById('modal-unsaved')?.classList.remove('hidden');
};

async function saveAndCloseWindow() {
  closeModal('modal-unsaved');
  if (!api()) return;
  if (CURRENT_PROJECT_FORMAT === 'netmap' && !CURRENT_PROJECT_PATH) {
    closeAfterEncryptSave = true;
    openEncryptSaveModal();
    return;
  }
  const ok = await quickSaveProject();
  if (ok) {
    await api().confirm_close_window(true);
  }
}

async function discardAndCloseWindow() {
  closeModal('modal-unsaved');
  if (!api()) return;
  IS_DIRTY = false;
  await api().confirm_close_window(true);
}

function inferSubnetJs(n) {
  if (n.subnet) return n.subnet;
  const m = String(n.ip || '').match(/^(\d+\.\d+\.\d+)\.\d+$/);
  return m ? `${m[1]}.0/24` : 'Прочие';
}

function getAllSubnets() {
  const set = new Set();
  visibleNodes().forEach(n => set.add(inferSubnetJs(n)));
  Object.keys(PROJECT?.networks || {}).forEach(k => { if (k) set.add(k); });
  return Array.from(set).sort((a, b) => {
    const pa = a.split(/[./]/).map(Number), pb = b.split(/[./]/).map(Number);
    for (let i = 0; i < 4; i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
    return 0;
  });
}

function getNetworkDisplayName(cidr) {
  const nm = PROJECT?.networks?.[cidr]?.name;
  return nm ? `${nm} (${cidr})` : cidr;
}

function refreshDatalists() {
  const sDl = document.getElementById('subnets-datalist');
  if (sDl) sDl.innerHTML = getAllSubnets().map(s => `<option value="${esc(s)}">${esc(getNetworkDisplayName(s))}</option>`).join('');
  const vDl = document.getElementById('vlans-datalist');
  if (vDl) {
    const vlans = Object.entries(PROJECT?.vlans || { '1': 'VLAN 1' }).sort((a, b) => Number(a[0]) - Number(b[0]));
    vDl.innerHTML = vlans.map(([id, nm]) => `<option value="${esc(id)}">${esc(nm)}</option>`).join('');
  }
}

async function normalizeProjectInPlace() {
  if (!PROJECT || !api()) return;
  PROJECT = await api().normalize_project(PROJECT);
}

function subnetColor(sn) {
  const subs = getAllSubnets();
  return SUBNET_COLORS[Math.max(0, subs.indexOf(sn)) % SUBNET_COLORS.length];
}

function api() {
  return window.pywebview && window.pywebview.api ? window.pywebview.api : null;
}

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function showToast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), 3400);
}

function fmtPass(p) {
  return hidePwd
    ? '<span style="letter-spacing:2px;color:var(--muted-foreground);">••••••••</span>'
    : `<span>${esc(p)}</span>`;
}

function copyText(txt, btn) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).catch(() => fallbackCopy(txt));
  } else {
    fallbackCopy(txt);
  }
  if (btn) {
    const prev = btn.textContent;
    btn.textContent = '✓';
    setTimeout(() => { btn.textContent = prev; }, 1000);
  }
}

function fallbackCopy(txt) {
  const ta = document.createElement('textarea');
  ta.value = txt;
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand('copy'); } catch (_) {}
  document.body.removeChild(ta);
}

function svgEl(tag, attrs, text) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  if (text !== undefined) el.textContent = text;
  return el;
}

function visibleNodes() {
  return PROJECT ? (PROJECT.nodes || []).filter(n => !n.hidden) : [];
}

function hiddenNodes() {
  return PROJECT ? (PROJECT.nodes || []).filter(n => n.hidden) : [];
}

function applyTheme(mode) {
  currentTheme = mode;
  document.documentElement.dataset.theme = mode;
  for (const [k, v] of Object.entries(PALETTES[mode])) {
    document.documentElement.style.setProperty(k, v);
  }
  document.getElementById('theme-btn').textContent = mode === 'dark' ? '☀ Светлая' : '🌙 Тёмная';
}

function toggleTheme() { applyTheme(currentTheme === 'dark' ? 'light' : 'dark'); }

function togglePasswords() {
  hidePwd = !hidePwd;
  document.getElementById('pwd-toggle').textContent = hidePwd ? 'Показать пароли' : 'Скрыть пароли';
  renderInspector();
  applyFilters();
}

function closeModal(id) { document.getElementById(id).classList.add('hidden'); }

function toggleMenu(id, e) {
  e.stopPropagation();
  ['tools-menu', 'open-menu', 'save-menu', 'export-menu'].forEach(mid => {
    const el = document.getElementById(mid);
    if (!el) return;
    if (mid === id) el.classList.toggle('hidden');
    else el.classList.add('hidden');
  });
}

document.addEventListener('click', () => {
  ['tools-menu', 'open-menu', 'save-menu', 'export-menu'].forEach(mid => document.getElementById(mid)?.classList.add('hidden'));
});

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !scanRunning) {
    ['modal-scan', 'modal-hypervisor', 'modal-manual-link', 'modal-password', 'modal-diff',
     'modal-terminal', 'modal-paste-creds', 'modal-add-node', 'modal-bulk-edit', 'modal-hidden',
     'modal-network-editor', 'modal-unsaved'].forEach(closeModal);
  }
  const tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : '';
  const inInput = tag === 'input' || tag === 'textarea' || tag === 'select';
  if (e.ctrlKey || e.metaKey) {
    const k = e.key.toLowerCase();
    if (k === 's') {
      e.preventDefault();
      if (e.shiftKey) saveProjectFile(false);
      else quickSaveProject();
      return;
    }
    if (!inInput) {
      if (k === 'o') { e.preventDefault(); openProjectFile(); }
      else if (k === 'z' && !e.shiftKey) { e.preventDefault(); undoProject(); }
      else if (k === 'y' || (k === 'z' && e.shiftKey)) { e.preventDefault(); redoProject(); }
    }
  }
});

// ======================== STATE & RENDER PIPELINE ========================

async function refreshLayoutAndRender(keepSelection = true) {
  if (!PROJECT) {
    document.getElementById('empty-state').classList.remove('hidden');
    ['view-diagram', 'view-ports', 'view-table', 'view-creds'].forEach(id => document.getElementById(id).classList.add('hidden'));
    document.getElementById('kpi-row').innerHTML = '';
    return;
  }

  document.getElementById('empty-state').classList.add('hidden');
  if (api()) {
    LAYOUT = await api().compute_layout(PROJECT);
  }

  const m = PROJECT.meta || {};
  updateProjectTitleUi();
  document.getElementById('proj-subnet').textContent = m.subnet || 'Локальная сеть';
  const domEl = document.getElementById('proj-domain');
  if (m.domain) { domEl.textContent = m.domain; domEl.classList.remove('hidden'); } else { domEl.classList.add('hidden'); }
  const scEl = document.getElementById('proj-scanned-at');
  if (m.scannedAt) { scEl.textContent = `Скан: ${m.scannedAt}`; scEl.classList.remove('hidden'); } else { scEl.classList.add('hidden'); }

  const vis = visibleNodes();
  const hid = hiddenNodes();
  const hidBtn = document.getElementById('hidden-nodes-btn');
  if (hid.length > 0) { hidBtn.textContent = `👁 Скрытые (${hid.length})`; hidBtn.classList.remove('hidden'); }
  else hidBtn.classList.add('hidden');

  const hasCustomPos = vis.some(n => n.customPos);
  document.getElementById('reset-layout-btn').classList.toggle('hidden', !hasCustomPos);

  // KPI strip
  const swCnt = vis.filter(n => n.category === 'switch').length;
  const srvCnt = vis.filter(n => n.category === 'server').length;
  const vmCnt = vis.filter(n => n.isVm || n.category === 'vm').length;
  const pcCnt = vis.filter(n => n.category === 'pc').length;
  const credCnt = vis.filter(n => n.creds && n.creds.length).length;
  const onlineKeys = Object.keys(LIVE_STATUS);
  const onlineCnt = onlineKeys.filter(ip => LIVE_STATUS[ip].online).length;
  const onlineChip = onlineKeys.length
    ? `<div class="kpi-chip"><span class="lbl">Онлайн:</span><span class="val" style="color:var(--success);">${onlineCnt}/${onlineKeys.length}</span></div>`
    : '';
  const subs = getAllSubnets();
  refreshDatalists();
  updateUndoRedoButtons();
  const subsChip = subs.length > 1
    ? `<div class="kpi-chip"><span class="lbl">Сетей:</span><span class="val" style="color:var(--primary);">${subs.length}</span></div>`
    : '';
  document.getElementById('kpi-row').innerHTML = `
    ${subsChip}
    <div class="kpi-chip"><span class="lbl">Узлов IP:</span><span class="val">${vis.length}</span></div>
    <div class="kpi-chip"><span class="lbl">Коммутаторов:</span><span class="val">${swCnt}</span></div>
    <div class="kpi-chip"><span class="lbl">Серверы / VM:</span><span class="val">${srvCnt} / ${vmCnt}</span></div>
    <div class="kpi-chip"><span class="lbl">ПК / Панели:</span><span class="val">${pcCnt}</span></div>
    <div class="kpi-chip"><span class="lbl">С паролями:</span><span class="val">${credCnt}</span></div>
    ${onlineChip}
    <div class="kpi-chip"><span class="lbl">Шлюз:</span><span class="val">${esc(m.gateway || '—')}</span></div>
  `;

  // Subnet filter dropdown (auto-shown when 2+ networks are merged)
  const sSel = document.getElementById('subnet-filter');
  const prevSub = sSel.value || 'all';
  if (subs.length > 1) {
    sSel.innerHTML = `<option value="all">Все сети (${subs.length})</option>` +
      subs.map(s => `<option value="${esc(s)}" ${prevSub === s ? 'selected' : ''}>${esc(s)}</option>`).join('');
    sSel.classList.remove('hidden');
  } else {
    sSel.innerHTML = '<option value="all">Все сети</option>';
    sSel.classList.add('hidden');
  }
  const sumEl = document.getElementById('table-subnets-summary');
  if (sumEl) {
    sumEl.textContent = subs.length > 1
      ? `Объединены сети: ${subs.join(' + ')}`
      : (subs[0] ? `Сеть: ${subs[0]}` : '');
  }

  document.getElementById('tab-table').textContent = `Инвентарная таблица (${vis.length} IP)`;

  // VLAN filter options
  const vlans = new Set();
  vis.forEach(n => { if (n.vlan) vlans.add(String(n.vlan)); });
  Object.keys(PROJECT.vlans || {}).forEach(v => vlans.add(String(v)));
  const vSel = document.getElementById('vlan-filter');
  const prevVlan = vSel.value || 'all';
  if (vlans.size > 1) {
    vSel.innerHTML = '<option value="all">Все VLAN</option>' +
      Array.from(vlans).sort((a, b) => Number(a) - Number(b)).map(v => {
        const name = (PROJECT.vlans || {})[v];
        return `<option value="${esc(v)}" ${prevVlan === v ? 'selected' : ''}>VLAN ${esc(v)}${name && name !== 'VLAN ' + v ? ' · ' + esc(name) : ''}</option>`;
      }).join('');
    vSel.classList.remove('hidden');
  } else {
    vSel.innerHTML = '<option value="all">Все VLAN</option>';
    vSel.classList.add('hidden');
  }

  if (!keepSelection || !vis.some(n => n.id === selectedId)) {
    selectedId = vis[0]?.id || null;
    editMode = false;
  }

  renderFilters();
  renderDiagramSvg();
  renderSwitchPortsTab();
  setTab(activeTab);
  renderInspector();
  applyFilters();
  requestAnimationFrame(resetZoom);
}

function renderFilters() {
  const c = document.getElementById('category-filters');
  const vis = visibleNodes();
  const items = [['all', `Все (${vis.length})`, false]];
  for (const [k, m] of Object.entries(CATS)) {
    const cnt = k === 'vm'
      ? vis.filter(n => n.isVm || n.category === 'vm').length
      : vis.filter(n => n.category === k).length;
    if (cnt > 0 || k === 'vm') items.push([k, `${m.label} (${cnt})`, k === 'vm']);
  }
  c.innerHTML = '';
  items.forEach(([id, lbl, isVm]) => {
    const b = document.createElement('button');
    b.className = 'filter-btn' + (activeCat === id ? ' active' : '') + (isVm ? ' vm-pill' : '');
    b.textContent = lbl;
    b.onclick = () => { activeCat = id; renderFilters(); applyFilters(); };
    c.appendChild(b);
  });
}

// ======================== SVG RENDER + DRAG & DROP ========================

let dragState = null;

function toggleDragMode() {
  dragMode = !dragMode;
  document.getElementById('drag-mode-btn').classList.toggle('btn-active', dragMode);
  document.getElementById('svg-viewport').classList.toggle('drag-active', dragMode);
  showToast(dragMode ? 'Режим перетаскивания включён — двигайте карточки мышкой' : 'Режим перетаскивания выключен');
}

async function resetCustomPositions() {
  if (!PROJECT) return;
  pushUndoSnapshot();
  PROJECT.nodes.forEach(n => { delete n.customPos; });
  await refreshLayoutAndRender(true);
  showToast('Авто-раскладка восстановлена');
}

function getSvgPoint(svg, clientX, clientY) {
  const pt = svg.createSVGPoint();
  pt.x = clientX;
  pt.y = clientY;
  const ctm = svg.getScreenCTM();
  return ctm ? pt.matrixTransform(ctm.inverse()) : { x: clientX, y: clientY };
}

function renderDiagramSvg() {
  if (!LAYOUT) return;
  const svg = document.getElementById('topo-svg');
  svg.setAttribute('viewBox', `0 0 ${LAYOUT.width} ${LAYOUT.height}`);
  svg.innerHTML = `
    <defs>
      <pattern id="dot-grid" width="24" height="24" patternUnits="userSpaceOnUse">
        <circle cx="1" cy="1" r="1" fill="var(--border)" opacity="0.55" />
      </pattern>
    </defs>
    <rect x="0" y="0" width="${LAYOUT.width}" height="${LAYOUT.height}" fill="url(#dot-grid)" />
  `;
  const gZ = svgEl('g'), gL = svgEl('g'), gN = svgEl('g');
  svg.append(gZ, gL, gN);

  LAYOUT.zones.forEach(z => {
    gZ.appendChild(svgEl('rect', {
      x: z.x, y: z.y, width: z.w, height: z.h, rx: 16,
      fill: 'var(--card)', 'fill-opacity': '0.45',
      stroke: 'var(--border)', 'stroke-width': '1.2', 'stroke-dasharray': '6 4'
    }));
    gZ.appendChild(svgEl('text', { x: z.x + 16, y: z.y + 21, fill: 'var(--muted-foreground)', 'font-size': '12', 'font-weight': '600' }, z.header));
  });

  LAYOUT.compactHeaders.forEach(ch => {
    gZ.appendChild(svgEl('line', { x1: ch.x, y1: ch.y, x2: ch.x + ch.w, y2: ch.y, stroke: 'var(--border)', 'stroke-width': '1.2', 'stroke-dasharray': '4 3' }));
    gZ.appendChild(svgEl('text', { x: ch.x + 4, y: ch.y + 18, fill: 'var(--muted-foreground)', 'font-size': '12', 'font-weight': '600' }, ch.label));
  });

  LAYOUT.spines.forEach(s => gL.appendChild(svgEl('line', { x1: s.x, y1: s.y1, x2: s.x, y2: s.y2, stroke: 'var(--border)', 'stroke-width': '2.5' })));

  LAYOUT.uplinks.forEach(u => {
    const sc = u.is10g ? 'var(--chart-3)' : 'var(--chart-1)';
    gL.appendChild(svgEl('path', { d: u.path, fill: 'none', stroke: sc, 'stroke-width': u.is10g ? '3.5' : '2.5' }));
    const pw = Math.max(92, u.label.length * 7 + 18);
    gL.appendChild(svgEl('rect', { x: u.labelX - pw / 2, y: u.labelY - 11, width: pw, height: 22, rx: 6, fill: 'var(--card)', stroke: sc, 'stroke-width': '1.2' }));
    gL.appendChild(svgEl('text', { x: u.labelX, y: u.labelY + 4, 'text-anchor': 'middle', fill: 'var(--foreground)', 'font-size': '11', 'font-weight': '600' }, u.label));
  });

  LAYOUT.taps.forEach(t => {
    const is10g = t.linkType === '10g';
    const sc = is10g ? 'var(--chart-3)' : (t.linkType === '1g' ? 'var(--chart-1)' : 'var(--muted-foreground)');
    const sw = is10g ? '3.5' : (t.linkType === '1g' ? '2' : '1.6');
    if (is10g) gL.appendChild(svgEl('path', { d: `M ${t.busX} ${t.spineStartY} L ${t.busX} ${t.cy} L ${t.tx} ${t.cy}`, fill: 'none', stroke: sc, 'stroke-width': sw }));
    else gL.appendChild(svgEl('line', { x1: t.busX, y1: t.cy, x2: t.tx, y2: t.cy, stroke: sc, 'stroke-width': sw }));
    gL.appendChild(svgEl('circle', { cx: t.busX, cy: t.cy, r: is10g ? 4.2 : 3.2, fill: sc }));
    if (t.portLabel) {
      const lx = (t.tx + t.busX) / 2;
      const pw = Math.max(56, Math.min(76, t.portLabel.length * 7 + 14));
      gL.appendChild(svgEl('rect', { x: lx - pw / 2, y: t.cy - 11, width: pw, height: 22, rx: 6, fill: 'var(--background)', stroke: sc, 'stroke-width': '1.1' }));
      gL.appendChild(svgEl('text', { x: lx, y: t.cy + 4, 'text-anchor': 'middle', fill: is10g ? 'var(--chart-3)' : 'var(--foreground)', 'font-size': '11', 'font-weight': is10g ? '700' : '500' }, t.portLabel));
    }
  });

  LAYOUT.childLinks.forEach(cl => {
    gL.appendChild(svgEl('path', { d: `M ${cl.rx} ${cl.py} L ${cl.rx} ${cl.cy} L ${cl.cx} ${cl.cy}`, fill: 'none', stroke: cl.color, 'stroke-width': '1.7', 'stroke-dasharray': '4 3' }));
  });

  LAYOUT.customLinks.forEach(dl => {
    gL.appendChild(svgEl('path', { d: dl.path, fill: 'none', stroke: dl.color, 'stroke-width': '1.6', 'stroke-dasharray': '6 4', opacity: '0.88' }));
    if (dl.label && dl.labelX != null && dl.labelY != null) {
      const pw = Math.max(150, dl.label.length * 6.8 + 20);
      gL.appendChild(svgEl('rect', { x: dl.labelX - pw / 2, y: dl.labelY - 12, width: pw, height: 24, rx: 6, fill: 'var(--card)', stroke: dl.color, 'stroke-width': '1.1' }));
      gL.appendChild(svgEl('text', { x: dl.labelX, y: dl.labelY + 4, 'text-anchor': 'middle', fill: 'var(--foreground)', 'font-size': '11' }, dl.label));
    }
  });

  (LAYOUT.manualLinks || []).forEach(ml => {
    const attrs = { d: ml.path, fill: 'none', stroke: ml.color, 'stroke-width': ml.style === '10g' ? '3.2' : '2' };
    if (ml.style === 'dashed' || ml.style === 'ilo') attrs['stroke-dasharray'] = '5 4';
    gL.appendChild(svgEl('path', attrs));
    if (ml.label) {
      const pw = Math.max(68, ml.label.length * 7 + 16);
      gL.appendChild(svgEl('rect', { x: ml.labelX - pw / 2, y: ml.labelY - 11, width: pw, height: 22, rx: 6, fill: 'var(--card)', stroke: ml.color, 'stroke-width': '1.1' }));
      gL.appendChild(svgEl('text', { x: ml.labelX, y: ml.labelY + 4, 'text-anchor': 'middle', fill: 'var(--foreground)', 'font-size': '11' }, ml.label));
    }
  });

  visibleNodes().forEach(n => {
    const r = LAYOUT.placedNodes[n.id];
    if (!r) return;
    const c = (CATS[n.category] || CATS.pc).color;
    const diffEntry = DIFF_DATA?.byNodeId?.[n.id];
    const strokeCol = diffEntry ? (diffEntry.status === 'new' ? '#22c55e' : '#fbbf24') : c;

    const g = svgEl('g', { class: 'node-group' + (n.id === selectedId ? ' node-selected' : ''), 'data-id': n.id });

    g.addEventListener('mousedown', (ev) => {
      if (!dragMode || ev.button !== 0) return;
      ev.stopPropagation();
      const pt = getSvgPoint(svg, ev.clientX, ev.clientY);
      dragState = { nodeId: n.id, groupEl: g, startX: pt.x, startY: pt.y, origX: r.x, origY: r.y, dx: 0, dy: 0 };
    });

    g.onclick = () => { if (!dragState) selectNode(n.id); };
    g.ondblclick = (ev) => {
      ev.stopPropagation();
      if (!dragState) {
        selectNode(n.id);
        editMode = true;
        renderInspector();
      }
    };

    g.appendChild(svgEl('rect', {
      class: 'node-rect', x: r.x, y: r.y, width: r.w, height: r.h, rx: r.isCompact ? 8 : 10,
      fill: 'var(--card)', stroke: strokeCol, 'stroke-width': (n.isVm || diffEntry) ? '2' : '1.4'
    }));
    g.appendChild(svgEl('rect', { x: r.x, y: r.y, width: 5, height: r.h, rx: 2.5, fill: strokeCol }));

    // Live ping indicator dot next to IP
    const live = LIVE_STATUS[n.ip];
    let ipOffsetX = 12;
    if (live) {
      g.appendChild(svgEl('circle', { cx: r.x + 15, cy: r.y + 14, r: 4, fill: live.online ? '#22c55e' : '#ef4444' }));
      ipOffsetX = 24;
    }

    g.appendChild(svgEl('text', {
      x: r.x + ipOffsetX, y: r.y + 18, fill: c, 'font-size': '12', 'font-weight': '700',
      'font-family': 'ui-monospace, Consolas, monospace'
    }, n.ip));

    const tt = n.title.length > 26 ? n.title.slice(0, 25) + '…' : n.title;
    g.appendChild(svgEl('text', {
      x: r.x + 12, y: r.y + 35, fill: 'var(--foreground)',
      'font-size': (r.isCompact || r.h <= 56) ? '12' : '13', 'font-weight': '600'
    }, tt));

    if (r.h >= 54) {
      const st = n.subtitle.length > 28 ? n.subtitle.slice(0, 27) + '…' : n.subtitle;
      g.appendChild(svgEl('text', { x: r.x + 12, y: r.y + (r.h <= 56 ? 50 : 53), fill: 'var(--muted-foreground)', 'font-size': '11' }, st));
    }

    if (n.category === 'switch') {
      g.appendChild(svgEl('text', { x: r.x + 12, y: r.y + 71, fill: 'var(--muted-foreground)', 'font-size': '11', 'font-family': 'ui-monospace, Consolas, monospace' }, `MAC ${n.mac || '—'}`));
    }

    // Top-right badge priority: Diff (NEW/CHG) -> VM -> Compact Port -> Live RTT
    if (diffEntry) {
      const bCol = diffEntry.status === 'new' ? '#22c55e' : '#fbbf24';
      const bTxt = diffEntry.status === 'new' ? 'NEW' : 'CHG';
      g.appendChild(svgEl('rect', { x: r.x + r.w - 40, y: r.y + 5, width: 34, height: 17, rx: 5, fill: bCol }));
      g.appendChild(svgEl('text', { x: r.x + r.w - 23, y: r.y + 17, 'text-anchor': 'middle', fill: '#0f172a', 'font-size': '10', 'font-weight': '800' }, bTxt));
    } else if (n.isVm) {
      g.appendChild(svgEl('rect', { x: r.x + r.w - 38, y: r.y + 5, width: 32, height: 18, rx: 5, fill: 'var(--chart-3)' }));
      g.appendChild(svgEl('text', { x: r.x + r.w - 22, y: r.y + 18, 'text-anchor': 'middle', fill: 'var(--background)', 'font-size': '11', 'font-weight': '700' }, 'VM'));
    } else if (r.isCompact && r.compactPort) {
      const cp = r.compactPort.slice(0, 8);
      const pw = Math.max(34, cp.length * 7 + 12);
      g.appendChild(svgEl('rect', { x: r.x + r.w - pw - 6, y: r.y + 6, width: pw, height: 18, rx: 5, fill: 'var(--background)', stroke: 'var(--border)', 'stroke-width': '1' }));
      g.appendChild(svgEl('text', { x: r.x + r.w - pw / 2 - 6, y: r.y + 19, 'text-anchor': 'middle', fill: 'var(--foreground)', 'font-size': '11', 'font-weight': '600' }, cp));
    } else if (live && live.online) {
      g.appendChild(svgEl('text', { x: r.x + r.w - 8, y: r.y + 17, 'text-anchor': 'end', fill: '#22c55e', 'font-size': '10', 'font-family': 'ui-monospace, Consolas, monospace' }, live.rtt));
    }

    gN.appendChild(g);
  });
}

window.addEventListener('mousemove', (ev) => {
  if (!dragState) return;
  const svg = document.getElementById('topo-svg');
  const pt = getSvgPoint(svg, ev.clientX, ev.clientY);
  dragState.dx = pt.x - dragState.startX;
  dragState.dy = pt.y - dragState.startY;
  dragState.groupEl.setAttribute('transform', `translate(${dragState.dx.toFixed(1)}, ${dragState.dy.toFixed(1)})`);
});

window.addEventListener('mouseup', async () => {
  if (!dragState) return;
  const ds = dragState;
  dragState = null;
  if (Math.abs(ds.dx) > 3 || Math.abs(ds.dy) > 3) {
    const node = PROJECT.nodes.find(x => x.id === ds.nodeId);
    if (node) {
      pushUndoSnapshot();
      node.customPos = {
        x: Math.max(10, Math.round(ds.origX + ds.dx)),
        y: Math.max(10, Math.round(ds.origY + ds.dy)),
      };
      await refreshLayoutAndRender(true);
    }
  }
});

// ======================== QUICK ADMIN ACTIONS & LIVE PING ========================

async function runLivePing() {
  if (!api() || !PROJECT) { showToast('Нет активной схемы'); return; }
  const btn = document.getElementById('live-ping-btn');
  const ips = visibleNodes().map(n => n.ip).filter(ip => /^\d+\.\d+\.\d+\.\d+$/.test(ip));
  if (!ips.length) return;
  btn.disabled = true;
  btn.textContent = '⏳ Пинг...';
  try {
    LIVE_STATUS = await api().ping_all_live(ips);
    const up = Object.values(LIVE_STATUS).filter(s => s.online).length;
    showToast(`Проверка завершена: онлайн ${up} из ${ips.length}`);
    await refreshLayoutAndRender(true);
  } finally {
    btn.disabled = false;
    btn.textContent = '🟢 Онлайн';
  }
}

async function quickAction(type, nodeId) {
  if (!api()) return;
  const n = visibleNodes().find(x => x.id === nodeId);
  if (!n) return;
  if (type === 'ssh') {
    const user = (n.creds && n.creds[0]?.user) || '';
    const r = await api().action_ssh(n.ip, user);
    showToast(r.ok ? r.msg : `Ошибка SSH: ${r.error}`);
  } else if (type === 'rdp') {
    const r = await api().action_rdp(n.ip);
    showToast(r.ok ? r.msg : `Ошибка RDP: ${r.error}`);
  } else if (type === 'web') {
    const r = await api().action_web(n.ip, n.ports || []);
    showToast(r.ok ? r.msg : `Ошибка Web: ${r.error}`);
  } else if (type === 'smb') {
    const r = await api().action_smb(n.ip);
    showToast(r.ok ? r.msg : `Ошибка SMB: ${r.error}`);
  } else if (type === 'ping' || type === 'tracert') {
    document.getElementById('term-modal-title').textContent = `${type === 'ping' ? 'Ping' : 'Traceroute'} → ${n.title} (${n.ip})`;
    document.getElementById('term-modal-pre').textContent = 'Выполняется...';
    document.getElementById('modal-terminal').classList.remove('hidden');
    const r = type === 'ping' ? await api().action_ping_detail(n.ip) : await api().action_tracert_detail(n.ip);
    document.getElementById('term-modal-pre').textContent = r.output || 'Нет вывода';
  }
}

// ======================== INSPECTOR & INLINE EDITING ========================

function selectNode(id) {
  selectedId = id;
  editMode = false;
  pendingNodeDeleteId = null;
  document.querySelectorAll('.node-group').forEach(g => g.classList.toggle('node-selected', g.dataset.id === id));
  renderInspector();
}

function toggleEditMode() {
  if (!selectedId) return;
  editMode = !editMode;
  pendingNodeDeleteId = null;
  renderInspector();
}

function renderInspector() {
  const body = document.getElementById('inspector-body');
  const editBtn = document.getElementById('edit-node-btn');
  const dupBtn = document.getElementById('dup-node-btn');
  const hideBtn = document.getElementById('hide-node-btn');
  const delBtn = document.getElementById('del-node-btn');
  const n = visibleNodes().find(x => x.id === selectedId);

  if (!n) {
    [editBtn, dupBtn, hideBtn, delBtn].forEach(b => b && b.classList.add('hidden'));
    body.innerHTML = '<p style="color:var(--muted-foreground);margin:0;">Нажмите на любой узел на схеме (двойной клик — редактировать), карте портов или в таблице.</p>';
    return;
  }

  [editBtn, dupBtn, hideBtn, delBtn].forEach(b => b && b.classList.remove('hidden'));
  editBtn.textContent = editMode ? '← Просмотр' : '✎ Изменить';

  if (editMode) { renderInspectorEditForm(n, body); return; }

  const c = (CATS[n.category] || CATS.pc).color;
  const sn = inferSubnetJs(n);
  const sc = subnetColor(sn);
  const live = LIVE_STATUS[n.ip];
  const liveBadge = live
    ? `<span class="badge-pill" style="color:${live.online ? '#22c55e' : '#ef4444'};border-color:${live.online ? '#22c55e' : '#ef4444'};">${live.online ? '● Онлайн (' + esc(live.rtt) + ')' : '● Офлайн'}</span>`
    : '';

  const diffEntry = DIFF_DATA?.byNodeId?.[n.id];
  const diffHtml = diffEntry
    ? `<div class="info-box" style="border-color:${diffEntry.status === 'new' ? '#22c55e' : '#fbbf24'};">
        <div style="font-weight:700;color:${diffEntry.status === 'new' ? '#22c55e' : '#fbbf24'};">⇄ ${diffEntry.status === 'new' ? 'Новый узел (Diff)' : 'Обнаружены изменения (Diff)'}</div>
        <ul style="margin:4px 0 0;padding-left:16px;">${diffEntry.changes.map(ch => `<li>${esc(ch)}</li>`).join('')}</ul>
      </div>`
    : '';

  const confirmDelHtml = pendingNodeDeleteId === n.id
    ? `<div class="info-box" style="border-color:var(--danger);display:flex;flex-direction:column;gap:8px;">
        <div style="font-weight:600;color:var(--danger);">Удалить узел «${esc(n.title)}» (${esc(n.ip)}) навсегда?</div>
        <div style="display:flex;gap:6px;">
          <button class="btn btn-sm btn-danger" onclick="confirmDeleteNode('${esc(n.id)}')">Да, удалить</button>
          <button class="btn btn-sm" onclick="cancelDeleteNode()">Отмена</button>
        </div>
      </div>`
    : '';

  const isIp = /^\d+\.\d+\.\d+\.\d+$/.test(n.ip);
  const qaHtml = isIp ? `
    <div class="quick-actions">
      <button class="qa-btn" onclick="quickAction('ssh','${esc(n.id)}')">SSH</button>
      <button class="qa-btn" onclick="quickAction('rdp','${esc(n.id)}')">RDP</button>
      <button class="qa-btn" onclick="quickAction('web','${esc(n.id)}')">Web</button>
      <button class="qa-btn" onclick="quickAction('smb','${esc(n.id)}')">SMB</button>
      <button class="qa-btn" onclick="quickAction('ping','${esc(n.id)}')">Ping</button>
      <button class="qa-btn" onclick="quickAction('tracert','${esc(n.id)}')">Tracert</button>
    </div>
  ` : '';

  const credsHtml = (n.creds && n.creds.length)
    ? `<div class="cred-box">
        <div style="display:flex;align-items:center;justify-content:space-between;">
          <span style="font-weight:600;color:var(--primary);font-size:12px;">Доступы (логин / пароль)</span>
          <button class="btn btn-sm" onclick="toggleEditMode()">+ / Изм.</button>
        </div>
        ${n.creds.map(cr => `
          <div class="cred-row">
            <div class="cred-pair">
              <span class="cred-label">${esc(cr.label)}</span>
              <span class="cred-val"><b>${esc(cr.user)}</b> / ${fmtPass(cr.pass)}</span>
            </div>
            <button class="btn btn-sm" onclick="copyText(${JSON.stringify(cr.pass).replace(/"/g, '&quot;')}, this)">Копир.</button>
          </div>
        `).join('')}
      </div>`
    : `<div class="info-box" style="display:flex;align-items:center;justify-content:space-between;color:var(--muted-foreground);">
        <span>Доступы не указаны</span>
        <button class="btn btn-sm" onclick="toggleEditMode()">+ Добавить</button>
      </div>`;

  const parentObj = n.parentId ? visibleNodes().find(x => x.id === n.parentId) : null;
  const parentLine = parentObj
    ? `<div><div style="color:var(--muted-foreground);">Родительский узел</div><div style="margin-top:2px;cursor:pointer;color:var(--primary);" onclick="selectNode('${esc(parentObj.id)}')">${esc(parentObj.title)} (${esc(parentObj.ip)}) · ${esc(n.parentLinkType || 'связь')}</div></div>`
    : '';
  const customPosBtn = n.customPos
    ? `<button class="btn btn-sm" onclick="resetSingleNodePosition('${esc(n.id)}')">↺ Вернуть карточку в авто-раскладку</button>`
    : '';

  body.innerHTML = `
    ${confirmDelHtml}
    <div>
      <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
        <span style="width:10px;height:10px;border-radius:9999px;background:${c};flex-shrink:0;"></span>
        <span class="mono" style="font-weight:700;font-size:14px;">${esc(n.ip)}</span>
        <span class="badge-pill mono" style="border-color:${sc};color:${sc};">${esc(getNetworkDisplayName(sn))}</span>
        ${n.isVm ? '<span style="padding:2px 7px;border-radius:9999px;font-size:10px;font-weight:700;background:var(--chart-3);color:var(--background);">VM</span>' : ''}
        ${liveBadge}
      </div>
      <div style="font-size:15px;font-weight:600;margin-top:4px;">${esc(n.title)}</div>
      <div style="color:var(--muted-foreground);">${esc(n.subtitle)}</div>
      ${qaHtml}
    </div>
    ${diffHtml}
    ${credsHtml}
    <div style="display:flex;flex-direction:column;gap:8px;padding-top:8px;border-top:1px solid var(--border);">
      <div><div style="color:var(--muted-foreground);">Подключение / VLAN</div><div style="margin-top:2px;">${esc(n.switchPort || '—')}${n.vlan ? ` · <span class="mono">VLAN ${esc(n.vlan)}</span>` : ''}</div></div>
      ${parentLine}
      <div><div style="color:var(--muted-foreground);">MAC-адрес / Производитель</div><div class="mono" style="margin-top:2px;">${esc(n.mac || '—')}</div><div style="color:var(--muted-foreground);">${esc(n.vendor || '')}</div></div>
      <div><div style="color:var(--muted-foreground);">ОС / Прошивка</div><div style="margin-top:2px;">${esc(n.os || '—')}</div></div>
      <div><div style="color:var(--muted-foreground);margin-bottom:4px;">Открытые порты и сервисы</div><div style="display:flex;flex-wrap:wrap;gap:5px;">${(n.ports || []).map(p => `<span class="port-chip">${esc(p)}</span>`).join('') || '<span style="color:var(--muted-foreground);">—</span>'}</div></div>
      <div style="padding-top:6px;border-top:1px solid var(--border);"><div style="color:var(--muted-foreground);">Описание</div><p style="margin:2px 0 0;line-height:1.5;">${esc(n.details || '—')}</p></div>
      ${customPosBtn}
    </div>
  `;
}

function onEditIpInput() {
  const ip = document.getElementById('ed-ip')?.value.trim() || '';
  const m = ip.match(/^(\d+\.\d+\.\d+)\.\d+$/);
  const subEl = document.getElementById('ed-subnet');
  if (m && subEl && subEl.dataset.autoSync === '1') {
    subEl.value = `${m[1]}.0/24`;
  }
}

function renderInspectorEditForm(n, body) {
  const switches = visibleNodes().filter(x => x.category === 'switch' && x.id !== n.id);
  const potentialParents = visibleNodes().filter(x => x.id !== n.id && x.category !== 'pc');
  const swOptions = `<option value="">— Без коммутатора —</option>` + switches.map(s => `<option value="${esc(s.id)}" ${n.sw === s.id ? 'selected' : ''}>${esc(s.title)} (${esc(s.ip)})</option>`).join('');
  const parentOptions = `<option value="">— Нет —</option>` + potentialParents.map(p => `<option value="${esc(p.id)}" ${n.parentId === p.id ? 'selected' : ''}>${esc(p.title)} (${esc(p.ip)})</option>`).join('');

  const credsList = (n.creds || []).map(c => `
    <div class="cred-row" style="flex-direction:column;align-items:stretch;gap:6px;">
      <div class="form-row-2">
        <input class="form-input" placeholder="Метка" value="${esc(c.label)}" data-field="label" />
        <button class="btn btn-sm btn-danger" onclick="this.closest('.cred-row').remove()" style="justify-self:end;">Удалить</button>
      </div>
      <div class="form-row-2">
        <input class="form-input mono" placeholder="Логин" value="${esc(c.user)}" data-field="user" />
        <input class="form-input mono" placeholder="Пароль" value="${esc(c.pass)}" data-field="pass" />
      </div>
    </div>
  `).join('');

  const curSub = inferSubnetJs(n);

  body.innerHTML = `
    <div class="form-row-2">
      <div class="form-group"><label>IP-адрес</label><input id="ed-ip" class="form-input mono" value="${esc(n.ip)}" oninput="onEditIpInput()" /></div>
      <div class="form-group"><label>Подсеть (Сеть)</label><input id="ed-subnet" class="form-input mono" list="subnets-datalist" data-auto-sync="1" oninput="this.dataset.autoSync='0'" value="${esc(curSub)}" /></div>
    </div>
    <div class="form-row-2">
      <div class="form-group"><label>Имя / DNS</label><input id="ed-title" class="form-input" value="${esc(n.title)}" /></div>
      <div class="form-group"><label>Роль / Подзаголовок</label><input id="ed-subtitle" class="form-input" value="${esc(n.subtitle)}" /></div>
    </div>
    <div class="form-row-2">
      <div class="form-group">
        <label>Категория</label>
        <select id="ed-category" class="form-select">${Object.entries(CATS).map(([k, m]) => `<option value="${k}" ${n.category === k ? 'selected' : ''}>${m.label}</option>`).join('')}</select>
      </div>
      <div class="form-group"><label>VLAN ID</label><input id="ed-vlan" class="form-input mono" list="vlans-datalist" value="${esc(n.vlan || 1)}" /></div>
    </div>
    <label class="checkbox-row" style="margin-bottom:4px;"><input type="checkbox" id="ed-isvm" ${n.isVm ? 'checked' : ''} /> Пометить как виртуальную машину (VM)</label>
    <div class="form-row-2">
      <div class="form-group"><label>Коммутатор</label><select id="ed-sw" class="form-select">${swOptions}</select></div>
      <div class="form-group"><label>Порт (напр. p25 · 10G)</label><input id="ed-port" class="form-input mono" value="${esc(n.portLabel || '')}" /></div>
    </div>
    <div class="form-row-2">
      <div class="form-group">
        <label>Скорость линка</label>
        <select id="ed-linktype" class="form-select">
          <option value="10g" ${n.linkType === '10g' ? 'selected' : ''}>10G SFP+</option>
          <option value="1g" ${n.linkType === '1g' || !n.linkType ? 'selected' : ''}>1G</option>
          <option value="100m" ${n.linkType === '100m' ? 'selected' : ''}>100M</option>
        </select>
      </div>
      <div class="form-group">
        <label>Связь с родителем</label>
        <select id="ed-parenttype" class="form-select">
          <option value="" ${!n.parentLinkType ? 'selected' : ''}>Нет</option>
          <option value="vm" ${n.parentLinkType === 'vm' ? 'selected' : ''}>ВМ на гипервизоре</option>
          <option value="ilo_shared" ${n.parentLinkType === 'ilo_shared' ? 'selected' : ''}>Shared LOM iLO</option>
          <option value="ilo_dedicated" ${n.parentLinkType === 'ilo_dedicated' ? 'selected' : ''}>Выделенный iLO</option>
        </select>
      </div>
    </div>
    <div class="form-group"><label>Родительский узел</label><select id="ed-parent" class="form-select">${parentOptions}</select></div>
    <div class="form-group"><label>Подпись подключения (авто, если пусто)</label><input id="ed-switchport" class="form-input" value="${esc(n.switchPort || '')}" /></div>
    <div class="form-row-2">
      <div class="form-group"><label>MAC-адрес</label><input id="ed-mac" class="form-input mono" value="${esc(n.mac || '—')}" /></div>
      <div class="form-group"><label>Производитель</label><input id="ed-vendor" class="form-input" value="${esc(n.vendor || '')}" /></div>
    </div>
    <div class="form-group"><label>ОС / Прошивка</label><input id="ed-os" class="form-input" value="${esc(n.os || '')}" /></div>
    <div class="form-group"><label>Открытые порты и сервисы (через запятую)</label><input id="ed-ports" class="form-input mono" value="${esc((n.ports || []).join(', '))}" /></div>
    <div class="form-group"><label>Описание</label><textarea id="ed-details" class="form-textarea" rows="3">${esc(n.details || '')}</textarea></div>
    <div class="form-group">
      <div style="display:flex;align-items:center;justify-content:space-between;">
        <label>Логины и пароли узла</label>
        <button class="btn btn-sm" onclick="addEditCredRow()">+ Логин</button>
      </div>
      <div id="ed-creds-container" style="display:flex;flex-direction:column;gap:6px;margin-top:4px;">${credsList}</div>
    </div>
    <div style="display:flex;gap:8px;margin-top:6px;">
      <button class="btn btn-primary" style="flex:1;justify-content:center;" onclick="saveNodeEdits()">✓ Сохранить</button>
      <button class="btn" onclick="toggleEditMode()">Отмена</button>
    </div>
  `;
}

function addEditCredRow() {
  const c = document.getElementById('ed-creds-container');
  const div = document.createElement('div');
  div.className = 'cred-row';
  div.style.cssText = 'flex-direction:column;align-items:stretch;gap:6px;';
  div.innerHTML = `
    <div class="form-row-2">
      <input class="form-input" placeholder="Метка" value="Доступ" data-field="label" />
      <button class="btn btn-sm btn-danger" onclick="this.closest('.cred-row').remove()" style="justify-self:end;">Удалить</button>
    </div>
    <div class="form-row-2">
      <input class="form-input mono" placeholder="Логин" value="" data-field="user" />
      <input class="form-input mono" placeholder="Пароль" value="" data-field="pass" />
    </div>
  `;
  c.appendChild(div);
}

async function saveNodeEdits() {
  const n = PROJECT.nodes.find(x => x.id === selectedId);
  if (!n) return;
  pushUndoSnapshot();

  const oldSw = n.sw;
  const oldPort = n.portLabel;
  n.ip = document.getElementById('ed-ip').value.trim() || n.ip;
  const subInput = document.getElementById('ed-subnet').value.trim();
  n.subnet = subInput || inferSubnetJs({ ip: n.ip });
  n.title = document.getElementById('ed-title').value.trim() || n.title;
  n.subtitle = document.getElementById('ed-subtitle').value.trim();
  n.category = document.getElementById('ed-category').value;
  n.vlan = parseInt(document.getElementById('ed-vlan').value, 10) || 1;
  n.isVm = document.getElementById('ed-isvm').checked || n.category === 'vm';
  n.sw = n.category === 'switch' ? '' : document.getElementById('ed-sw').value;
  n.portLabel = document.getElementById('ed-port').value.trim();
  n.rawPort = n.portLabel.split(/[\s·]+/)[0] || '';
  n.linkType = document.getElementById('ed-linktype').value;
  n.parentId = document.getElementById('ed-parent').value;
  n.parentLinkType = document.getElementById('ed-parenttype').value;
  if (n.parentId && !n.parentLinkType) n.parentLinkType = n.isVm ? 'vm' : 'ilo_dedicated';
  if (!n.parentId) n.parentLinkType = '';

  n.mac = document.getElementById('ed-mac').value.trim() || '—';
  n.vendor = document.getElementById('ed-vendor').value.trim();
  n.os = document.getElementById('ed-os').value.trim() || '—';
  const portsRaw = document.getElementById('ed-ports').value.trim();
  n.ports = portsRaw ? portsRaw.split(/[,;]+/).map(s => s.trim()).filter(Boolean) : [];
  n.details = document.getElementById('ed-details').value.trim();

  const manualSp = document.getElementById('ed-switchport').value.trim();
  if (n.sw && (n.sw !== oldSw || n.portLabel !== oldPort || !manualSp)) {
    const swObj = PROJECT.nodes.find(x => x.id === n.sw);
    n.switchPort = `${swObj ? swObj.title : n.sw} · ${n.portLabel || 'порт'}`;
  } else if (!n.sw && oldSw) {
    n.switchPort = n.category === 'switch' ? 'Ядро сегмента' : (manualSp || 'L3 / Без коммутатора');
  } else if (manualSp) {
    n.switchPort = manualSp;
  }

  const creds = [];
  document.querySelectorAll('#ed-creds-container .cred-row').forEach(row => {
    const label = row.querySelector('[data-field="label"]').value.trim() || 'Доступ';
    const user = row.querySelector('[data-field="user"]').value.trim();
    const pass = row.querySelector('[data-field="pass"]').value;
    if (user || pass) creds.push({ label, user, pass });
  });
  n.creds = creds;

  await normalizeProjectInPlace();
  editMode = false;
  await refreshLayoutAndRender(true);
  showToast(`Узел ${n.title} обновлён`);
}

async function resetSingleNodePosition(id) {
  const n = PROJECT?.nodes?.find(x => x.id === id);
  if (!n) return;
  pushUndoSnapshot();
  delete n.customPos;
  await refreshLayoutAndRender(true);
  showToast(`Позиция узла ${n.title} сброшена`);
}

async function duplicateSelectedNode() {
  if (!selectedId || !PROJECT || !api()) return;
  pushUndoSnapshot();
  const res = await api().duplicate_node(PROJECT, selectedId);
  if (res.error) { showToast(`Ошибка: ${res.error}`); return; }
  PROJECT = res.project;
  selectedId = res.node.id;
  editMode = true;
  await refreshLayoutAndRender(true);
  showToast(`Создана копия: ${res.node.title} (${res.node.ip})`);
}

async function duplicateNodeById(id, e) {
  if (e) e.stopPropagation();
  if (!PROJECT || !api()) return;
  pushUndoSnapshot();
  const res = await api().duplicate_node(PROJECT, id);
  if (res.error) { showToast(`Ошибка: ${res.error}`); return; }
  PROJECT = res.project;
  selectedId = res.node.id;
  await refreshLayoutAndRender(true);
  showToast(`Создана копия: ${res.node.title} (${res.node.ip})`);
}

function deleteSelectedNode() {
  if (!selectedId) return;
  pendingNodeDeleteId = selectedId;
  editMode = false;
  renderInspector();
}

function cancelDeleteNode() {
  pendingNodeDeleteId = null;
  renderInspector();
}

async function confirmDeleteNode(id) {
  if (!PROJECT || !api()) return;
  const n = PROJECT.nodes.find(x => x.id === id);
  pushUndoSnapshot();
  const res = await api().delete_nodes(PROJECT, [id]);
  if (res.error) { showToast(`Ошибка удаления: ${res.error}`); return; }
  PROJECT = res.project;
  pendingNodeDeleteId = null;
  selectedTableIds.delete(id);
  if (selectedId === id) selectedId = null;
  editMode = false;
  await refreshLayoutAndRender(false);
  showToast(`Узел ${n ? n.title : id} удалён навсегда`);
}

async function deleteNodeById(id, e) {
  if (e) e.stopPropagation();
  await confirmDeleteNode(id);
}

async function hideSelectedNode() {
  const n = PROJECT.nodes.find(x => x.id === selectedId);
  if (!n) return;
  pushUndoSnapshot();
  n.hidden = true;
  selectedId = null;
  editMode = false;
  await refreshLayoutAndRender(false);
  showToast(`Узел ${n.title} скрыт`);
}

async function hideNodeById(id, e) {
  if (e) e.stopPropagation();
  const n = PROJECT.nodes.find(x => x.id === id);
  if (n) {
    pushUndoSnapshot();
    n.hidden = true;
  }
  if (selectedId === id) selectedId = null;
  await refreshLayoutAndRender(true);
}

function openHiddenModal() {
  const list = document.getElementById('hidden-nodes-list');
  const hid = hiddenNodes();
  list.innerHTML = hid.length
    ? hid.map(n => `<div class="cred-row"><div><b>${esc(n.title)}</b> <span class="mono" style="color:var(--primary);margin-left:6px;">${esc(n.ip)}</span></div><button class="btn btn-sm" onclick="restoreHiddenNode('${esc(n.id)}')">Вернуть</button></div>`).join('')
    : '<p style="margin:0;color:var(--muted-foreground);">Скрытых узлов нет.</p>';
  document.getElementById('modal-hidden').classList.remove('hidden');
}

async function restoreHiddenNode(id) {
  const n = PROJECT.nodes.find(x => x.id === id);
  if (n) { pushUndoSnapshot(); n.hidden = false; }
  openHiddenModal();
  await refreshLayoutAndRender(true);
}

async function restoreAllHidden() {
  pushUndoSnapshot();
  PROJECT.nodes.forEach(n => { n.hidden = false; });
  closeModal('modal-hidden');
  await refreshLayoutAndRender(true);
}

// ======================== SWITCH PORT MAP / PATCH PANEL ========================

function renderSwitchPortsTab() {
  const body = document.getElementById('ports-panel-body');
  if (!PROJECT) { body.innerHTML = ''; return; }
  const vis = visibleNodes();
  const switches = vis.filter(n => n.category === 'switch');
  if (!switches.length) {
    body.innerHTML = '<div style="color:var(--muted-foreground);padding:16px;">Управляемые коммутаторы (SNMP) не обнаружены в текущем проекте.</div>';
    return;
  }

  const uplinks = PROJECT.uplinks || [];

  body.innerHTML = switches.map(sw => {
    // Use real SNMP switchPorts if captured, else synthesize 24 copper + 4 SFP+ ports from attached nodes
    let plist = (PROJECT.switchPorts || {})[sw.id];
    if (!plist || !plist.length) {
      plist = [];
      for (let i = 1; i <= 28; i++) {
        const pname = `p${i}`;
        const attached = vis.filter(n => n.sw === sw.id && n.rawPort === pname);
        const upObj = uplinks.find(u => (u.fromSw === sw.id && u.fromPort === pname) || (u.toSw === sw.id && u.toPort === pname));
        const is10g = i >= 25 || attached.some(a => a.linkType === '10g');
        const is100m = attached.some(a => a.linkType === '100m');
        const up = attached.length > 0 || !!upObj;
        plist.push({
          portNum: i, portName: pname, operUp: up,
          speedMbps: up ? (is10g ? 10000 : (is100m ? 100 : 1000)) : 0,
          pvid: attached[0]?.vlan || 1, poe: false,
          isSfp: i >= 25, isUplink: !!upObj,
          attached: attached.map(a => ({ id: a.id, ip: a.ip, title: a.title })),
        });
      }
    }

    const copper = plist.filter(p => !p.isSfp);
    const sfp = plist.filter(p => p.isSfp);
    const usedCnt = plist.filter(p => p.operUp || (p.attached && p.attached.length) || p.isUplink).length;
    const freeCnt = plist.length - usedCnt;
    const poeCnt = plist.filter(p => p.poe).length;

    const renderPortCell = (p) => {
      const host = (p.attached && p.attached[0]) || null;
      const busy = p.operUp || !!host || p.isUplink;
      let cls = 'rj45 ';
      if (!busy) cls += 'free';
      else if (p.speedMbps >= 10000) cls += 'up-10g';
      else if (p.speedMbps >= 1000) cls += 'up-1g';
      else cls += 'up-100m';
      if (p.isUplink) cls += ' uplink';

      const subLbl = p.isUplink ? 'UPLINK' : (host ? host.title : (busy ? 'UP' : 'своб.'));
      const meta = (p.poe ? '⚡ ' : '') + (p.speedMbps >= 10000 ? '10G' : (p.speedMbps >= 1000 ? '1G' : (p.speedMbps > 0 ? `${p.speedMbps}M` : '')));
      const tip = `${p.portName} | VLAN ${p.pvid || 1} | ${busy ? (meta || 'UP') : 'Свободен — кликните чтобы добавить узел'}` + (host ? ` → ${host.title} (${host.ip})` : '') + (p.attached && p.attached.length > 1 ? ` (+${p.attached.length - 1})` : '');
      const onclick = host
        ? `onclick="setTab('diagram');selectNode('${esc(host.id)}')"`
        : (!p.isUplink ? `onclick="openAddNodeModal('${esc(sw.id)}','${esc(p.portName)}')"` : `onclick="openNetworkEditorModal('uplinks')"`);
      return `<div class="${cls}" title="${esc(tip)}" ${onclick}><div class="rj45-num">${esc(p.portName)}</div><div class="rj45-host">${esc(subLbl)}</div><div class="rj45-meta">${esc(meta || '—')}</div></div>`;
    };

    return `
      <div class="switch-chassis">
        <div class="chassis-head">
          <div>
            <b style="font-size:14px;">${esc(sw.title)}</b>
            <span class="mono" style="color:var(--primary);margin-left:8px;">${esc(sw.ip)}</span>
            <span style="color:var(--muted-foreground);margin-left:8px;font-size:12px;">${esc(sw.subtitle)}</span>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap;">
            <span class="badge-pill">Всего: <b>${plist.length}</b></span>
            <span class="badge-pill" style="color:var(--chart-1);">Занято: <b>${usedCnt}</b></span>
            <span class="badge-pill" style="color:var(--success);">Свободно: <b>${freeCnt}</b></span>
            ${poeCnt ? `<span class="badge-pill" style="color:var(--chart-4);">PoE ⚡: <b>${poeCnt}</b></span>` : ''}
          </div>
        </div>
        <div class="chassis-faceplate">
          <div class="port-grid">${copper.map(renderPortCell).join('')}</div>
          ${sfp.length ? `<div class="sfp-grid">${sfp.map(renderPortCell).join('')}</div>` : ''}
        </div>
      </div>
    `;
  }).join('');
}

// ======================== SCAN DIFF / AUDIT ========================

async function compareWithBaseline() {
  if (!api() || !PROJECT) { showToast('Сначала откройте или просканируйте текущую сеть'); return; }
  const res = await api().compare_with_project_file(PROJECT);
  if (res.cancelled) return;
  if (res.needsPassword) {
    pwdModalMode = 'decrypt-diff';
    document.getElementById('pwd-modal-title').textContent = '🔒 Расшифровка базового проекта для сравнения';
    document.getElementById('pwd-modal-desc').textContent = `Файл ${res.path} зашифрован. Введите мастер-пароль:`;
    document.getElementById('master-pwd-input').value = '';
    document.getElementById('modal-password').classList.remove('hidden');
    return;
  }
  if (res.error) { showToast(`Ошибка сравнения: ${res.error}`); return; }
  applyDiffResult(res.diff);
}

function applyDiffResult(diff) {
  DIFF_DATA = diff;
  const s = diff.summary;
  document.getElementById('diff-summary-chips').innerHTML = `
    <span class="diff-chip diff-new">+ Новых: ${s.added}</span>
    <span class="diff-chip diff-chg">~ Изменено: ${s.changed}</span>
    <span class="diff-chip diff-rem">− Пропало: ${s.removed}</span>
  `;
  document.getElementById('diff-banner').classList.remove('hidden');
  renderDiagramSvg();
  renderInspector();
  applyFilters();
  showToast(`Сравнение готово: +${s.added} новых, ~${s.changed} изм., −${s.removed} пропало`);
}

function clearDiff() {
  DIFF_DATA = null;
  document.getElementById('diff-only-toggle').checked = false;
  document.getElementById('diff-banner').classList.add('hidden');
  renderDiagramSvg();
  renderInspector();
  applyFilters();
}

function openDiffModal() {
  if (!DIFF_DATA) return;
  const d = DIFF_DATA;
  const sec = (title, cls, rows) => rows.length ? `<div><h4 style="margin:6px 0;"><span class="diff-chip ${cls}">${title} (${rows.length})</span></h4>${rows.join('')}</div>` : '';
  const addedRows = d.added.map(a => `<div class="cred-row"><div><b class="mono">${esc(a.ip)}</b> ${esc(a.title)} <span style="color:var(--muted-foreground);">(${esc(a.switchPort)})</span></div><button class="btn btn-sm" onclick="closeModal('modal-diff');setTab('diagram');selectNode('${esc(a.id)}')">Показать</button></div>`);
  const chgRows = d.changed.map(c => `<div class="cred-row"><div><b class="mono">${esc(c.ip)}</b> ${esc(c.title)}<div style="font-size:11px;color:var(--muted-foreground);">${c.changes.map(esc).join(' · ')}</div></div><button class="btn btn-sm" onclick="closeModal('modal-diff');setTab('diagram');selectNode('${esc(c.id)}')">Показать</button></div>`);
  const remRows = d.removed.map(r => `<div class="cred-row"><div><b class="mono">${esc(r.ip)}</b> ${esc(r.title)} <span style="color:var(--muted-foreground);">(${esc(r.switchPort)}, MAC ${esc(r.mac)})</span></div></div>`);
  document.getElementById('diff-modal-body').innerHTML =
    (sec('Новые узлы', 'diff-new', addedRows) + sec('Изменённые узлы', 'diff-chg', chgRows) + sec('Пропавшие (офлайн) узлы', 'diff-rem', remRows)) ||
    '<p style="color:var(--muted-foreground);">Изменений по сравнению с базовым сканом не обнаружено.</p>';
  document.getElementById('modal-diff').classList.remove('hidden');
}

// ======================== HYPERVISOR API ENRICHMENT ========================

function openHypervisorModal() {
  if (!PROJECT) { showToast('Сначала просканируйте сеть или откройте проект'); return; }
  const sel = document.getElementById('hv-preset');
  const hvs = visibleNodes().filter(n => n.category === 'server' && /(proxmox|esxi|vmware|гипервизор)/i.test(n.os + ' ' + n.subtitle + ' ' + n.title));
  sel.innerHTML = '<option value="">— Ввести вручную —</option>' + hvs.map(h => `<option value="${esc(h.id)}">${esc(h.title)} (${esc(h.ip)}) — ${esc(h.os)}</option>`).join('');
  if (hvs.length) { sel.value = hvs[0].id; onHvPresetChange(); }
  document.getElementById('modal-hypervisor').classList.remove('hidden');
}

function onHvPresetChange() {
  const id = document.getElementById('hv-preset').value;
  const h = visibleNodes().find(x => x.id === id);
  if (!h) return;
  const isPve = /proxmox|8006/i.test(h.os + ' ' + h.subtitle + ' ' + (h.ports || []).join(' '));
  document.getElementById('hv-type').value = isPve ? 'proxmox' : 'esxi';
  document.getElementById('hv-ip').value = h.ip;
  document.getElementById('hv-port').value = isPve ? '8006' : '443';
  if (h.creds && h.creds.length) {
    document.getElementById('hv-user').value = h.creds[0].user || 'root';
    document.getElementById('hv-pass').value = h.creds[0].pass || '';
  }
}

async function runHypervisorEnrich() {
  if (!api() || !PROJECT) return;
  const ip = document.getElementById('hv-ip').value.trim();
  const type = document.getElementById('hv-type').value;
  const user = document.getElementById('hv-user').value.trim();
  const pass = document.getElementById('hv-pass').value;
  const port = parseInt(document.getElementById('hv-port').value, 10) || 8006;
  if (!ip || !user || !pass) { showToast('Заполните IP, логин и пароль гипервизора'); return; }

  const btn = document.getElementById('hv-run-btn');
  btn.disabled = true;
  btn.textContent = '⏳ Опрос API...';
  try {
    const res = await api().enrich_hypervisor(PROJECT, ip, type, user, pass, port);
    if (!res.ok) { showToast(`Ошибка API: ${res.error}`); return; }
    pushUndoSnapshot();
    PROJECT = res.project;
    closeModal('modal-hypervisor');
    await refreshLayoutAndRender(true);
    showToast(`Гипервизор опрошен: найдено ${res.stats.total} ВМ (обновлено ${res.stats.matched}, добавлено ${res.stats.added})`);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Опросить гипервизор';
  }
}

// ======================== MANUAL LINKS (ADD / EDIT / DELETE) ========================

function openManualLinkModal() {
  if (!PROJECT || visibleNodes().length < 2) { showToast('Нужно минимум 2 узла на схеме'); return; }
  const opts = visibleNodes().map(n => `<option value="${esc(n.id)}">${esc(n.title)} (${esc(n.ip)})</option>`).join('');
  document.getElementById('ml-from').innerHTML = opts;
  document.getElementById('ml-to').innerHTML = opts;
  cancelEditManualLink();
  renderManualLinksList();
  document.getElementById('modal-manual-link').classList.remove('hidden');
}

function renderManualLinksList() {
  const list = document.getElementById('ml-existing-list');
  const mls = PROJECT.manualLinks || [];
  if (!mls.length) { list.innerHTML = '<span style="color:var(--muted-foreground);font-size:12px;">Пользовательских связей пока нет.</span>'; return; }
  list.innerHTML = mls.map(ml => {
    const a = PROJECT.nodes.find(x => x.id === ml.fromId);
    const b = PROJECT.nodes.find(x => x.id === ml.toId);
    return `<div class="cred-row">
      <div><b>${esc(a?.title || ml.fromId)}</b> ↔ <b>${esc(b?.title || ml.toId)}</b> ${ml.label ? `(${esc(ml.label)})` : ''} <span class="badge-pill">${esc(ml.style || 'dashed')}</span></div>
      <div style="display:flex;gap:4px;">
        <button class="btn btn-sm" onclick="editManualLink('${esc(ml.id)}')">✎</button>
        <button class="btn btn-sm btn-danger" onclick="deleteManualLink('${esc(ml.id)}')">🗑</button>
      </div>
    </div>`;
  }).join('');
}

function editManualLink(id) {
  const ml = (PROJECT?.manualLinks || []).find(x => x.id === id);
  if (!ml) return;
  editingManualLinkId = id;
  document.getElementById('ml-from').value = ml.fromId;
  document.getElementById('ml-to').value = ml.toId;
  document.getElementById('ml-label').value = ml.label || '';
  document.getElementById('ml-style').value = ml.style || 'dashed';
  document.getElementById('ml-save-btn').textContent = '✓ Сохранить связь';
  document.getElementById('ml-cancel-edit-btn').classList.remove('hidden');
}

function cancelEditManualLink() {
  editingManualLinkId = null;
  document.getElementById('ml-label').value = '';
  document.getElementById('ml-style').value = 'dashed';
  document.getElementById('ml-save-btn').textContent = '+ Добавить связь';
  document.getElementById('ml-cancel-edit-btn').classList.add('hidden');
}

async function saveManualLink() {
  const fromId = document.getElementById('ml-from').value;
  const toId = document.getElementById('ml-to').value;
  if (!fromId || !toId || fromId === toId) { showToast('Выберите два разных узла'); return; }
  pushUndoSnapshot();
  PROJECT.manualLinks = PROJECT.manualLinks || [];
  const label = document.getElementById('ml-label').value.trim();
  const style = document.getElementById('ml-style').value;

  if (editingManualLinkId) {
    const ml = PROJECT.manualLinks.find(x => x.id === editingManualLinkId);
    if (ml) { ml.fromId = fromId; ml.toId = toId; ml.label = label; ml.style = style; }
    cancelEditManualLink();
    showToast('Связь обновлена');
  } else {
    PROJECT.manualLinks.push({ id: 'ml_' + Date.now().toString(36), fromId, toId, label, style });
    document.getElementById('ml-label').value = '';
    showToast('Связь добавлена');
  }
  renderManualLinksList();
  await refreshLayoutAndRender(true);
}

async function deleteManualLink(id) {
  pushUndoSnapshot();
  PROJECT.manualLinks = (PROJECT.manualLinks || []).filter(x => x.id !== id);
  if (editingManualLinkId === id) cancelEditManualLink();
  renderManualLinksList();
  await refreshLayoutAndRender(true);
}

// ======================== EMPTY PROJECT & ADD NODE ========================

async function createNewEmptyProject() {
  if (api()) {
    PROJECT = await api().create_empty_project('Новая схема сети', '192.168.1.0/24', '', '192.168.1.1');
  } else {
    PROJECT = { version: 2, meta: { title: 'Новая схема сети', subnet: '192.168.1.0/24', subnets: ['192.168.1.0/24'], domain: '', gateway: '192.168.1.1' }, networks: { '192.168.1.0/24': { cidr: '192.168.1.0/24', name: '', gateway: '192.168.1.1', domain: '', vlan: 1, description: '' } }, switches: [], uplinks: [], vlans: { '1': 'VLAN 1' }, switchPorts: {}, manualLinks: [], nodes: [], extraCreds: [] };
  }
  LIVE_STATUS = {};
  DIFF_DATA = null;
  selectedTableIds.clear();
  resetUndoHistory();
  document.getElementById('diff-banner').classList.add('hidden');
  markProjectClean('', '');
  await refreshLayoutAndRender(false);
  openNetworkEditorModal('networks');
  showToast('Создана пустая схема — настройте сети и добавьте узлы');
}

function onAddIpInput() {
  const ip = document.getElementById('add-ip')?.value.trim() || '';
  const m = ip.match(/^(\d+\.\d+\.\d+)\.\d+$/);
  const subEl = document.getElementById('add-subnet');
  if (m && subEl && subEl.dataset.autoSync !== '0') {
    subEl.value = `${m[1]}.0/24`;
  }
}

function openAddNodeModal(prefillSw = '', prefillPort = '') {
  if (!PROJECT) {
    PROJECT = { version: 2, meta: { title: 'Новая схема сети', subnet: '192.168.1.0/24', subnets: ['192.168.1.0/24'], domain: '', gateway: '—' }, networks: {}, switches: [], uplinks: [], vlans: { '1': 'VLAN 1' }, switchPorts: {}, manualLinks: [], nodes: [], extraCreds: [] };
  }
  refreshDatalists();
  const swSel = document.getElementById('add-sw');
  const sws = visibleNodes().filter(x => x.category === 'switch');
  swSel.innerHTML = '<option value="">— Без коммутатора —</option>' + sws.map(s => `<option value="${esc(s.id)}">${esc(s.title)} (${esc(s.ip)})</option>`).join('');
  if (prefillSw) swSel.value = prefillSw;

  const parSel = document.getElementById('add-parent');
  const pars = visibleNodes().filter(x => x.category !== 'pc');
  parSel.innerHTML = '<option value="">— Нет —</option>' + pars.map(p => `<option value="${esc(p.id)}">${esc(p.title)} (${esc(p.ip)})</option>`).join('');

  ['add-ip', 'add-title', 'add-subtitle', 'add-mac', 'add-vendor', 'add-os', 'add-ports', 'add-cred-label', 'add-cred-user', 'add-cred-pass', 'add-details'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.value = '';
  });
  const subEl = document.getElementById('add-subnet');
  subEl.dataset.autoSync = '1';
  const defSub = getAllSubnets()[0] || PROJECT.meta?.subnet || '192.168.1.0/24';
  subEl.value = defSub.split('+')[0].trim();
  subEl.oninput = () => { subEl.dataset.autoSync = '0'; };

  document.getElementById('add-port').value = prefillPort || '';
  document.getElementById('add-vlan').value = '1';
  document.getElementById('add-linktype').value = (prefillPort && /^p2[5-8]/i.test(prefillPort)) ? '10g' : '1g';
  document.getElementById('add-parenttype').value = '';
  document.getElementById('modal-add-node').classList.remove('hidden');
}

async function confirmAddNode() {
  const ip = document.getElementById('add-ip').value.trim();
  const title = document.getElementById('add-title').value.trim();
  if (!ip || !title) { showToast('Укажите IP-адрес и имя узла'); return; }
  pushUndoSnapshot();

  const cat = document.getElementById('add-category').value;
  const sw = cat === 'switch' ? '' : document.getElementById('add-sw').value;
  const port = document.getElementById('add-port').value.trim();
  const linkType = document.getElementById('add-linktype').value || '1g';
  const vlan = parseInt(document.getElementById('add-vlan').value, 10) || 1;
  const parentId = document.getElementById('add-parent').value;
  let parentLinkType = document.getElementById('add-parenttype').value;
  if (parentId && !parentLinkType) parentLinkType = cat === 'vm' ? 'vm' : 'ilo_dedicated';
  const subnet = document.getElementById('add-subnet').value.trim() || inferSubnetJs({ ip });

  const portsRaw = document.getElementById('add-ports').value.trim();
  const ports = portsRaw ? portsRaw.split(/[,;]+/).map(s => s.trim()).filter(Boolean) : ['Вручную'];
  const creds = [];
  const cu = document.getElementById('add-cred-user').value.trim();
  const cp = document.getElementById('add-cred-pass').value;
  if (cu || cp) creds.push({ label: document.getElementById('add-cred-label').value.trim() || 'Доступ', user: cu, pass: cp });

  const swObj = sw ? PROJECT.nodes.find(x => x.id === sw) : null;
  const id = (cat === 'switch' ? 'sw_' : 'h_') + ip.replace(/[^a-zA-Z0-9]/g, '_') + '_' + Date.now().toString(36).slice(-3);

  PROJECT.nodes.push({
    id, ip, subnet, title,
    subtitle: document.getElementById('add-subtitle').value.trim() || (cat === 'switch' ? 'Коммутатор' : 'Добавлен вручную'),
    category: cat, isVm: cat === 'vm',
    mac: document.getElementById('add-mac').value.trim() || '—',
    vendor: document.getElementById('add-vendor').value.trim() || 'Вручную',
    os: document.getElementById('add-os').value.trim() || '—',
    ports,
    details: document.getElementById('add-details').value.trim() || 'Узел добавлен вручную.',
    sw, portLabel: port, rawPort: port.split(/[\s·]+/)[0] || '',
    linkType,
    switchPort: sw ? `${swObj ? swObj.title : sw} · ${port || 'порт'}` : (cat === 'switch' ? 'Ядро сегмента' : 'L3 / Добавлен вручную'),
    parentId, parentLinkType: parentId ? parentLinkType : '',
    vlan, creds, hidden: false
  });
  await normalizeProjectInPlace();
  closeModal('modal-add-node');
  selectedId = id;
  await refreshLayoutAndRender(true);
  showToast(`Добавлен узел ${title} (${ip})`);
}

// ======================== FULL NETWORKS / UPLINKS / VLANS / META EDITOR ========================

let activeNetEditorTab = 'networks';

function openNetworkEditorModal(tab = 'networks') {
  if (!PROJECT) {
    createNewEmptyProject();
    return;
  }
  pendingNetDeleteCidr = null;
  setNetEditorTab(tab);
  renderNetworkEditor();
  document.getElementById('modal-network-editor').classList.remove('hidden');
}

function setNetEditorTab(tab) {
  activeNetEditorTab = tab;
  ['networks', 'uplinks', 'vlans', 'meta'].forEach(t => {
    document.getElementById('nettab-' + t)?.classList.toggle('active', t === tab);
    document.getElementById('netpane-' + t)?.classList.toggle('hidden', t !== tab);
  });
  renderNetworkEditor();
}

function renderNetworkEditor() {
  if (!PROJECT) return;
  renderNetworksList();
  renderUplinksEditor();
  renderVlansEditor();
  const m = PROJECT.meta || {};
  document.getElementById('meta-title').value = m.title || '';
  document.getElementById('meta-subnet').value = m.subnet || '';
  document.getElementById('meta-domain').value = m.domain || '';
  document.getElementById('meta-gateway').value = m.gateway || '';
  document.getElementById('meta-notes').value = m.notes || '';
}

function renderNetworksList() {
  const cont = document.getElementById('net-list-container');
  const subs = getAllSubnets();
  if (!subs.length) {
    cont.innerHTML = '<div style="color:var(--muted-foreground);font-size:12px;">Сетей пока нет. Добавьте первую подсеть ниже.</div>';
    return;
  }
  const allNodes = PROJECT.nodes || [];
  cont.innerHTML = subs.map(sn => {
    const info = (PROJECT.networks || {})[sn] || {};
    const sc = subnetColor(sn);
    const nCnt = allNodes.filter(n => !n.hidden && inferSubnetJs(n) === sn).length;
    const swCnt = allNodes.filter(n => !n.hidden && n.category === 'switch' && inferSubnetJs(n) === sn).length;
    const otherSubs = subs.filter(x => x !== sn);

    const delConfirm = pendingNetDeleteCidr === sn ? `
      <div style="margin-top:8px;padding-top:8px;border-top:1px solid var(--border);display:flex;flex-wrap:wrap;align-items:center;gap:6px;">
        <span style="color:var(--danger);font-weight:600;font-size:11px;">Удалить сеть ${esc(sn)} (${nCnt} узлов):</span>
        <button class="btn btn-sm btn-danger" onclick="confirmDeleteNetwork('${esc(sn)}','delete_nodes')">Удалить вместе с узлами</button>
        ${otherSubs.length ? `
          <select id="net-move-target" class="form-select" style="width:auto;padding:3px 6px;font-size:11px;">
            ${otherSubs.map(o => `<option value="${esc(o)}">${esc(getNetworkDisplayName(o))}</option>`).join('')}
          </select>
          <button class="btn btn-sm" onclick="confirmDeleteNetwork('${esc(sn)}','move_nodes')">⇄ Перенести узлы в выбранную</button>
        ` : ''}
        <button class="btn btn-sm" onclick="cancelDeleteNetwork()">Отмена</button>
      </div>
    ` : '';

    return `
      <div class="info-box" style="border-left:4px solid ${sc};">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
          <div>
            <span class="mono" style="font-weight:700;color:${sc};font-size:13px;">${esc(sn)}</span>
            ${info.name ? `<b style="margin-left:8px;">${esc(info.name)}</b>` : ''}
            <div style="color:var(--muted-foreground);font-size:11px;margin-top:2px;">
              Узлов: <b>${nCnt}</b> · Коммутаторов: <b>${swCnt}</b>
              ${info.gateway ? ` · Шлюз: <span class="mono">${esc(info.gateway)}</span>` : ''}
              ${info.domain ? ` · Домен: <span class="mono">${esc(info.domain)}</span>` : ''}
              ${info.vlan ? ` · VLAN ${esc(info.vlan)}` : ''}
            </div>
          </div>
          <div style="display:flex;gap:6px;">
            <button class="btn btn-sm" onclick="editNetworkRow('${esc(sn)}')">✎ Изменить</button>
            <button class="btn btn-sm btn-danger" onclick="askDeleteNetwork('${esc(sn)}')">🗑 Удалить</button>
          </div>
        </div>
        ${delConfirm}
      </div>
    `;
  }).join('');
}

function editNetworkRow(cidr) {
  const info = (PROJECT.networks || {})[cidr] || {};
  document.getElementById('net-edit-old-cidr').value = cidr;
  document.getElementById('net-cidr').value = cidr;
  document.getElementById('net-name').value = info.name || '';
  document.getElementById('net-gateway').value = info.gateway || '';
  document.getElementById('net-domain').value = info.domain || '';
  document.getElementById('net-vlan').value = info.vlan || 1;
  document.getElementById('net-form-title').textContent = `✎ Редактирование сети ${cidr}`;
  document.getElementById('net-save-btn').textContent = '✓ Сохранить сеть';
  document.getElementById('net-cancel-edit-btn').classList.remove('hidden');
  document.getElementById('net-rebase-row').classList.remove('hidden');
  document.getElementById('net-create-sw-row').classList.add('hidden');
  document.getElementById('net-create-sw').checked = false;
}

function resetNetworkForm() {
  document.getElementById('net-edit-old-cidr').value = '';
  document.getElementById('net-cidr').value = '';
  document.getElementById('net-name').value = '';
  document.getElementById('net-gateway').value = '';
  document.getElementById('net-domain').value = '';
  document.getElementById('net-vlan').value = '1';
  document.getElementById('net-form-title').textContent = '+ Добавить новую сеть (подсеть)';
  document.getElementById('net-save-btn').textContent = '+ Добавить сеть';
  document.getElementById('net-cancel-edit-btn').classList.add('hidden');
  document.getElementById('net-rebase-row').classList.add('hidden');
  document.getElementById('net-create-sw-row').classList.remove('hidden');
}

async function saveNetworkForm() {
  if (!PROJECT || !api()) return;
  const oldCidr = document.getElementById('net-edit-old-cidr').value.trim();
  const newCidr = document.getElementById('net-cidr').value.trim();
  if (!newCidr) { showToast('Введите подсеть CIDR (например 192.168.10.0/24)'); return; }

  pushUndoSnapshot();
  const res = await api().upsert_network(PROJECT, {
    oldCidr,
    newCidr,
    name: document.getElementById('net-name').value.trim(),
    gateway: document.getElementById('net-gateway').value.trim(),
    domain: document.getElementById('net-domain').value.trim(),
    vlan: parseInt(document.getElementById('net-vlan').value, 10) || 1,
    rebaseIps: document.getElementById('net-rebase-ips').checked,
    createSwitch: !oldCidr && document.getElementById('net-create-sw').checked,
  });
  if (res.error) { showToast(`Ошибка: ${res.error}`); return; }
  PROJECT = res.project;
  resetNetworkForm();
  renderNetworkEditor();
  await refreshLayoutAndRender(true);
  const extra = res.rebasedIps ? ` (пересчитано IP: ${res.rebasedIps})` : (res.createdSwitchId ? ' + создан коммутатор' : '');
  showToast(oldCidr ? `Сеть ${res.cidr} обновлена${extra}` : `Добавлена сеть ${res.cidr}${extra}`);
}

function askDeleteNetwork(cidr) {
  pendingNetDeleteCidr = cidr;
  renderNetworksList();
}

function cancelDeleteNetwork() {
  pendingNetDeleteCidr = null;
  renderNetworksList();
}

async function confirmDeleteNetwork(cidr, mode) {
  if (!PROJECT || !api()) return;
  const targetCidr = mode === 'move_nodes' ? (document.getElementById('net-move-target')?.value || '') : '';
  pushUndoSnapshot();
  const res = await api().delete_network(PROJECT, cidr, mode, targetCidr);
  if (res.error) { showToast(`Ошибка: ${res.error}`); return; }
  PROJECT = res.project;
  pendingNetDeleteCidr = null;
  selectedTableIds.clear();
  renderNetworkEditor();
  await refreshLayoutAndRender(false);
  showToast(mode === 'move_nodes' ? `Узлы (${res.affected}) перенесены в ${targetCidr}` : `Сеть ${cidr} удалена (узлов: ${res.affected})`);
}

// --- Uplinks Tab ---
function renderUplinksEditor() {
  const sws = visibleNodes().filter(n => n.category === 'switch');
  const opts = sws.map(s => `<option value="${esc(s.id)}">${esc(s.title)} (${esc(s.ip)})</option>`).join('');
  const fromSel = document.getElementById('up-from-sw');
  const toSel = document.getElementById('up-to-sw');
  if (fromSel && toSel) {
    const prevA = fromSel.value, prevB = toSel.value;
    fromSel.innerHTML = opts || '<option value="">Нет коммутаторов</option>';
    toSel.innerHTML = opts || '<option value="">Нет коммутаторов</option>';
    if (prevA && sws.some(s => s.id === prevA)) fromSel.value = prevA;
    if (prevB && sws.some(s => s.id === prevB)) toSel.value = prevB;
    else if (sws.length >= 2) toSel.value = sws[1].id;
  }

  const cont = document.getElementById('uplinks-list-container');
  const ups = PROJECT.uplinks || [];
  if (!ups.length) {
    cont.innerHTML = '<div style="color:var(--muted-foreground);font-size:12px;">Аплинков между коммутаторами пока нет.</div>';
    return;
  }
  cont.innerHTML = ups.map((u, idx) => {
    const a = PROJECT.nodes.find(x => x.id === u.fromSw);
    const b = PROJECT.nodes.find(x => x.id === u.toSw);
    const spd = u.speedMbps >= 10000 ? '10G SFP+' : (u.speedMbps >= 1000 ? '1G' : '100M');
    return `<div class="cred-row">
      <div>
        <b>${esc(a?.title || u.fromSw)}</b> <span class="badge-pill mono">${esc(u.fromPort)}</span>
        ↔
        <b>${esc(b?.title || u.toSw)}</b> <span class="badge-pill mono">${esc(u.toPort)}</span>
        <span class="badge-pill" style="color:var(--primary);margin-left:4px;">${spd} · ${esc(u.via || 'manual')}</span>
      </div>
      <div style="display:flex;gap:4px;">
        <button class="btn btn-sm" onclick="editUplinkRow(${idx})">✎</button>
        <button class="btn btn-sm btn-danger" onclick="deleteUplinkRow(${idx})">🗑</button>
      </div>
    </div>`;
  }).join('');
}

function editUplinkRow(idx) {
  const u = (PROJECT.uplinks || [])[idx];
  if (!u) return;
  document.getElementById('up-edit-idx').value = String(idx);
  document.getElementById('up-from-sw').value = u.fromSw;
  document.getElementById('up-from-port').value = u.fromPort || 'p1';
  document.getElementById('up-to-sw').value = u.toSw;
  document.getElementById('up-to-port').value = u.toPort || 'p1';
  document.getElementById('up-speed').value = String(u.speedMbps || 1000);
  document.getElementById('up-via').value = u.via || 'manual';
  document.getElementById('up-form-title').textContent = '✎ Редактирование аплинка';
  document.getElementById('up-save-btn').textContent = '✓ Сохранить аплинк';
  document.getElementById('up-cancel-edit-btn').classList.remove('hidden');
}

function resetUplinkForm() {
  document.getElementById('up-edit-idx').value = '-1';
  document.getElementById('up-from-port').value = '';
  document.getElementById('up-to-port').value = '';
  document.getElementById('up-speed').value = '1000';
  document.getElementById('up-via').value = 'manual';
  document.getElementById('up-form-title').textContent = '+ Добавить аплинк между коммутаторами';
  document.getElementById('up-save-btn').textContent = '+ Добавить аплинк';
  document.getElementById('up-cancel-edit-btn').classList.add('hidden');
}

async function saveUplinkForm() {
  const fromSw = document.getElementById('up-from-sw').value;
  const toSw = document.getElementById('up-to-sw').value;
  if (!fromSw || !toSw || fromSw === toSw) { showToast('Выберите два разных коммутатора'); return; }
  const entry = {
    fromSw,
    toSw,
    fromPort: document.getElementById('up-from-port').value.trim() || 'p1',
    toPort: document.getElementById('up-to-port').value.trim() || 'p1',
    speedMbps: parseInt(document.getElementById('up-speed').value, 10) || 1000,
    via: document.getElementById('up-via').value || 'manual',
  };
  pushUndoSnapshot();
  PROJECT.uplinks = PROJECT.uplinks || [];
  const idx = parseInt(document.getElementById('up-edit-idx').value, 10);
  if (idx >= 0 && idx < PROJECT.uplinks.length) PROJECT.uplinks[idx] = entry;
  else PROJECT.uplinks.push(entry);

  await normalizeProjectInPlace();
  resetUplinkForm();
  renderUplinksEditor();
  await refreshLayoutAndRender(true);
  showToast(idx >= 0 ? 'Аплинк обновлён' : 'Аплинк добавлен');
}

async function deleteUplinkRow(idx) {
  pushUndoSnapshot();
  PROJECT.uplinks.splice(idx, 1);
  await normalizeProjectInPlace();
  resetUplinkForm();
  renderUplinksEditor();
  await refreshLayoutAndRender(true);
  showToast('Аплинк удалён');
}

// --- VLANs Tab ---
function renderVlansEditor() {
  const cont = document.getElementById('vlans-list-container');
  const entries = Object.entries(PROJECT.vlans || { '1': 'VLAN 1' }).sort((a, b) => Number(a[0]) - Number(b[0]));
  const vis = visibleNodes();
  cont.innerHTML = entries.map(([vid, vname]) => {
    const cnt = vis.filter(n => String(n.vlan || 1) === String(vid)).length;
    return `<div class="cred-row">
      <div><span class="badge-pill mono" style="color:var(--primary);">VLAN ${esc(vid)}</span> <b style="margin-left:6px;">${esc(vname)}</b> <span style="color:var(--muted-foreground);font-size:11px;margin-left:6px;">(${cnt} узлов)</span></div>
      <div style="display:flex;gap:4px;">
        <button class="btn btn-sm" onclick="editVlanRow('${esc(vid)}')">✎</button>
        ${vid !== '1' ? `<button class="btn btn-sm btn-danger" onclick="deleteVlanRow('${esc(vid)}')">🗑</button>` : ''}
      </div>
    </div>`;
  }).join('');
}

function editVlanRow(vid) {
  document.getElementById('vlan-id-input').value = vid;
  document.getElementById('vlan-name-input').value = (PROJECT.vlans || {})[vid] || '';
}

async function saveVlanForm() {
  const vid = String(parseInt(document.getElementById('vlan-id-input').value, 10) || '');
  if (!vid || Number(vid) < 1 || Number(vid) > 4094) { showToast('Укажите корректный VLAN ID (1–4094)'); return; }
  const vname = document.getElementById('vlan-name-input').value.trim() || `VLAN ${vid}`;
  pushUndoSnapshot();
  PROJECT.vlans = PROJECT.vlans || {};
  PROJECT.vlans[vid] = vname;
  document.getElementById('vlan-id-input').value = '';
  document.getElementById('vlan-name-input').value = '';
  renderVlansEditor();
  await refreshLayoutAndRender(true);
  showToast(`VLAN ${vid} (${vname}) сохранён`);
}

async function deleteVlanRow(vid) {
  if (vid === '1') return;
  pushUndoSnapshot();
  delete PROJECT.vlans[vid];
  PROJECT.nodes.forEach(n => { if (String(n.vlan) === String(vid)) n.vlan = 1; });
  renderVlansEditor();
  await refreshLayoutAndRender(true);
  showToast(`VLAN ${vid} удалён (узлы переведены в VLAN 1)`);
}

async function saveProjectMeta() {
  if (!PROJECT) return;
  pushUndoSnapshot();
  PROJECT.meta.title = document.getElementById('meta-title').value.trim() || 'Схема сети';
  PROJECT.meta.subnet = document.getElementById('meta-subnet').value.trim();
  PROJECT.meta.domain = document.getElementById('meta-domain').value.trim();
  PROJECT.meta.gateway = document.getElementById('meta-gateway').value.trim();
  PROJECT.meta.notes = document.getElementById('meta-notes').value.trim();
  closeModal('modal-network-editor');
  await refreshLayoutAndRender(true);
  showToast('Параметры проекта сохранены');
}

// ======================== TABLE MULTI-SELECT & BULK EDIT ========================

function updateBulkBar() {
  const bar = document.getElementById('bulk-action-bar');
  const cnt = document.getElementById('bulk-selected-count');
  if (!bar || !cnt) return;
  const size = selectedTableIds.size;
  bar.classList.toggle('hidden', size === 0);
  cnt.textContent = `Выбрано узлов: ${size}`;
}

function toggleTableRowSelect(id, checked, e) {
  if (e) e.stopPropagation();
  if (checked) selectedTableIds.add(id);
  else selectedTableIds.delete(id);
  updateBulkBar();
}

function toggleSelectAllTable(checked) {
  const q = document.getElementById('search-input')?.value.trim().toLowerCase() || '';
  const rows = visibleNodes().filter(n => matches(n, q));
  rows.forEach(n => {
    if (checked) selectedTableIds.add(n.id);
    else selectedTableIds.delete(n.id);
  });
  renderTable(q);
}

function clearTableSelection() {
  selectedTableIds.clear();
  const selAll = document.getElementById('table-select-all');
  if (selAll) selAll.checked = false;
  updateBulkBar();
  renderTable(document.getElementById('search-input')?.value.trim().toLowerCase() || '');
}

function openBulkEditModal() {
  if (!selectedTableIds.size || !PROJECT) return;
  refreshDatalists();
  document.getElementById('bulk-modal-title').textContent = `✎ Массовое редактирование (${selectedTableIds.size} узлов)`;
  const swSel = document.getElementById('bulk-sw');
  const sws = visibleNodes().filter(x => x.category === 'switch');
  swSel.innerHTML = '<option value="__keep__">— Не менять —</option><option value="">— Отвязать от коммутатора —</option>' +
    sws.map(s => `<option value="${esc(s.id)}">${esc(s.title)} (${esc(s.ip)})</option>`).join('');
  ['bulk-subnet', 'bulk-vlan', 'bulk-cred-label', 'bulk-cred-user', 'bulk-cred-pass'].forEach(id => { document.getElementById(id).value = ''; });
  document.getElementById('bulk-category').value = '';
  document.getElementById('bulk-linktype').value = '';
  document.getElementById('bulk-rebase-ips').checked = false;
  document.getElementById('modal-bulk-edit').classList.remove('hidden');
}

async function applyBulkEdit() {
  if (!selectedTableIds.size || !PROJECT || !api()) return;
  const swVal = document.getElementById('bulk-sw').value;
  const patch = {
    subnet: document.getElementById('bulk-subnet').value.trim(),
    rebaseIps: document.getElementById('bulk-rebase-ips').checked,
    category: document.getElementById('bulk-category').value,
    vlan: document.getElementById('bulk-vlan').value.trim(),
    linkType: document.getElementById('bulk-linktype').value,
    sw: swVal === '__keep__' ? null : swVal,
  };
  const cu = document.getElementById('bulk-cred-user').value.trim();
  const cp = document.getElementById('bulk-cred-pass').value;
  if (cu || cp) {
    patch.addCred = { label: document.getElementById('bulk-cred-label').value.trim() || 'Доступ', user: cu, pass: cp };
  }
  pushUndoSnapshot();
  const res = await api().bulk_update_nodes(PROJECT, Array.from(selectedTableIds), patch);
  if (res.error) { showToast(`Ошибка: ${res.error}`); return; }
  PROJECT = res.project;
  closeModal('modal-bulk-edit');
  selectedTableIds.clear();
  updateBulkBar();
  await refreshLayoutAndRender(true);
  showToast(`Обновлено узлов: ${res.updated}`);
}

async function bulkHideSelected() {
  if (!selectedTableIds.size || !PROJECT) return;
  pushUndoSnapshot();
  let cnt = 0;
  PROJECT.nodes.forEach(n => { if (selectedTableIds.has(n.id)) { n.hidden = true; cnt++; } });
  selectedTableIds.clear();
  updateBulkBar();
  await refreshLayoutAndRender(false);
  showToast(`Скрыто узлов: ${cnt}`);
}

async function bulkDeleteSelected() {
  if (!selectedTableIds.size || !PROJECT || !api()) return;
  pushUndoSnapshot();
  const res = await api().delete_nodes(PROJECT, Array.from(selectedTableIds));
  if (res.error) { showToast(`Ошибка: ${res.error}`); return; }
  PROJECT = res.project;
  selectedTableIds.clear();
  updateBulkBar();
  await refreshLayoutAndRender(false);
  showToast(`Удалено узлов навсегда: ${res.removed}`);
}

// ======================== FILTERS / TABLE / CREDS ========================

function matches(n, q) {
  if (activeCat !== 'all') {
    if (activeCat === 'vm') { if (!n.isVm && n.category !== 'vm') return false; }
    else if (n.category !== activeCat) return false;
  }
  const vlanVal = document.getElementById('vlan-filter')?.value || 'all';
  if (vlanVal !== 'all' && String(n.vlan || 1) !== vlanVal) return false;
  const subVal = document.getElementById('subnet-filter')?.value || 'all';
  if (subVal !== 'all' && inferSubnetJs(n) !== subVal) return false;

  if (DIFF_DATA && document.getElementById('diff-only-toggle')?.checked) {
    if (!DIFF_DATA.byNodeId?.[n.id]) return false;
  }

  if (!q) return true;
  const cs = (n.creds || []).map(c => `${c.label} ${c.user} ${c.pass}`).join(' ');
  return [inferSubnetJs(n), getNetworkDisplayName(inferSubnetJs(n)), n.ip, n.title, n.subtitle, n.mac, n.vendor, n.os, n.switchPort, `vlan ${n.vlan || 1}`, (n.ports || []).join(' '), cs, n.details]
    .join(' ').toLowerCase().includes(q);
}

function applyFilters() {
  const q = document.getElementById('search-input').value.trim().toLowerCase();
  const vis = visibleNodes();
  document.querySelectorAll('.node-group').forEach(g => {
    const n = vis.find(x => x.id === g.dataset.id);
    g.classList.toggle('node-dim', n ? !matches(n, q) : false);
  });
  renderTable(q);
  renderCreds(q);
}

function renderTable(q = '') {
  const tb = document.getElementById('inventory-tbody');
  const rows = visibleNodes().filter(n => matches(n, q)).sort((a, b) => {
    const pa = a.ip.split('.').map(Number), pb = b.ip.split('.').map(Number);
    for (let i = 0; i < 4; i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
    return 0;
  });
  const groupSub = document.getElementById('group-by-subnet')?.checked && getAllSubnets().length > 1;
  let html = '';
  let lastSub = null;

  rows.forEach(n => {
    const sn = inferSubnetJs(n);
    const sc = subnetColor(sn);
    if (groupSub && sn !== lastSub) {
      const cnt = rows.filter(r => inferSubnetJs(r) === sn).length;
      html += `
        <tr>
          <td colspan="10" style="background:var(--background);font-weight:700;padding:8px 12px;border-left:4px solid ${sc};">
            Сеть <span class="mono" style="color:${sc};">${esc(getNetworkDisplayName(sn))}</span>
            <span style="color:var(--muted-foreground);font-weight:500;margin-left:6px;">(${cnt} узлов)</span>
            <button class="btn btn-sm" style="margin-left:10px;" onclick="openNetworkEditorModal('networks');editNetworkRow('${esc(sn)}')">✎ Изм. сеть</button>
          </td>
        </tr>
      `;
      lastSub = sn;
    }
    const c = (CATS[n.category] || CATS.pc).color;
    const live = LIVE_STATUS[n.ip];
    const dotCol = live ? (live.online ? '#22c55e' : '#ef4444') : c;
    const vmTag = n.isVm ? `<span style="margin-left:5px;padding:1px 5px;border-radius:4px;font-size:10px;font-weight:700;background:var(--chart-3);color:var(--background);">VM</span>` : '';
    const cr = (n.creds && n.creds.length)
      ? n.creds.map(x => `<div class="mono" style="white-space:nowrap;"><b>${esc(x.user)}</b> / ${fmtPass(x.pass)}</div>`).join('')
      : '<span style="color:var(--muted-foreground);">—</span>';
    const isChecked = selectedTableIds.has(n.id);
    html += `
      <tr style="cursor:pointer;" onclick="setTab('diagram');selectNode('${esc(n.id)}')">
        <td style="text-align:center;" onclick="event.stopPropagation()"><input type="checkbox" ${isChecked ? 'checked' : ''} onchange="toggleTableRowSelect('${esc(n.id)}', this.checked, event)" /></td>
        <td style="white-space:nowrap;"><span class="badge-pill mono" style="border-color:${sc};color:${sc};">${esc(sn)}</span></td>
        <td class="mono" style="font-weight:600;white-space:nowrap;"><span style="display:inline-block;width:8px;height:8px;border-radius:9999px;margin-right:6px;background:${dotCol};"></span>${esc(n.ip)}${vmTag}</td>
        <td><div style="font-weight:500;">${esc(n.title)}</div><div style="color:var(--muted-foreground);">${esc(n.subtitle)}</div></td>
        <td>${cr}</td>
        <td><div>${esc(n.os)}</div><div style="color:var(--muted-foreground);">${esc(n.vendor)}</div></td>
        <td style="white-space:nowrap;">${esc(n.switchPort)}${n.vlan ? ` <span class="badge-pill mono">V${esc(n.vlan)}</span>` : ''}</td>
        <td class="mono" style="white-space:nowrap;">${esc(n.mac)}</td>
        <td><div style="display:flex;flex-wrap:wrap;gap:4px;">${(n.ports || []).map(p => `<span class="port-chip">${esc(p)}</span>`).join('')}</div></td>
        <td style="white-space:nowrap;">
          <button class="btn btn-sm" title="Редактировать" onclick="event.stopPropagation();setTab('diagram');selectNode('${esc(n.id)}');toggleEditMode()">✎</button>
          <button class="btn btn-sm" title="Дублировать" onclick="duplicateNodeById('${esc(n.id)}', event)">❐</button>
          <button class="btn btn-sm" title="Скрыть" onclick="hideNodeById('${esc(n.id)}', event)">👁</button>
          <button class="btn btn-sm btn-danger" title="Удалить навсегда" onclick="deleteNodeById('${esc(n.id)}', event)">🗑</button>
        </td>
      </tr>
    `;
  });
  tb.innerHTML = html;
  const selAll = document.getElementById('table-select-all');
  if (selAll) selAll.checked = rows.length > 0 && rows.every(r => selectedTableIds.has(r.id));
  updateBulkBar();
}

function renderCreds(q = '') {
  const grid = document.getElementById('creds-grid');
  const groups = {};
  visibleNodes().forEach(n => {
    if (!n.creds || !n.creds.length) return;
    const gTitle = (CATS[n.category] || CATS.pc).label;
    n.creds.forEach(c => {
      if (q && !`${gTitle} ${n.title} ${n.ip} ${c.label} ${c.user} ${c.pass}`.toLowerCase().includes(q)) return;
      (groups[gTitle] ||= []).push({ id: n.id, name: n.title, ip: n.ip, label: c.label, user: c.user, pass: c.pass });
    });
  });

  const html = Object.entries(groups).map(([title, items]) => `
    <div class="cred-card">
      <h3>${esc(title)} (${items.length})</h3>
      <div style="display:flex;flex-direction:column;gap:8px;">
        ${items.map(it => `
          <div class="cred-row">
            <div class="cred-pair" style="cursor:pointer;" onclick="setTab('diagram');selectNode('${esc(it.id)}')">
              <span style="font-weight:600;font-size:12px;">${esc(it.name)} <span class="mono" style="color:var(--primary);margin-left:4px;">${esc(it.ip)}</span></span>
              <span class="cred-val"><b>${esc(it.user)}</b> / ${fmtPass(it.pass)}</span>
              <span class="cred-label">${esc(it.label)}</span>
            </div>
            <button class="btn btn-sm" onclick="copyText(${JSON.stringify(it.pass).replace(/"/g, '&quot;')}, this)">Копир.</button>
          </div>
        `).join('')}
      </div>
    </div>
  `).join('');

  grid.innerHTML = html || '<div style="padding:18px;color:var(--muted-foreground);">Доступы ещё не добавлены.</div>';
}

function setTab(t) {
  activeTab = t;
  if (!PROJECT) return;
  ['diagram', 'ports', 'table', 'creds'].forEach(k => {
    document.getElementById('view-' + k).classList.toggle('hidden', k !== t);
    document.getElementById('tab-' + k).classList.toggle('active', k === t);
  });
  document.getElementById('zoom-controls').classList.toggle('hidden', t !== 'diagram');
}

function updateZoom() {
  if (!LAYOUT) return;
  const svg = document.getElementById('topo-svg');
  svg.setAttribute('width', String(Math.round(LAYOUT.width * zoom)));
  svg.setAttribute('height', String(Math.round(LAYOUT.height * zoom)));
  document.getElementById('zoom-label').textContent = `${Math.round(zoom * 100)}%`;
}

function zoomBy(d) { zoom = Math.max(0.35, Math.min(1.8, +(zoom + d).toFixed(2))); updateZoom(); }
function resetZoom() {
  if (!LAYOUT) return;
  const vp = document.getElementById('svg-viewport');
  const avail = vp ? Math.max(520, vp.clientWidth - 24) : 1100;
  zoom = +Math.min(1, Math.max(0.42, avail / LAYOUT.width)).toFixed(2);
  updateZoom();
}
window.addEventListener('resize', resetZoom);

// ======================== SCANNING ========================

let detectedIfaces = [];

async function openScanModal() {
  document.getElementById('modal-scan').classList.remove('hidden');
  document.getElementById('scan-progress-box').classList.add('hidden');
  const mergeRow = document.getElementById('scan-merge-row');
  if (mergeRow) mergeRow.classList.toggle('hidden', !PROJECT || !(PROJECT.nodes && PROJECT.nodes.length));
  document.getElementById('scan-merge-mode').checked = false;
  const sel = document.getElementById('scan-iface');
  sel.innerHTML = '<option>Определение адаптеров...</option>';
  if (api()) {
    detectedIfaces = await api().list_interfaces();
    sel.innerHTML = detectedIfaces.length
      ? detectedIfaces.map((it, idx) => `<option value="${idx}">${it.is_vpn ? '[VPN] ' : (it.is_virtual ? '[Virtual] ' : '')}${esc(it.name)} — ${esc(it.ip)} (${esc(it.cidr)})</option>`).join('')
      : '<option value="">Адаптеры не найдены — введите CIDR вручную</option>';
    if (detectedIfaces.length) onIfaceChange();
  }
}

function onIfaceChange() {
  const idx = parseInt(document.getElementById('scan-iface').value, 10);
  if (!isNaN(idx) && detectedIfaces[idx]) document.getElementById('scan-cidr').value = detectedIfaces[idx].cidr;
}

async function startScan() {
  if (scanRunning || !api()) return;
  const cidr = document.getElementById('scan-cidr').value.trim();
  if (!cidr) { showToast('Введите хотя бы одну подсеть CIDR'); return; }

  scanRunning = true;
  scanMergeWithCurrent = !!(PROJECT && document.getElementById('scan-merge-mode')?.checked);
  document.getElementById('scan-progress-box').classList.remove('hidden');
  document.getElementById('scan-start-btn').disabled = true;
  document.getElementById('scan-close-btn').classList.add('hidden');
  document.getElementById('scan-cancel-btn').classList.remove('hidden');
  document.getElementById('scan-progress-fill').style.width = '4%';
  document.getElementById('scan-pct-text').textContent = '4%';
  document.getElementById('scan-status-text').textContent = 'Запуск сканирования...';

  await api().start_scan({
    cidr,
    snmpCommunities: document.getElementById('scan-snmp-comm').value.trim() || 'public',
    excludeSelf: document.getElementById('scan-exclude-self').checked,
    enableSnmp: document.getElementById('scan-enable-snmp').checked,
    deepPorts: document.getElementById('scan-deep-ports').checked,
  });
}

async function cancelScan() { if (api()) await api().cancel_scan(); }

window.__onScanProgress = function(pct, msg) {
  document.getElementById('scan-progress-fill').style.width = `${pct}%`;
  document.getElementById('scan-pct-text').textContent = `${pct}%`;
  document.getElementById('scan-status-text').textContent = msg;
};

window.__onScanDone = async function(res) {
  scanRunning = false;
  document.getElementById('scan-start-btn').disabled = false;
  document.getElementById('scan-close-btn').classList.remove('hidden');
  document.getElementById('scan-cancel-btn').classList.add('hidden');
  if (res.error) { showToast(`Ошибка сканирования: ${res.error}`); document.getElementById('scan-status-text').textContent = `Ошибка: ${res.error}`; return; }
  if (res.cancelled) { showToast('Сканирование остановлено'); return; }

  if (scanMergeWithCurrent && PROJECT && api()) {
    pushUndoSnapshot();
    const merged = await api().merge_projects_data(PROJECT, res.project);
    if (merged.error) { showToast(`Ошибка объединения: ${merged.error}`); return; }
    PROJECT = merged.project;
    closeModal('modal-scan');
    await refreshLayoutAndRender(true);
    showToast(`Сети объединены! Добавлено ${merged.added} узлов (${merged.subnets.join(' + ')})`);
    return;
  }

  if (PROJECT && PROJECT.nodes) {
    const oldByIp = {};
    PROJECT.nodes.forEach(old => { oldByIp[old.ip] = old; });
    res.project.nodes.forEach(n => {
      const old = oldByIp[n.ip];
      if (old && old.creds && old.creds.length) n.creds = old.creds;
    });
  }
  PROJECT = res.project;
  LIVE_STATUS = {};
  DIFF_DATA = null;
  selectedTableIds.clear();
  resetUndoHistory();
  document.getElementById('diff-banner').classList.add('hidden');
  CURRENT_PROJECT_PATH = '';
  CURRENT_PROJECT_FORMAT = '';
  CLEAN_PROJECT_SNAPSHOT = null;
  setDirtyState(true);
  closeModal('modal-scan');
  await refreshLayoutAndRender(false);
  showToast(`Скан завершён: ${PROJECT.nodes.length} узлов за ${PROJECT.meta.scanSeconds} с`);
};

// ======================== CREDENTIALS IMPORT ========================

async function importCredsFile() {
  if (!api() || !PROJECT) { showToast('Сначала просканируйте сеть или откройте проект'); return; }
  const res = await api().import_credentials_file();
  if (res.cancelled) return;
  if (res.error) { showToast(`Ошибка: ${res.error}`); return; }
  await mergeParsedCreds(res.parsed, true);
}

function openPasteCredsModal() {
  if (!PROJECT) { showToast('Сначала просканируйте сеть или откройте проект'); return; }
  document.getElementById('paste-creds-text').value = '';
  document.getElementById('modal-paste-creds').classList.remove('hidden');
}

async function applyPastedCreds() {
  const txt = document.getElementById('paste-creds-text').value;
  if (!txt.trim() || !api()) return;
  const parsed = await api().parse_credentials_text(txt);
  closeModal('modal-paste-creds');
  await mergeParsedCreds(parsed, document.getElementById('paste-creds-apply-roles').checked);
}

async function mergeParsedCreds(parsed, applyRoles) {
  pushUndoSnapshot();
  let updatedNodes = 0;
  PROJECT.nodes.forEach(n => {
    const list = parsed.by_ip[n.ip];
    if (list && list.length) {
      n.creds = n.creds || [];
      list.forEach(nc => {
        if (!n.creds.some(e => e.user === nc.user && e.pass === nc.pass && e.label === nc.label)) n.creds.push(nc);
      });
      updatedNodes++;
    }
    if (applyRoles && parsed.roles_by_ip[n.ip]) {
      const r = parsed.roles_by_ip[n.ip];
      if (n.subtitle.includes('(') || n.subtitle === 'Неизвестно' || n.subtitle.startsWith('Рабочая станция')) n.subtitle = r;
    }
    if (parsed.notes_by_ip[n.ip]) {
      const note = parsed.notes_by_ip[n.ip];
      if (!n.details.includes(note)) n.details = `${n.details} ${note}`.trim();
    }
  });
  await refreshLayoutAndRender(true);
  showToast(`Доступы применены к ${updatedNodes} узлам (записей: ${parsed.matched_count})`);
}

// ======================== SAVE / OPEN / ENCRYPT / EXPORT ========================

async function mergeProjectFile() {
  if (!api()) return;
  if (!PROJECT) { await openProjectFile(); return; }
  const res = await api().merge_with_project_file(PROJECT);
  if (res.cancelled) return;
  if (res.needsPassword) {
    pwdModalMode = 'decrypt-merge';
    document.getElementById('pwd-modal-title').textContent = '🔒 Расшифровка второй сети для объединения';
    document.getElementById('pwd-modal-desc').textContent = `Файл ${res.path} защищён AES-256. Введите мастер-пароль:`;
    document.getElementById('master-pwd-input').value = '';
    document.getElementById('modal-password').classList.remove('hidden');
    return;
  }
  if (res.error) { showToast(`Ошибка объединения: ${res.error}`); return; }
  pushUndoSnapshot();
  PROJECT = res.project;
  await refreshLayoutAndRender(true);
  showToast(`Объединено! +${res.added} узлов · Сети: ${(res.subnets || []).join(' + ')}`);
}

async function importHtmlProject() {
  document.getElementById('open-menu')?.classList.add('hidden');
  if (!api()) return;
  const res = await api().import_html_file();
  if (res.cancelled) return;
  if (res.error) { showToast(`Ошибка импорта HTML: ${res.error}`); return; }
  PROJECT = res.project;
  LIVE_STATUS = {};
  DIFF_DATA = null;
  selectedTableIds.clear();
  resetUndoHistory();
  document.getElementById('diff-banner').classList.add('hidden');
  markProjectClean('', '');
  if (res.recent) renderRecentProjects(res.recent);
  await refreshLayoutAndRender(false);
  showToast(`HTML импортирован для редактирования (${PROJECT.nodes.length} узлов)`);
}

async function openProjectFile() {
  document.getElementById('open-menu')?.classList.add('hidden');
  if (!api()) return;
  const res = await api().open_project();
  if (res.cancelled) return;
  if (res.needsPassword) {
    pwdModalMode = 'decrypt-open';
    document.getElementById('pwd-modal-title').textContent = '🔒 Открыть зашифрованный проект (.netmap)';
    document.getElementById('pwd-modal-desc').textContent = `Файл ${res.path} защищён AES-256. Введите мастер-пароль:`;
    document.getElementById('master-pwd-input').value = '';
    document.getElementById('modal-password').classList.remove('hidden');
    return;
  }
  if (res.error) { showToast(`Ошибка: ${res.error}`); return; }
  PROJECT = res.project;
  LIVE_STATUS = {};
  DIFF_DATA = null;
  selectedTableIds.clear();
  resetUndoHistory();
  document.getElementById('diff-banner').classList.add('hidden');
  markProjectClean(res.importedHtml ? '' : (res.path || ''), res.importedHtml ? '' : 'json');
  if (res.recent) renderRecentProjects(res.recent);
  await refreshLayoutAndRender(false);
  showToast(res.importedHtml ? `HTML импортирован (${PROJECT.nodes.length} узлов)` : `Проект открыт (${PROJECT.nodes.length} узлов)`);
}

async function quickSaveProject() {
  document.getElementById('save-menu')?.classList.add('hidden');
  if (!api() || !PROJECT) { showToast('Нет данных для сохранения'); return false; }
  if (CURRENT_PROJECT_PATH && (CURRENT_PROJECT_FORMAT === 'json' || CURRENT_PROJECT_FORMAT === 'netmap')) {
    const res = await api().save_project_direct(PROJECT, CURRENT_PROJECT_PATH, false);
    if (res.needsPassword) {
      openEncryptSaveModal();
      return false;
    }
    if (res.error) { showToast(`Ошибка сохранения: ${res.error}`); return false; }
    markProjectClean(res.path, res.encrypted ? 'netmap' : 'json');
    renderAutosaveRecoveryBanner(null);
    if (res.recent) renderRecentProjects(res.recent);
    showToast(`Проект сохранён: ${res.path}`);
    return true;
  }
  return await saveProjectFile(false);
}

async function saveProjectFile(stripCreds = false) {
  document.getElementById('save-menu').classList.add('hidden');
  if (!api() || !PROJECT) { showToast('Нет данных для сохранения'); return false; }
  const res = await api().save_project(PROJECT, stripCreds);
  if (res.cancelled) return false;
  if (res.error) { showToast(`Ошибка: ${res.error}`); return false; }
  if (!stripCreds) {
    markProjectClean(res.path, 'json');
    renderAutosaveRecoveryBanner(null);
  }
  if (res.recent) renderRecentProjects(res.recent);
  showToast(`Проект сохранён: ${res.path}`);
  return true;
}

function openEncryptSaveModal() {
  document.getElementById('save-menu').classList.add('hidden');
  if (!PROJECT) { showToast('Нет данных для сохранения'); return; }
  pwdModalMode = 'encrypt';
  document.getElementById('pwd-modal-title').textContent = '🔒 Сохранить зашифрованный проект (.netmap)';
  document.getElementById('pwd-modal-desc').textContent = 'Файл будет зашифрован алгоритмом AES-256-GCM (PBKDF2-SHA256). Придумайте мастер-пароль:';
  document.getElementById('master-pwd-input').value = '';
  document.getElementById('modal-password').classList.remove('hidden');
}

async function confirmMasterPassword() {
  const pwd = document.getElementById('master-pwd-input').value;
  if (!pwd || !api()) { showToast('Введите мастер-пароль'); return; }
  closeModal('modal-password');

  if (pwdModalMode === 'encrypt') {
    const res = await api().save_project_encrypted(PROJECT, pwd);
    if (!res.cancelled) {
      if (res.error) {
        showToast(`Ошибка: ${res.error}`);
      } else {
        markProjectClean(res.path, 'netmap');
        renderAutosaveRecoveryBanner(null);
        if (res.recent) renderRecentProjects(res.recent);
        showToast(`Зашифрованный проект сохранён: ${res.path}`);
        if (closeAfterEncryptSave) {
          closeAfterEncryptSave = false;
          await api().confirm_close_window(true);
          return;
        }
      }
    }
    closeAfterEncryptSave = false;
  } else if (pwdModalMode === 'decrypt-open') {
    const res = await api().decrypt_pending_file(pwd, null, 'open');
    if (res.error) { showToast(`Ошибка: ${res.error}`); return; }
    PROJECT = res.project;
    LIVE_STATUS = {};
    DIFF_DATA = null;
    selectedTableIds.clear();
    resetUndoHistory();
    document.getElementById('diff-banner').classList.add('hidden');
    markProjectClean(res.path || '', 'netmap');
    if (res.recent) renderRecentProjects(res.recent);
    await refreshLayoutAndRender(false);
    showToast(`Зашифрованный проект открыт (${PROJECT.nodes.length} узлов)`);
  } else if (pwdModalMode === 'decrypt-diff') {
    const res = await api().decrypt_pending_file(pwd, PROJECT, 'diff');
    if (res.error) { showToast(`Ошибка: ${res.error}`); return; }
    applyDiffResult(res.diff);
  } else if (pwdModalMode === 'decrypt-merge') {
    const res = await api().decrypt_pending_file(pwd, PROJECT, 'merge');
    if (res.error) { showToast(`Ошибка: ${res.error}`); return; }
    pushUndoSnapshot();
    PROJECT = res.project;
    await refreshLayoutAndRender(true);
    showToast(`Объединено! +${res.added} узлов · Сети: ${(res.subnets || []).join(' + ')}`);
  } else if (pwdModalMode === 'decrypt-autosave') {
    const res = await api().restore_autosave(pwd);
    if (res.error) { showToast(`Ошибка расшифровки черновика: ${res.error}`); return; }
    await applyRestoredAutosave(res);
  }
}

async function doExport(fmt) {
  document.getElementById('export-menu').classList.add('hidden');
  if (!api() || !PROJECT) { showToast('Сначала просканируйте сеть или откройте проект'); return; }
  const stripCreds = document.getElementById('export-strip-creds').checked;

  if (fmt === 'png') {
    showToast('Генерация PNG (2×)...');
    const svgStr = await api().render_svg_string(PROJECT, currentTheme);
    const pngB64 = await svgToPngBase64(svgStr, LAYOUT.width, LAYOUT.height, 2);
    const res = await api().export_png_base64(pngB64, PROJECT.meta?.subnet || 'network');
    if (!res.cancelled) showToast(res.error ? `Ошибка: ${res.error}` : `PNG сохранён: ${res.path}`);
    return;
  }

  if (fmt === 'pdf') showToast('Генерация PDF-паспорта через Edge...');
  const res = await api().export_file(PROJECT, fmt, currentTheme, stripCreds);
  if (res.cancelled) return;
  if (res.error) { showToast(`Ошибка экспорта: ${res.error}`); return; }
  showToast(`Экспортировано: ${res.path}`);
}

function svgToPngBase64(svgText, width, height, scale = 2) {
  return new Promise((resolve, reject) => {
    const blob = new Blob([svgText], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement('canvas');
      canvas.width = Math.round(width * scale);
      canvas.height = Math.round(height * scale);
      const ctx = canvas.getContext('2d');
      ctx.scale(scale, scale);
      ctx.drawImage(img, 0, 0, width, height);
      URL.revokeObjectURL(url);
      resolve(canvas.toDataURL('image/png').split(',')[1]);
    };
    img.onerror = (e) => { URL.revokeObjectURL(url); reject(e); };
    img.src = url;
  });
}

// ======================== INIT ========================

window.addEventListener('pywebviewready', async () => {
  applyTheme('dark');
  try {
    const savedPref = localStorage.getItem('netmap_autosave_enabled');
    AUTOSAVE_ENABLED = savedPref === null ? true : savedPref === '1';
  } catch (_) {
    AUTOSAVE_ENABLED = true;
  }
  const asToggle = document.getElementById('autosave-enabled-toggle');
  if (asToggle) asToggle.checked = AUTOSAVE_ENABLED;

  clearInterval(autosaveIntervalTimer);
  autosaveIntervalTimer = setInterval(() => {
    if (AUTOSAVE_ENABLED && IS_DIRTY && PROJECT) runAutosaveNow();
  }, 30000);

  if (api()) {
    await loadRecentProjects();
    try {
      const draftInfo = await api().get_autosave_info();
      renderAutosaveRecoveryBanner(draftInfo);
    } catch (_) {}

    const initial = await api().get_initial_project();
    if (initial) {
      const initPath = await api().get_initial_project_path();
      PROJECT = initial;
      const isJson = initPath && initPath.toLowerCase().endsWith('.json');
      markProjectClean(isJson ? initPath : '', isJson ? 'json' : '');
      await loadRecentProjects();
      await refreshLayoutAndRender(false);
    }
  }
});
