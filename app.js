/* PocketVault — Device-Only Encrypted Password Manager
 * Zero sync, zero network requests, all data stored encrypted in localStorage.
 */
(function () {
  'use strict';

  const STORAGE_VAULT = 'pocketvault.encrypted.v1';
  const STORAGE_PREFS = 'pocketvault.prefs.v1';

  const CATEGORIES = ['All', 'Logins', 'Banking', 'Cards', 'Social', 'Wi-Fi', 'Notes'];
  const AVATAR_PALETTE = [
    '#1c5bbf', '#2c7a7b', '#2f6f44', '#b45309',
    '#9b2c2c', '#3c4a6d', '#0e7490', '#4d7c0f',
    '#854d0e', '#1e40af', '#6b4226', '#0f766e'
  ];

  const DEFAULT_PREFS = {
    autoLockMin: 3,
    bgLockSec: 60,
    clipboardSec: 30,
    theme: 'system'
  };

  // In-memory unlocked session (wiped on lock)
  let session = {
    key: null,
    saltB64: null,
    iterations: VaultCrypto.DEFAULT_ITERATIONS,
    data: null,
    updatedAt: null
  };

  let prefs = loadPrefs();
  let activeTab = 'vault';
  let activeCategory = 'All';
  let searchQuery = '';
  let currentDetailId = null;
  let revealedFields = new Set();
  let genMode = 'random';
  let currentGenerated = '';
  let pendingConfirmAction = null;
  let inactivityTimer = null;
  let clipboardTimer = null;
  let hiddenAt = null;
  let toastTimer = null;

  const $ = (id) => document.getElementById(id);

  function loadPrefs() {
    try {
      const raw = localStorage.getItem(STORAGE_PREFS);
      if (!raw) return Object.assign({}, DEFAULT_PREFS);
      return Object.assign({}, DEFAULT_PREFS, JSON.parse(raw));
    } catch (_e) {
      return Object.assign({}, DEFAULT_PREFS);
    }
  }

  function savePrefs() {
    try {
      localStorage.setItem(STORAGE_PREFS, JSON.stringify(prefs));
    } catch (_e) {
      // ignore storage errors for prefs
    }
  }

  function loadVaultBlob() {
    try {
      const raw = localStorage.getItem(STORAGE_VAULT);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      return VaultCrypto.validateVaultBlob(parsed) ? parsed : null;
    } catch (_e) {
      return null;
    }
  }

  function storeVaultBlob(blob) {
    localStorage.setItem(STORAGE_VAULT, JSON.stringify(blob));
    session.updatedAt = blob.updatedAt;
  }

  async function persistSessionData() {
    if (!session.key || !session.data) return;
    const blob = await VaultCrypto.encryptWithKey(
      session.key,
      session.saltB64,
      session.iterations,
      session.data
    );
    storeVaultBlob(blob);
    updateInfoUpdated();
  }

  // ---------- THEME ----------
  function applyTheme() {
    const root = document.documentElement;
    if (prefs.theme === 'light' || prefs.theme === 'dark') {
      root.setAttribute('data-theme', prefs.theme);
    } else {
      root.removeAttribute('data-theme');
    }
    const isDark = prefs.theme === 'dark' ||
      (prefs.theme === 'system' && window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
    const meta = $('metaThemeColor');
    if (meta) meta.setAttribute('content', isDark ? '#0c0d10' : '#f2f2f7');
  }

  // ---------- HELPERS ----------
  function uid() {
    if (window.crypto && window.crypto.randomUUID) return window.crypto.randomUUID();
    const bytes = new Uint8Array(12);
    window.crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  function avatarColor(str) {
    let hash = 0;
    const s = String(str || 'V');
    for (let i = 0; i < s.length; i++) {
      hash = (hash * 31 + s.charCodeAt(i)) | 0;
    }
    return AVATAR_PALETTE[Math.abs(hash) % AVATAR_PALETTE.length];
  }

  function avatarInitials(title) {
    const clean = String(title || '?').trim();
    const parts = clean.split(/\s+/).filter(Boolean);
    if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
    return clean.slice(0, 2).toUpperCase();
  }

  function formatDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '—';
    return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
  }

  function safeUrl(input) {
    const trimmed = String(input || '').trim();
    if (!trimmed) return null;
    const withProto = /^https?:\/\//i.test(trimmed) ? trimmed : 'https://' + trimmed;
    try {
      const u = new URL(withProto);
      if (u.protocol === 'https:' || u.protocol === 'http:') return u.href;
    } catch (_e) {
      return null;
    }
    return null;
  }

  function createSvg(pathDefs, size, viewBox) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', viewBox || '0 0 24 24');
    svg.setAttribute('width', String(size || 18));
    svg.setAttribute('height', String(size || 18));
    svg.setAttribute('fill', 'none');
    svg.setAttribute('stroke', 'currentColor');
    svg.setAttribute('stroke-width', '2');
    svg.setAttribute('stroke-linecap', 'round');
    svg.setAttribute('stroke-linejoin', 'round');
    for (const def of pathDefs) {
      const el = document.createElementNS('http://www.w3.org/2000/svg', def.tag);
      for (const [k, v] of Object.entries(def.attrs)) {
        el.setAttribute(k, v);
      }
      svg.appendChild(el);
    }
    return svg;
  }

  function showToast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add('hidden'), 2200);
  }

  function updateStrengthUI(pw, barsEl, labelEl, emptyText) {
    barsEl.className = 'strength-bars';
    if (!pw) {
      labelEl.textContent = emptyText || 'Empty';
      return;
    }
    const s = VaultCrypto.evaluateStrength(pw);
    barsEl.classList.add('lvl-' + s.level);
    labelEl.textContent = s.label + ' · ' + s.crackTime;
  }

  let confirmRequiredWord = '';

  function showConfirm(title, desc, okLabel, onConfirm, requiredWord) {
    $('confirmTitle').textContent = title;
    $('confirmDesc').textContent = desc;
    $('confirmOkBtn').textContent = okLabel || 'Confirm';
    pendingConfirmAction = onConfirm;
    confirmRequiredWord = requiredWord ? String(requiredWord).toUpperCase() : '';

    const wrap = $('confirmInputWrap');
    const input = $('confirmInput');
    if (confirmRequiredWord) {
      wrap.classList.remove('hidden');
      input.value = '';
      input.placeholder = 'Type ' + confirmRequiredWord;
      $('confirmOkBtn').disabled = true;
    } else {
      wrap.classList.add('hidden');
      input.value = '';
      $('confirmOkBtn').disabled = false;
    }
    $('confirmModal').classList.remove('hidden');
    if (confirmRequiredWord) setTimeout(() => input.focus(), 60);
  }

  function closeConfirm() {
    $('confirmModal').classList.add('hidden');
    pendingConfirmAction = null;
    confirmRequiredWord = '';
    $('confirmOkBtn').disabled = false;
    $('confirmInput').value = '';
    $('confirmInputWrap').classList.add('hidden');
  }

  function openSheet(id) {
    $(id).classList.remove('hidden');
  }

  function closeSheet(id) {
    $(id).classList.add('hidden');
    if (id === 'detailModal') {
      revealedFields.clear();
      currentDetailId = null;
    }
  }

  async function copyText(value, label, isSensitive) {
    if (!value) {
      showToast('Nothing to copy');
      return;
    }
    let copied = false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(value);
        copied = true;
      }
    } catch (_e) {
      copied = false;
    }
    if (!copied) {
      try {
        const ta = document.createElement('textarea');
        ta.value = value;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        copied = document.execCommand('copy');
        document.body.removeChild(ta);
      } catch (_e) {
        copied = false;
      }
    }
    if (!copied) {
      showToast('Could not copy');
      return;
    }

    if (isSensitive && prefs.clipboardSec > 0) {
      showToast(label + ' copied · clears in ' + prefs.clipboardSec + 's');
      clearTimeout(clipboardTimer);
      clipboardTimer = setTimeout(async () => {
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText('');
          }
        } catch (_e) {
          // ignore if page lost focus
        }
      }, prefs.clipboardSec * 1000);
    } else {
      showToast(label + ' copied');
    }
  }

  // ---------- AUTO-LOCK ----------
  function resetInactivityTimer() {
    clearTimeout(inactivityTimer);
    if (!session.key || prefs.autoLockMin <= 0) return;
    inactivityTimer = setTimeout(() => {
      lockVault('Locked due to inactivity');
    }, prefs.autoLockMin * 60 * 1000);
  }

  function handleVisibilityChange() {
    if (!session.key) return;
    if (document.hidden) {
      hiddenAt = Date.now();
      if (prefs.bgLockSec === 0) {
        lockVault('Vault locked');
      }
    } else if (hiddenAt !== null) {
      const elapsedSec = (Date.now() - hiddenAt) / 1000;
      hiddenAt = null;
      if (prefs.bgLockSec >= 0 && elapsedSec >= prefs.bgLockSec) {
        lockVault('Vault locked');
      } else {
        resetInactivityTimer();
      }
    }
  }

  // ---------- AUTH / LOCK ----------
  function showAuthView() {
    $('appShell').classList.add('hidden');
    $('authScreen').classList.remove('hidden');
    closeSheet('detailModal');
    closeSheet('editorModal');
    closeSheet('changePwModal');
    closeConfirm();

    const hasCrypto = Boolean(window.crypto && window.crypto.subtle);
    $('cryptoWarning').classList.toggle('hidden', hasCrypto);

    const blob = loadVaultBlob();
    $('setupError').classList.add('hidden');
    $('unlockError').classList.add('hidden');
    $('setupPassword').value = '';
    $('setupConfirm').value = '';
    $('unlockPassword').value = '';
    updateStrengthUI('', $('setupStrengthBars'), $('setupStrengthLabel'), 'Enter a password');

    if (blob) {
      $('setupForm').classList.add('hidden');
      $('unlockForm').classList.remove('hidden');
      $('authSubtitle').textContent = 'Encrypted locally on this device.';
      $('unlockSubmitBtn').disabled = !hasCrypto;
      setTimeout(() => $('unlockPassword').focus(), 60);
    } else {
      $('unlockForm').classList.add('hidden');
      $('setupForm').classList.remove('hidden');
      $('authSubtitle').textContent = 'On-device encrypted vault. Zero cloud, zero sync.';
      $('setupSubmitBtn').disabled = !hasCrypto;
    }
  }

  function lockVault(message) {
    session = {
      key: null,
      saltB64: null,
      iterations: VaultCrypto.DEFAULT_ITERATIONS,
      data: null,
      updatedAt: null
    };
    searchQuery = '';
    if ($('searchInput')) $('searchInput').value = '';
    if ($('clearSearchBtn')) $('clearSearchBtn').classList.add('hidden');
    clearTimeout(inactivityTimer);
    showAuthView();
    if (message) showToast(message);
  }

  function enterApp() {
    $('authScreen').classList.add('hidden');
    $('appShell').classList.remove('hidden');
    renderCategoryChips();
    renderVault();
    renderHealth();
    syncSettingsUI();
    updateGenerator();
    switchTab('vault');
    resetInactivityTimer();
  }

  async function handleSetupSubmit(e) {
    e.preventDefault();
    const errEl = $('setupError');
    errEl.classList.add('hidden');

    const pw = $('setupPassword').value;
    const confirm = $('setupConfirm').value;

    if (pw.length < 8) {
      errEl.textContent = 'Use at least 8 characters for your master password.';
      errEl.classList.remove('hidden');
      return;
    }
    if (pw !== confirm) {
      errEl.textContent = 'Passwords do not match.';
      errEl.classList.remove('hidden');
      return;
    }

    const btn = $('setupSubmitBtn');
    btn.disabled = true;
    btn.textContent = 'Encrypting…';
    try {
      const initialData = { entries: [] };
      const created = await VaultCrypto.createVault(pw, initialData);
      storeVaultBlob(created.blob);
      session = {
        key: created.key,
        saltB64: created.saltB64,
        iterations: created.iterations,
        data: initialData,
        updatedAt: created.blob.updatedAt
      };
      $('setupPassword').value = '';
      $('setupConfirm').value = '';
      enterApp();
      showToast('Local vault created');
    } catch (err) {
      errEl.textContent = err.message || 'Could not create vault.';
      errEl.classList.remove('hidden');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Create Local Vault';
    }
  }

  async function handleUnlockSubmit(e) {
    e.preventDefault();
    const errEl = $('unlockError');
    errEl.classList.add('hidden');

    const pw = $('unlockPassword').value;
    if (!pw) {
      errEl.textContent = 'Enter your master password.';
      errEl.classList.remove('hidden');
      return;
    }

    const blob = loadVaultBlob();
    if (!blob) {
      showAuthView();
      return;
    }

    const btn = $('unlockSubmitBtn');
    btn.disabled = true;
    btn.textContent = 'Decrypting…';
    try {
      const unlocked = await VaultCrypto.unlockVault(pw, blob);
      if (!unlocked.data || !Array.isArray(unlocked.data.entries)) {
        unlocked.data = { entries: [] };
      }
      session = {
        key: unlocked.key,
        saltB64: unlocked.saltB64,
        iterations: unlocked.iterations,
        data: unlocked.data,
        updatedAt: blob.updatedAt
      };
      $('unlockPassword').value = '';
      enterApp();
    } catch (err) {
      errEl.textContent = err.message || 'Incorrect master password.';
      errEl.classList.remove('hidden');
      $('unlockPassword').select();
    } finally {
      btn.disabled = false;
      btn.textContent = 'Unlock Vault';
    }
  }

  // ---------- NAVIGATION ----------
  function switchTab(tab) {
    activeTab = tab;
    const map = {
      vault: { id: 'tabVault', title: 'Vault' },
      generate: { id: 'tabGenerate', title: 'Generator' },
      health: { id: 'tabHealth', title: 'Health' },
      settings: { id: 'tabSettings', title: 'Settings' }
    };
    const info = map[tab] || map.vault;
    $('headerTitle').textContent = info.title;
    $('addEntryBtn').classList.toggle('hidden', tab === 'settings');

    for (const key of Object.keys(map)) {
      const sec = $(map[key].id);
      const isCurrent = key === tab;
      sec.classList.toggle('hidden', !isCurrent);
      sec.classList.toggle('active', isCurrent);
    }

    document.querySelectorAll('.tab-btn').forEach((btn) => {
      const active = btn.dataset.tab === tab;
      btn.classList.toggle('active', active);
      if (active) btn.setAttribute('aria-current', 'page');
      else btn.removeAttribute('aria-current');
    });

    if (tab === 'health') renderHealth();
    if (tab === 'settings') syncSettingsUI();
    $('appMain').scrollTop = 0;
  }

  // ---------- VAULT RENDER ----------
  function renderCategoryChips() {
    const strip = $('categoryChips');
    strip.textContent = '';
    for (const cat of CATEGORIES) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'chip' + (cat === activeCategory ? ' active' : '');
      btn.setAttribute('role', 'tab');
      btn.setAttribute('aria-selected', String(cat === activeCategory));
      btn.textContent = cat;
      btn.addEventListener('click', () => {
        activeCategory = cat;
        renderCategoryChips();
        renderVault();
      });
      strip.appendChild(btn);
    }
  }

  function getFilteredEntries() {
    if (!session.data) return [];
    const q = searchQuery.trim().toLowerCase();
    return session.data.entries
      .filter((entry) => {
        if (activeCategory !== 'All' && entry.category !== activeCategory) return false;
        if (!q) return true;
        const hay = [
          entry.title,
          entry.username,
          entry.website,
          entry.category,
          entry.notes,
          entry.tags,
          entry.recoveryContact,
          entry.upiId,
          entry.ifscCode,
          entry.cardType
        ];
        if (Array.isArray(entry.customFields)) {
          for (const cf of entry.customFields) {
            if (cf && cf.label) hay.push(cf.label);
            if (cf && !cf.secret && cf.value) hay.push(cf.value);
          }
        }
        return hay.some((v) => String(v || '').toLowerCase().includes(q));
      })
      .sort((a, b) => (a.title || '').localeCompare(b.title || '', undefined, { sensitivity: 'base' }));
  }

  function buildEntryRow(entry, subtitleOverride, showCopy) {
    const row = document.createElement('div');
    row.className = 'entry-row';

    const mainBtn = document.createElement('button');
    mainBtn.type = 'button';
    mainBtn.className = 'entry-row-main';
    mainBtn.addEventListener('click', () => openDetail(entry.id));

    const avatar = document.createElement('div');
    avatar.className = 'entry-avatar';
    avatar.style.background = avatarColor(entry.title);
    avatar.textContent = avatarInitials(entry.title);

    const textWrap = document.createElement('div');
    textWrap.className = 'entry-text';

    const titleRow = document.createElement('div');
    titleRow.className = 'entry-title-row';

    const titleEl = document.createElement('span');
    titleEl.className = 'entry-title';
    titleEl.textContent = entry.title || 'Untitled';
    titleRow.appendChild(titleEl);

    if (entry.favorite) {
      const star = createSvg([
        { tag: 'polygon', attrs: { points: '12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2', fill: 'currentColor' } }
      ], 13);
      star.classList.add('tiny-star');
      titleRow.appendChild(star);
    }

    if (entry.category !== 'Cards' && entry.password && VaultCrypto.evaluateStrength(entry.password).score <= 2) {
      const dot = document.createElement('span');
      dot.className = 'warn-dot';
      dot.title = 'Weak password';
      titleRow.appendChild(dot);
    }

    const subEl = document.createElement('span');
    subEl.className = 'entry-sub';
    subEl.textContent = subtitleOverride || entry.username || entry.website || entry.category || 'Entry';

    textWrap.appendChild(titleRow);
    textWrap.appendChild(subEl);
    mainBtn.appendChild(avatar);
    mainBtn.appendChild(textWrap);
    row.appendChild(mainBtn);

    if (showCopy !== false && entry.password) {
      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'copy-chip-btn';
      copyBtn.setAttribute('aria-label', 'Copy password for ' + (entry.title || 'entry'));
      copyBtn.appendChild(createSvg([
        { tag: 'rect', attrs: { x: '9', y: '9', width: '13', height: '13', rx: '2' } },
        { tag: 'path', attrs: { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' } }
      ], 17));
      copyBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        copyText(entry.password, 'Password', true);
      });
      row.appendChild(copyBtn);
    }

    return row;
  }

  function renderVault() {
    if (!session.data) return;
    const allCount = session.data.entries.length;
    const filtered = getFilteredEntries();
    const favs = filtered.filter((e) => e.favorite);
    const others = filtered.filter((e) => !e.favorite);

    const favList = $('favoritesList');
    const entList = $('entriesList');
    favList.textContent = '';
    entList.textContent = '';

    if (filtered.length === 0) {
      $('vaultSummaryBar').classList.add('hidden');
      $('favoritesSection').classList.add('hidden');
      $('entriesSection').classList.add('hidden');
      $('emptyVaultState').classList.remove('hidden');

      if (allCount === 0) {
        $('emptyTitle').textContent = 'Your vault is empty';
        $('emptyDesc').textContent = 'Add logins, bank accounts, cards, Wi-Fi codes, or private notes. Everything stays encrypted on this phone.';
        $('emptyAddBtn').classList.remove('hidden');
      } else {
        $('emptyTitle').textContent = 'No matching entries';
        $('emptyDesc').textContent = 'Try another search term or switch categories.';
        $('emptyAddBtn').classList.add('hidden');
      }
      return;
    }

    $('emptyVaultState').classList.add('hidden');
    $('vaultSummaryBar').classList.remove('hidden');
    $('vaultCountLabel').textContent = filtered.length + (filtered.length === 1 ? ' item' : ' items');

    if (favs.length > 0 && !searchQuery.trim()) {
      $('favoritesSection').classList.remove('hidden');
      for (const e of favs) favList.appendChild(buildEntryRow(e));
      if (others.length > 0) {
        $('entriesSection').classList.remove('hidden');
        $('entriesHeading').textContent = activeCategory === 'All' ? 'All Items' : activeCategory;
        for (const e of others) entList.appendChild(buildEntryRow(e));
      } else {
        $('entriesSection').classList.add('hidden');
      }
    } else {
      $('favoritesSection').classList.add('hidden');
      $('entriesSection').classList.remove('hidden');
      $('entriesHeading').textContent = searchQuery.trim()
        ? 'Search Results'
        : (activeCategory === 'All' ? 'All Items' : activeCategory);
      for (const e of filtered) entList.appendChild(buildEntryRow(e));
    }
  }

  // ---------- DETAIL SHEET ----------
  function addDetailField(container, label, value, opts) {
    const options = opts || {};
    const field = document.createElement('div');
    field.className = 'detail-field';

    const textWrap = document.createElement('div');
    textWrap.className = 'detail-field-text';

    const lbl = document.createElement('span');
    lbl.className = 'detail-field-label';
    lbl.textContent = label;

    const val = document.createElement('span');
    val.className = 'detail-field-val' + (options.mono ? ' detail-field-mono' : '');
    val.textContent = options.masked ? '•'.repeat(Math.min(18, Math.max(8, value.length))) : value;

    textWrap.appendChild(lbl);
    textWrap.appendChild(val);

    if (options.strength) {
      const s = VaultCrypto.evaluateStrength(value);
      const sNote = document.createElement('span');
      sNote.className = 'detail-field-label';
      sNote.style.marginTop = '5px';
      sNote.style.marginBottom = '0';
      sNote.textContent = s.label + ' · ' + s.bits + ' bits · ' + s.crackTime;
      textWrap.appendChild(sNote);
    }

    field.appendChild(textWrap);

    if (options.actions && options.actions.length > 0) {
      const actWrap = document.createElement('div');
      actWrap.className = 'detail-field-actions';
      for (const a of options.actions) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'mini-btn';
        b.textContent = a.label;
        b.addEventListener('click', a.onClick);
        actWrap.appendChild(b);
      }
      field.appendChild(actWrap);
    }

    container.appendChild(field);
  }

  function addMaskedDetailField(container, fieldKey, label, value, opts) {
    const options = opts || {};
    const isShown = revealedFields.has(fieldKey);
    addDetailField(container, label, value, {
      mono: options.mono !== false,
      masked: !isShown,
      strength: Boolean(options.strength),
      actions: [
        {
          label: isShown ? 'Hide' : 'Show',
          onClick: () => {
            if (revealedFields.has(fieldKey)) revealedFields.delete(fieldKey);
            else revealedFields.add(fieldKey);
            renderDetail();
          }
        },
        { label: 'Copy', onClick: () => copyText(value, label, true) }
      ]
    });
  }

  function addDetailSectionHeader(container, title) {
    const div = document.createElement('div');
    div.className = 'detail-section-label';
    div.textContent = title;
    container.appendChild(div);
  }

  function openDetail(id) {
    if (!session.data) return;
    const entry = session.data.entries.find((e) => e.id === id);
    if (!entry) return;
    currentDetailId = id;
    revealedFields.clear();
    renderDetail();
    openSheet('detailModal');
  }

  function renderDetail() {
    const entry = session.data && session.data.entries.find((e) => e.id === currentDetailId);
    if (!entry) return;

    $('detailAvatar').textContent = avatarInitials(entry.title);
    $('detailAvatar').style.background = avatarColor(entry.title);
    $('detailTitle').textContent = entry.title || 'Untitled';
    $('detailSubtitle').textContent = entry.username || entry.website || entry.upiId || entry.category;
    $('detailCategory').textContent = entry.category || 'Logins';
    $('detailFavBtn').classList.toggle('active', Boolean(entry.favorite));
    $('detailUpdated').textContent = 'Updated ' + formatDate(entry.updatedAt || entry.createdAt);

    const container = $('detailFields');
    container.textContent = '';

    if (entry.username) {
      const userLabel = entry.category === 'Wi-Fi'
        ? 'Network Name (SSID)'
        : (entry.category === 'Cards' ? 'Cardholder / Bank' : (entry.category === 'Banking' ? 'Customer ID / Username' : 'Username / Email'));
      addDetailField(container, userLabel, entry.username, {
        actions: [{ label: 'Copy', onClick: () => copyText(entry.username, userLabel, false) }]
      });
    }

    if (entry.password) {
      const pwLabel = entry.category === 'Cards' ? 'Card Number' : (entry.category === 'Wi-Fi' ? 'Wi-Fi Password' : 'Password');
      addMaskedDetailField(container, 'password', pwLabel, entry.password, {
        mono: true,
        strength: entry.category !== 'Cards'
      });
    }

    // Cards section
    if (entry.cardType || entry.cardExpiry || entry.cardCvv || entry.cardPin) {
      addDetailSectionHeader(container, 'Card Details');
      if (entry.cardType) {
        addDetailField(container, 'Card Type', entry.cardType);
      }
      if (entry.cardExpiry) {
        addDetailField(container, 'Expiry (MM/YY)', entry.cardExpiry, {
          mono: true,
          actions: [{ label: 'Copy', onClick: () => copyText(entry.cardExpiry, 'Expiry', false) }]
        });
      }
      if (entry.cardCvv) {
        addMaskedDetailField(container, 'cardCvv', 'CVV', entry.cardCvv, { mono: true });
      }
      if (entry.cardPin) {
        addMaskedDetailField(container, 'cardPin', 'ATM / Card PIN', entry.cardPin, { mono: true });
      }
    }

    // Banking & UPI section
    if (entry.accountNumber || entry.ifscCode || entry.upiId || entry.txPin) {
      addDetailSectionHeader(container, 'Banking & UPI');
      if (entry.accountNumber) {
        addMaskedDetailField(container, 'accountNumber', 'Account Number', entry.accountNumber, { mono: true });
      }
      if (entry.ifscCode) {
        addDetailField(container, 'IFSC Code', entry.ifscCode, {
          mono: true,
          actions: [{ label: 'Copy', onClick: () => copyText(entry.ifscCode, 'IFSC Code', false) }]
        });
      }
      if (entry.upiId) {
        addDetailField(container, 'UPI ID', entry.upiId, {
          actions: [{ label: 'Copy', onClick: () => copyText(entry.upiId, 'UPI ID', false) }]
        });
      }
      if (entry.txPin) {
        addMaskedDetailField(container, 'txPin', 'MPIN / Transaction PIN', entry.txPin, { mono: true });
      }
    }

    if (entry.website) {
      const href = safeUrl(entry.website);
      const actions = [{ label: 'Copy', onClick: () => copyText(entry.website, 'Website', false) }];
      if (href) {
        actions.push({
          label: 'Open',
          onClick: () => window.open(href, '_blank', 'noopener,noreferrer')
        });
      }
      addDetailField(container, entry.category === 'Wi-Fi' ? 'Router Address' : 'Website / App', entry.website, { actions: actions });
    }

    if (entry.recoveryContact) {
      addDetailField(container, 'Registered Mobile / Recovery Email', entry.recoveryContact, {
        actions: [{ label: 'Copy', onClick: () => copyText(entry.recoveryContact, 'Recovery info', false) }]
      });
    }

    if (entry.recoveryCodes) {
      addMaskedDetailField(container, 'recoveryCodes', '2FA / Backup Recovery Codes', entry.recoveryCodes, { mono: true });
    }

    if (entry.expiryDate) {
      addDetailField(container, 'Renewal / Expiry Date', formatDate(entry.expiryDate + 'T00:00:00'));
    }

    if (entry.tags) {
      const tags = entry.tags.split(',').map((t) => t.trim()).filter(Boolean);
      if (tags.length > 0) {
        const tagField = document.createElement('div');
        tagField.className = 'detail-field';
        const wrap = document.createElement('div');
        wrap.className = 'detail-field-text';
        const lbl = document.createElement('span');
        lbl.className = 'detail-field-label';
        lbl.textContent = 'Tags';
        const row = document.createElement('div');
        row.className = 'tag-row';
        for (const tag of tags) {
          const pill = document.createElement('span');
          pill.className = 'tag-pill';
          pill.textContent = tag;
          row.appendChild(pill);
        }
        wrap.appendChild(lbl);
        wrap.appendChild(row);
        tagField.appendChild(wrap);
        container.appendChild(tagField);
      }
    }

    if (Array.isArray(entry.customFields) && entry.customFields.length > 0) {
      addDetailSectionHeader(container, 'Custom Fields');
      entry.customFields.forEach((cf, idx) => {
        if (!cf || (!cf.label && !cf.value)) return;
        const label = cf.label || 'Field ' + (idx + 1);
        if (cf.secret && cf.value) {
          addMaskedDetailField(container, 'cf-' + idx, label, cf.value, { mono: true });
        } else {
          addDetailField(container, label, cf.value || '—', cf.value ? {
            actions: [{ label: 'Copy', onClick: () => copyText(cf.value, label, false) }]
          } : {});
        }
      });
    }

    if (entry.notes) {
      addDetailField(container, 'Notes', entry.notes, {
        actions: [{ label: 'Copy', onClick: () => copyText(entry.notes, 'Notes', true) }]
      });
    }

    if (container.children.length === 0) {
      addDetailField(container, 'Details', 'No extra details saved yet.');
    }
  }

  // ---------- EDITOR SHEET ----------
  function addCustomFieldRow(fieldData) {
    const list = $('customFieldsList');
    if (list.children.length >= 20) {
      showToast('Maximum 20 custom fields per entry');
      return;
    }
    const data = fieldData || { label: '', value: '', secret: false };
    const row = document.createElement('div');
    row.className = 'custom-field-row';

    const top = document.createElement('div');
    top.className = 'custom-field-top';

    const labelInput = document.createElement('input');
    labelInput.type = 'text';
    labelInput.className = 'cf-label';
    labelInput.placeholder = 'Field name (e.g., Security Q)';
    labelInput.maxLength = 60;
    labelInput.value = data.label || '';

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.className = 'remove-cf-btn';
    removeBtn.setAttribute('aria-label', 'Remove custom field');
    removeBtn.textContent = '×';
    removeBtn.addEventListener('click', () => row.remove());

    top.appendChild(labelInput);
    top.appendChild(removeBtn);

    const valInput = document.createElement('input');
    valInput.type = data.secret ? 'password' : 'text';
    valInput.className = 'custom-field-val cf-value';
    valInput.placeholder = 'Value';
    valInput.maxLength = 500;
    valInput.autocomplete = 'new-password';
    valInput.value = data.value || '';

    const controls = document.createElement('div');
    controls.className = 'custom-field-controls';

    const secretLabel = document.createElement('label');
    secretLabel.className = 'secret-check';
    const secretCheck = document.createElement('input');
    secretCheck.type = 'checkbox';
    secretCheck.className = 'cf-secret';
    secretCheck.checked = Boolean(data.secret);
    secretCheck.addEventListener('change', () => {
      valInput.type = secretCheck.checked ? 'password' : 'text';
    });
    const secretText = document.createElement('span');
    secretText.textContent = 'Hide / mask value';
    secretLabel.appendChild(secretCheck);
    secretLabel.appendChild(secretText);

    controls.appendChild(secretLabel);
    row.appendChild(top);
    row.appendChild(valInput);
    row.appendChild(controls);
    list.appendChild(row);
  }

  function collectCustomFields() {
    const rows = $('customFieldsList').querySelectorAll('.custom-field-row');
    const result = [];
    rows.forEach((row) => {
      const label = row.querySelector('.cf-label').value.trim();
      const value = row.querySelector('.cf-value').value.trim();
      const secret = Boolean(row.querySelector('.cf-secret').checked);
      if (label || value) {
        result.push({ label: label || 'Field', value: value, secret: secret });
      }
    });
    return result;
  }

  function updateCategoryFieldLabels(cat) {
    $('cardFieldsGroup').classList.toggle('hidden', cat !== 'Cards');
    $('bankingFieldsGroup').classList.toggle('hidden', cat !== 'Banking');
    $('entryStrengthWrap').classList.toggle('hidden', cat === 'Cards');
    $('inlineGenBtn').classList.toggle('hidden', cat === 'Cards');
    $('entryPassword').setAttribute('inputmode', cat === 'Cards' ? 'numeric' : 'text');

    if (cat === 'Wi-Fi') {
      $('entryUsernameLabel').textContent = 'Network Name (SSID)';
      $('entryUsername').placeholder = 'Home-WiFi-5G';
      $('entryPasswordLabel').textContent = 'Wi-Fi Password';
      $('entryPassword').placeholder = 'Wi-Fi password';
      $('entryWebsiteLabel').textContent = 'Router Address (Optional)';
      $('entryWebsite').placeholder = '192.168.1.1';
    } else if (cat === 'Cards') {
      $('entryUsernameLabel').textContent = 'Cardholder / Bank';
      $('entryUsername').placeholder = 'Cardholder name or bank';
      $('entryPasswordLabel').textContent = 'Card Number';
      $('entryPassword').placeholder = '4111 2222 3333 4444';
      $('entryWebsiteLabel').textContent = 'Issuer Website (Optional)';
      $('entryWebsite').placeholder = 'example.com';
    } else if (cat === 'Banking') {
      $('entryUsernameLabel').textContent = 'Customer ID / Username';
      $('entryUsername').placeholder = 'Customer ID or username';
      $('entryPasswordLabel').textContent = 'Login Password';
      $('entryPassword').placeholder = 'NetBanking password';
      $('entryWebsiteLabel').textContent = 'Bank Website';
      $('entryWebsite').placeholder = 'netbanking.example.com';
    } else if (cat === 'Notes') {
      $('entryUsernameLabel').textContent = 'Subtitle (Optional)';
      $('entryUsername').placeholder = 'Short label';
      $('entryPasswordLabel').textContent = 'Secret Code (Optional)';
      $('entryPassword').placeholder = 'Optional secret value';
      $('entryWebsiteLabel').textContent = 'Reference (Optional)';
      $('entryWebsite').placeholder = 'Optional link or ref';
    } else {
      $('entryUsernameLabel').textContent = 'Username / Email';
      $('entryUsername').placeholder = 'name@example.com';
      $('entryPasswordLabel').textContent = 'Password';
      $('entryPassword').placeholder = 'Password, PIN, or key';
      $('entryWebsiteLabel').textContent = 'Website / App';
      $('entryWebsite').placeholder = 'example.com';
    }
  }

  function openEditor(entry, prefillPassword) {
    $('entryError').classList.add('hidden');
    ['entryPassword', 'entryCardCvv', 'entryCardPin', 'entryAccountNumber', 'entryTxPin'].forEach((id) => {
      $(id).type = 'password';
    });
    $('customFieldsList').textContent = '';

    if (entry) {
      $('editorHeading').textContent = 'Edit Entry';
      $('entryId').value = entry.id;
      $('entryTitle').value = entry.title || '';
      $('entryCategory').value = entry.category || 'Logins';
      $('entryUsername').value = entry.username || '';
      $('entryPassword').value = entry.password || '';
      $('entryWebsite').value = entry.website || '';
      $('entryNotes').value = entry.notes || '';
      $('entryFavorite').checked = Boolean(entry.favorite);

      // Card fields
      $('entryCardType').value = entry.cardType || '';
      $('entryCardExpiry').value = entry.cardExpiry || '';
      $('entryCardCvv').value = entry.cardCvv || '';
      $('entryCardPin').value = entry.cardPin || '';

      // Banking / UPI fields
      $('entryAccountNumber').value = entry.accountNumber || '';
      $('entryIfsc').value = entry.ifscCode || '';
      $('entryUpiId').value = entry.upiId || '';
      $('entryTxPin').value = entry.txPin || '';

      // More details
      $('entryRecoveryContact').value = entry.recoveryContact || '';
      $('entryRecoveryCodes').value = entry.recoveryCodes || '';
      $('entryExpiryDate').value = entry.expiryDate || '';
      $('entryTags').value = entry.tags || '';

      const cfs = Array.isArray(entry.customFields) ? entry.customFields : [];
      for (const cf of cfs) addCustomFieldRow(cf);

      const hasMore = Boolean(
        entry.recoveryContact || entry.recoveryCodes || entry.expiryDate || entry.tags || cfs.length > 0
      );
      $('moreDetailsSection').open = hasMore;
    } else {
      $('editorHeading').textContent = 'New Entry';
      $('entryId').value = '';
      $('entryTitle').value = '';
      $('entryCategory').value = activeCategory === 'All' ? 'Logins' : activeCategory;
      $('entryUsername').value = '';
      $('entryPassword').value = prefillPassword || '';
      $('entryWebsite').value = '';
      $('entryNotes').value = '';
      $('entryFavorite').checked = false;

      $('entryCardType').value = '';
      $('entryCardExpiry').value = '';
      $('entryCardCvv').value = '';
      $('entryCardPin').value = '';

      $('entryAccountNumber').value = '';
      $('entryIfsc').value = '';
      $('entryUpiId').value = '';
      $('entryTxPin').value = '';

      $('entryRecoveryContact').value = '';
      $('entryRecoveryCodes').value = '';
      $('entryExpiryDate').value = '';
      $('entryTags').value = '';
      $('moreDetailsSection').open = false;
    }

    updateCategoryFieldLabels($('entryCategory').value);
    updateStrengthUI($('entryPassword').value, $('entryStrengthBars'), $('entryStrengthLabel'), 'Optional');
    openSheet('editorModal');
    setTimeout(() => $('entryTitle').focus(), 80);
  }

  async function handleEntrySave(e) {
    e.preventDefault();
    const errEl = $('entryError');
    errEl.classList.add('hidden');

    const title = $('entryTitle').value.trim();
    if (!title) {
      errEl.textContent = 'Please enter a title for this item.';
      errEl.classList.remove('hidden');
      $('entryTitle').focus();
      return;
    }

    const id = $('entryId').value;
    const cat = $('entryCategory').value;
    const now = new Date().toISOString();
    const payload = {
      title: title,
      category: cat,
      username: $('entryUsername').value.trim(),
      password: $('entryPassword').value,
      website: $('entryWebsite').value.trim(),
      notes: $('entryNotes').value.trim(),
      favorite: $('entryFavorite').checked,
      cardType: cat === 'Cards' ? $('entryCardType').value : '',
      cardExpiry: cat === 'Cards' ? $('entryCardExpiry').value.trim() : '',
      cardCvv: cat === 'Cards' ? $('entryCardCvv').value.trim() : '',
      cardPin: cat === 'Cards' ? $('entryCardPin').value.trim() : '',
      accountNumber: cat === 'Banking' ? $('entryAccountNumber').value.trim() : '',
      ifscCode: cat === 'Banking' ? $('entryIfsc').value.trim().toUpperCase() : '',
      upiId: cat === 'Banking' ? $('entryUpiId').value.trim() : '',
      txPin: cat === 'Banking' ? $('entryTxPin').value.trim() : '',
      recoveryContact: $('entryRecoveryContact').value.trim(),
      recoveryCodes: $('entryRecoveryCodes').value.trim(),
      expiryDate: $('entryExpiryDate').value,
      tags: $('entryTags').value.trim(),
      customFields: collectCustomFields(),
      updatedAt: now
    };

    if (id) {
      const idx = session.data.entries.findIndex((item) => item.id === id);
      if (idx >= 0) {
        session.data.entries[idx] = Object.assign({}, session.data.entries[idx], payload);
      }
    } else {
      session.data.entries.push(Object.assign({ id: uid(), createdAt: now }, payload));
    }

    await persistSessionData();
    closeSheet('editorModal');
    renderVault();
    renderHealth();
    showToast(id ? 'Entry updated' : 'Saved locally');
  }

  // ---------- GENERATOR ----------
  function renderColoredPassword(pw) {
    const out = $('genOutput');
    out.textContent = '';
    for (const ch of pw) {
      const span = document.createElement('span');
      if (/[0-9]/.test(ch)) span.className = 'pw-digit';
      else if (/[^a-zA-Z0-9\s]/.test(ch)) span.className = 'pw-symbol';
      span.textContent = ch;
      out.appendChild(span);
    }
  }

  function updateGenerator() {
    let pw = '';
    if (genMode === 'random') {
      const length = Number($('genLength').value);
      $('genLengthVal').textContent = String(length);
      let upper = $('genUpper').checked;
      let lower = $('genLower').checked;
      let digits = $('genDigits').checked;
      let symbols = $('genSymbols').checked;
      if (!upper && !lower && !digits && !symbols) {
        lower = true;
        $('genLower').checked = true;
      }
      pw = VaultCrypto.generatePassword({
        length: length,
        upper: upper,
        lower: lower,
        digits: digits,
        symbols: symbols,
        avoidAmbiguous: $('genAvoid').checked
      });
    } else {
      const words = Number($('genWords').value);
      $('genWordsVal').textContent = String(words);
      pw = VaultCrypto.generatePassphrase({
        words: words,
        separator: $('genSeparator').value,
        capitalize: $('genCapitalize').checked,
        includeNumber: $('genIncludeNum').checked
      });
    }

    currentGenerated = pw;
    renderColoredPassword(pw);

    const s = VaultCrypto.evaluateStrength(pw);
    const bars = $('genStrengthBars');
    bars.className = 'strength-bars lvl-' + s.level;
    $('genMetaText').textContent = s.label + ' · ' + s.bits + ' bits · ' + s.crackTime;
  }

  // ---------- HEALTH ----------
  function renderHealth() {
    if (!session.data) return;
    const audit = VaultCrypto.computeHealthAudit(session.data.entries);
    const circumference = 2 * Math.PI * 50;
    const offset = circumference * (1 - audit.score / 100);
    const ring = $('healthRingProgress');
    ring.setAttribute('stroke-dasharray', circumference.toFixed(2));
    ring.setAttribute('stroke-dashoffset', offset.toFixed(2));
    ring.style.stroke = audit.score >= 85 ? 'var(--success)' : (audit.score >= 60 ? 'var(--warning)' : 'var(--danger)');

    $('healthScore').textContent = String(audit.score);
    $('metricTotal').textContent = String(audit.total);
    $('metricStrong').textContent = String(audit.strongCount);
    $('metricWeak').textContent = String(audit.weak.length);
    $('metricReused').textContent = String(audit.reused.length);

    if (audit.total === 0) {
      $('healthHeadline').textContent = 'No passwords yet';
      $('healthSub').textContent = 'Add logins to run an offline security check.';
    } else if (audit.weak.length === 0 && audit.reused.length === 0 && audit.old.length === 0) {
      $('healthHeadline').textContent = 'Strong vault health';
      $('healthSub').textContent = 'Every password is unique and strong.';
    } else {
      $('healthHeadline').textContent = 'Review recommended';
      $('healthSub').textContent = 'Tap any flagged item below to strengthen it.';
    }

    const issueCount = new Set([
      ...audit.weak.map((w) => w.entry.id),
      ...audit.reused.map((e) => e.id)
    ]).size;
    const badge = $('healthNavBadge');
    if (issueCount > 0) {
      badge.textContent = String(issueCount > 99 ? '99+' : issueCount);
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }

    const wrap = $('healthIssuesWrap');
    wrap.textContent = '';

    if (audit.total > 0 && audit.weak.length === 0 && audit.reused.length === 0 && audit.old.length === 0) {
      const ok = document.createElement('div');
      ok.className = 'health-ok-card';
      ok.textContent = 'No weak, reused, or outdated passwords found.';
      wrap.appendChild(ok);
      return;
    }

    if (audit.weak.length > 0) {
      const h = document.createElement('h2');
      h.className = 'section-heading';
      h.textContent = 'Weak or Fair (' + audit.weak.length + ')';
      const list = document.createElement('div');
      list.className = 'grouped-list';
      for (const item of audit.weak) {
        list.appendChild(buildEntryRow(item.entry, item.strength.label + ' · ' + item.strength.crackTime, false));
      }
      wrap.appendChild(h);
      wrap.appendChild(list);
    }

    if (audit.reused.length > 0) {
      const h = document.createElement('h2');
      h.className = 'section-heading';
      h.textContent = 'Reused Passwords (' + audit.reused.length + ')';
      const list = document.createElement('div');
      list.className = 'grouped-list';
      for (const entry of audit.reused) {
        list.appendChild(buildEntryRow(entry, 'Used by more than one entry', false));
      }
      wrap.appendChild(h);
      wrap.appendChild(list);
    }

    if (audit.old.length > 0) {
      const h = document.createElement('h2');
      h.className = 'section-heading';
      h.textContent = 'Older Than 1 Year (' + audit.old.length + ')';
      const list = document.createElement('div');
      list.className = 'grouped-list';
      for (const entry of audit.old) {
        list.appendChild(buildEntryRow(entry, 'Updated ' + formatDate(entry.updatedAt || entry.createdAt), false));
      }
      wrap.appendChild(h);
      wrap.appendChild(list);
    }
  }

  // ---------- SETTINGS & BACKUP ----------
  function updateInfoUpdated() {
    $('infoIterations').textContent = (session.iterations || VaultCrypto.DEFAULT_ITERATIONS).toLocaleString();
    $('infoUpdated').textContent = formatDate(session.updatedAt);
  }

  function syncSettingsUI() {
    $('optAutoLock').value = String(prefs.autoLockMin);
    $('optBgLock').value = String(prefs.bgLockSec);
    $('optClipboard').value = String(prefs.clipboardSec);
    $('optTheme').value = prefs.theme;
    updateInfoUpdated();
  }

  function exportEncryptedBackup() {
    const blob = loadVaultBlob();
    if (!blob) {
      showToast('No vault data to export');
      return;
    }
    const stamp = new Date().toISOString().slice(0, 10);
    const filename = 'pocketvault-backup-' + stamp + '.json';
    const file = new Blob([JSON.stringify(blob, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(file);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showToast('Encrypted backup exported');
  }

  function triggerBackupImport() {
    const input = $('backupFileInput');
    input.value = '';
    input.click();
  }

  function handleBackupFileSelected(e) {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const parsed = JSON.parse(String(reader.result));
        if (!VaultCrypto.validateVaultBlob(parsed)) {
          showToast('Invalid PocketVault backup file');
          return;
        }
        const replaceVault = () => {
          localStorage.setItem(STORAGE_VAULT, JSON.stringify(parsed));
          lockVault('Backup imported · unlock to open');
        };
        if (loadVaultBlob()) {
          showConfirm(
            'Replace Local Vault?',
            'Importing this backup will overwrite your existing encrypted vault on this iPhone. Type REPLACE to confirm.',
            'Replace',
            replaceVault,
            'REPLACE'
          );
        } else {
          replaceVault();
        }
      } catch (_err) {
        showToast('Could not read backup JSON');
      }
    };
    reader.readAsText(file);
  }

  async function handleChangeMasterPw(e) {
    e.preventDefault();
    const errEl = $('changePwError');
    errEl.classList.add('hidden');

    const oldPw = $('oldMasterPw').value;
    const newPw = $('newMasterPw').value;
    const confirmPw = $('confirmNewMasterPw').value;

    if (newPw.length < 8) {
      errEl.textContent = 'New password must be at least 8 characters.';
      errEl.classList.remove('hidden');
      return;
    }
    if (newPw !== confirmPw) {
      errEl.textContent = 'New passwords do not match.';
      errEl.classList.remove('hidden');
      return;
    }

    try {
      const currentBlob = loadVaultBlob();
      await VaultCrypto.unlockVault(oldPw, currentBlob);
      const updated = await VaultCrypto.createVault(newPw, session.data);
      storeVaultBlob(updated.blob);
      session.key = updated.key;
      session.saltB64 = updated.saltB64;
      session.iterations = updated.iterations;
      $('oldMasterPw').value = '';
      $('newMasterPw').value = '';
      $('confirmNewMasterPw').value = '';
      closeSheet('changePwModal');
      showToast('Master password updated');
    } catch (err) {
      errEl.textContent = err.code === 'BAD_PASSWORD'
        ? 'Current master password is incorrect.'
        : (err.message || 'Could not update password.');
      errEl.classList.remove('hidden');
    }
  }

  function requestWipeVault() {
    showConfirm(
      'Erase All Local Data?',
      'This permanently deletes your encrypted vault from this iPhone. Without an exported backup, your passwords cannot be recovered. Type ERASE to confirm.',
      'Erase',
      () => {
        localStorage.removeItem(STORAGE_VAULT);
        lockVault('Local vault erased');
      },
      'ERASE'
    );
  }

  // ---------- WIRE EVENTS ----------
  function bindEvents() {
    applyTheme();
    if (window.matchMedia) {
      window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', applyTheme);
    }

    // Auth
    $('setupForm').addEventListener('submit', handleSetupSubmit);
    $('unlockForm').addEventListener('submit', handleUnlockSubmit);
    $('setupPassword').addEventListener('input', (e) => {
      updateStrengthUI(e.target.value, $('setupStrengthBars'), $('setupStrengthLabel'), 'Enter a password');
    });
    $('setupRestoreBtn').addEventListener('click', triggerBackupImport);
    $('unlockRestoreBtn').addEventListener('click', triggerBackupImport);

    // Toggle password visibility buttons
    document.querySelectorAll('.toggle-pw-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const input = $(btn.dataset.target);
        if (!input) return;
        const showing = input.type === 'text';
        input.type = showing ? 'password' : 'text';
        btn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
      });
    });

    // Tabs
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });

    // Header actions
    $('lockNowBtn').addEventListener('click', () => lockVault('Vault locked'));
    $('addEntryBtn').addEventListener('click', () => openEditor(null));
    $('emptyAddBtn').addEventListener('click', () => openEditor(null));

    // Search
    $('searchInput').addEventListener('input', (e) => {
      searchQuery = e.target.value;
      $('clearSearchBtn').classList.toggle('hidden', !searchQuery);
      renderVault();
    });
    $('clearSearchBtn').addEventListener('click', () => {
      searchQuery = '';
      $('searchInput').value = '';
      $('clearSearchBtn').classList.add('hidden');
      renderVault();
    });

    // Detail sheet
    $('detailEditBtn').addEventListener('click', () => {
      const entry = session.data && session.data.entries.find((e) => e.id === currentDetailId);
      if (!entry) return;
      closeSheet('detailModal');
      openEditor(entry);
    });
    $('detailFavBtn').addEventListener('click', async () => {
      const entry = session.data && session.data.entries.find((e) => e.id === currentDetailId);
      if (!entry) return;
      entry.favorite = !entry.favorite;
      entry.updatedAt = new Date().toISOString();
      await persistSessionData();
      renderDetail();
      renderVault();
      showToast(entry.favorite ? 'Pinned to favorites' : 'Removed from favorites');
    });
    $('detailDeleteBtn').addEventListener('click', () => {
      const entry = session.data && session.data.entries.find((e) => e.id === currentDetailId);
      if (!entry) return;
      showConfirm(
        'Delete Entry?',
        'Remove “' + entry.title + '” from this device? This cannot be undone.',
        'Delete',
        async () => {
          session.data.entries = session.data.entries.filter((e) => e.id !== entry.id);
          await persistSessionData();
          closeSheet('detailModal');
          renderVault();
          renderHealth();
          showToast('Entry deleted');
        }
      );
    });

    // Editor sheet
    $('entryForm').addEventListener('submit', handleEntrySave);
    $('entryCategory').addEventListener('change', (e) => updateCategoryFieldLabels(e.target.value));
    $('entryPassword').addEventListener('input', (e) => {
      updateStrengthUI(e.target.value, $('entryStrengthBars'), $('entryStrengthLabel'), 'Optional');
    });
    $('inlineGenBtn').addEventListener('click', () => {
      const pw = VaultCrypto.generatePassword({ length: 20, upper: true, lower: true, digits: true, symbols: true });
      $('entryPassword').value = pw;
      $('entryPassword').type = 'text';
      updateStrengthUI(pw, $('entryStrengthBars'), $('entryStrengthLabel'), 'Optional');
      showToast('Strong password generated');
    });
    $('addCustomFieldBtn').addEventListener('click', () => addCustomFieldRow());

    // Generator controls
    document.querySelectorAll('.seg-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        genMode = btn.dataset.genMode;
        document.querySelectorAll('.seg-btn').forEach((b) => {
          const active = b.dataset.genMode === genMode;
          b.classList.toggle('active', active);
          b.setAttribute('aria-selected', String(active));
        });
        $('randomOptions').classList.toggle('hidden', genMode !== 'random');
        $('passphraseOptions').classList.toggle('hidden', genMode !== 'passphrase');
        updateGenerator();
      });
    });
    ['genLength', 'genUpper', 'genLower', 'genDigits', 'genSymbols', 'genAvoid', 'genWords', 'genSeparator', 'genCapitalize', 'genIncludeNum']
      .forEach((id) => {
        const el = $(id);
        el.addEventListener(el.type === 'range' ? 'input' : 'change', updateGenerator);
      });
    $('genRefreshBtn').addEventListener('click', updateGenerator);
    $('genCopyBtn').addEventListener('click', () => copyText(currentGenerated, 'Password', true));
    $('genUseEntryBtn').addEventListener('click', () => openEditor(null, currentGenerated));

    // Settings
    $('optAutoLock').addEventListener('change', (e) => {
      prefs.autoLockMin = Number(e.target.value);
      savePrefs();
      resetInactivityTimer();
    });
    $('optBgLock').addEventListener('change', (e) => {
      prefs.bgLockSec = Number(e.target.value);
      savePrefs();
    });
    $('optClipboard').addEventListener('change', (e) => {
      prefs.clipboardSec = Number(e.target.value);
      savePrefs();
    });
    $('optTheme').addEventListener('change', (e) => {
      prefs.theme = e.target.value;
      savePrefs();
      applyTheme();
    });
    $('changePwBtn').addEventListener('click', () => {
      $('changePwError').classList.add('hidden');
      $('oldMasterPw').value = '';
      $('newMasterPw').value = '';
      $('confirmNewMasterPw').value = '';
      updateStrengthUI('', $('newMasterBars'), $('newMasterLabel'), 'Enter new password');
      openSheet('changePwModal');
    });
    $('newMasterPw').addEventListener('input', (e) => {
      updateStrengthUI(e.target.value, $('newMasterBars'), $('newMasterLabel'), 'Enter new password');
    });
    $('changePwForm').addEventListener('submit', handleChangeMasterPw);
    $('exportBackupBtn').addEventListener('click', exportEncryptedBackup);
    $('importBackupBtn').addEventListener('click', triggerBackupImport);
    $('backupFileInput').addEventListener('change', handleBackupFileSelected);
    $('wipeVaultBtn').addEventListener('click', requestWipeVault);

    // Close sheet buttons & backdrop click
    document.querySelectorAll('[data-close]').forEach((btn) => {
      btn.addEventListener('click', () => closeSheet(btn.dataset.close));
    });
    ['detailModal', 'editorModal', 'changePwModal'].forEach((id) => {
      $(id).addEventListener('click', (e) => {
        if (e.target === $(id)) closeSheet(id);
      });
    });

    // Confirm modal
    $('confirmInput').addEventListener('input', (e) => {
      if (!confirmRequiredWord) return;
      $('confirmOkBtn').disabled = e.target.value.trim().toUpperCase() !== confirmRequiredWord;
    });
    $('confirmCancelBtn').addEventListener('click', closeConfirm);
    $('confirmOkBtn').addEventListener('click', () => {
      if (confirmRequiredWord && $('confirmInput').value.trim().toUpperCase() !== confirmRequiredWord) {
        return;
      }
      const fn = pendingConfirmAction;
      closeConfirm();
      if (fn) fn();
    });

    // Activity listeners for auto-lock
    ['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach((evt) => {
      window.addEventListener(evt, resetInactivityTimer, { passive: true });
    });
    document.addEventListener('visibilitychange', handleVisibilityChange);

    // Check for App Update (refreshes static app cache only; never touches localStorage vault)
    const updateBtn = $('checkUpdateBtn');
    if (updateBtn) {
      updateBtn.addEventListener('click', async () => {
        showToast('Checking for update…');
        try {
          if ('serviceWorker' in navigator) {
            const regs = await navigator.serviceWorker.getRegistrations();
            for (const reg of regs) await reg.update();
          }
          if ('caches' in window) {
            const keys = await caches.keys();
            await Promise.all(keys.map((k) => caches.delete(k)));
          }
          location.reload();
        } catch (_e) {
          location.reload();
        }
      });
    }

    // Register offline service worker when supported, bypassing HTTP cache for sw.js
    if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')) {
      navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' }).then((reg) => {
        reg.update().catch(() => {});
      }).catch(() => {});
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    bindEvents();
    showAuthView();
  });
})();
