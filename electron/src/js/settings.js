'use strict';

// ── Settings panel ─────────────────────────────────────────────────────────────

const Settings = (() => {
  const $overlay = document.getElementById('settings-overlay');
  const $body    = document.getElementById('settings-body');
  const $btnOpen = document.getElementById('btn-settings');
  const $btnClose = document.getElementById('btn-close-settings');

  let _onSaved = null;

  // ── Public ────────────────────────────────────────────────────────────────

  function init({ onSaved }) {
    _onSaved = onSaved;
    $btnOpen.addEventListener('click', open);
    $btnClose.addEventListener('click', close);
    $overlay.addEventListener('click', (e) => {
      if (e.target === $overlay) close();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !$overlay.classList.contains('hidden')) close();
    });
  }

  async function open() {
    $overlay.classList.remove('hidden');
    await _render();
  }

  function close() {
    $overlay.classList.add('hidden');
  }

  // ── Private ───────────────────────────────────────────────────────────────

  async function _render() {
    $body.innerHTML = '<div style="padding:24px;color:var(--text-muted);font-size:13px">loading…</div>';
    let current = {};
    try {
      current = await API.settings.get();
    } catch (_) {}

    $body.innerHTML = '';

    // API Keys section
    _section('api keys', [
      _keyRow('openai_api_key',    'openai api key',    'sk-…', current.openai_api_key_set),
      _keyRow('anthropic_api_key', 'anthropic api key', 'sk-ant-…', current.anthropic_api_key_set),
    ]);

    _section('default model', [_modelDefaultRow(current)]);

    _section('pricing reference', [_costTable()]);

    _section('session usage', [_usageRow()]);

    // Save button
    const saveRow = document.createElement('div');
    saveRow.className = 'settings-save-row';
    const btnSave = document.createElement('button');
    btnSave.className = 'settings-save-btn';
    btnSave.textContent = 'save';
    btnSave.addEventListener('click', _save);
    saveRow.appendChild(btnSave);
    $body.appendChild(saveRow);

    // Populate usage async
    _loadUsage();
  }

  function _section(title, rows) {
    const sec = document.createElement('div');
    sec.className = 'settings-section';

    const h = document.createElement('div');
    h.className = 'settings-section-title';
    h.textContent = title;
    sec.appendChild(h);

    for (const row of rows) sec.appendChild(row);
    $body.appendChild(sec);
  }

  function _keyRow(id, label, placeholder, currentValue) {
    const row = document.createElement('div');
    row.className = 'settings-row';

    const lbl = document.createElement('label');
    lbl.className = 'settings-label';
    lbl.setAttribute('for', `setting-${id}`);
    lbl.textContent = label;

    const inputWrap = document.createElement('div');
    inputWrap.className = 'settings-key-wrap';

    const inp = document.createElement('input');
    inp.type = 'password';
    inp.id = `setting-${id}`;
    inp.dataset.key = id;
    inp.className = 'settings-input';
    inp.placeholder = placeholder;
    inp.autocomplete = 'off';
    inp.spellcheck = false;
    if (currentValue) {
      inp.placeholder = "saved";
      inp.dataset.saved = '1';
    }

    const badge = document.createElement('span');
    badge.className = currentValue ? 'settings-key-badge set' : 'settings-key-badge';
    badge.textContent = currentValue ? 'set' : 'not set';

    inp.addEventListener('input', () => {
      badge.textContent = inp.value ? 'modified' : 'not set';
      badge.className = inp.value ? 'settings-key-badge modified' : 'settings-key-badge';
    });

    // Toggle visibility
    const eyeBtn = document.createElement('button');
    eyeBtn.className = 'settings-eye-btn';
    eyeBtn.title = 'Show/hide';
    eyeBtn.innerHTML = `<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5">
      <path d="M1 8s2.5-5 7-5 7 5 7 5-2.5 5-7 5-7-5-7-5z"/>
      <circle cx="8" cy="8" r="2"/>
    </svg>`;
    eyeBtn.addEventListener('click', () => {
      inp.type = inp.type === 'password' ? 'text' : 'password';
    });

    inputWrap.appendChild(inp);
    inputWrap.appendChild(eyeBtn);
    inputWrap.appendChild(badge);

    row.appendChild(lbl);
    row.appendChild(inputWrap);
    return row;
  }

  function _modelDefaultRow(current) {
    const row = document.createElement('div');
    row.className = 'settings-row';

    const lbl = document.createElement('label');
    lbl.className = 'settings-label';
    lbl.textContent = 'default provider';

    const wrap = document.createElement('div');
    wrap.className = 'settings-model-wrap';

    const provSel = document.createElement('select');
    provSel.className = 'settings-select';
    provSel.id = 'setting-default-provider';
    provSel.dataset.key = 'provider';
    [['anthropic','Anthropic'], ['openai','OpenAI']].forEach(([v,t]) => {
      const opt = new Option(t, v);
      provSel.appendChild(opt);
    });
    if (current.provider) provSel.value = current.provider;

    const modelSel = document.createElement('input');
    modelSel.className = 'settings-select';
    modelSel.id = 'setting-default-model';

    function fillModels(prov) {
      modelSel.dataset.key = 'model_' + prov;
      modelSel.value = current[modelSel.dataset.key] || '';
    }

    fillModels(provSel.value);
    provSel.addEventListener('change', () => fillModels(provSel.value));

    wrap.appendChild(provSel);
    wrap.appendChild(modelSel);
    row.appendChild(lbl);
    row.appendChild(wrap);
    return row;
  }

  function _costTable() {
    const COSTS = [
      {model:'gpt-5.4-mini', inp:0.75, out:4.5},
      {model:'gpt-5.4', inp:2.5, out:15},
      {model:'claude-opus-5-6', inp:4, out:20},
      {model:'claude-sonnet-5-6', inp:2, out:10},
      {model:'claude-haiku-5-5 (up to 100K)', inp:0.1, out:0.5},
      {model:'claude-haiku-5-5 (above 100K)', inp:0.5, out:2.5},
    ];

    const wrap = document.createElement('div');
    wrap.className = 'settings-cost-table';

    const header = document.createElement('div');
    header.className = 'settings-cost-row settings-cost-header';
    header.innerHTML = '<span>model</span><span>input / 1M</span><span>output / 1M</span>';
    wrap.appendChild(header);

    for (const c of COSTS) {
      const row = document.createElement('div');
      row.className = 'settings-cost-row';
      row.innerHTML = `<span>${c.model}</span><span>$${c.inp.toFixed(2)}</span><span>$${c.out.toFixed(2)}</span>`;
      wrap.appendChild(row);
    }
    return wrap;
  }

  function _usageRow() {
    const el = document.createElement('div');
    el.id = 'settings-usage-display';
    el.className = 'settings-usage';
    el.textContent = 'loading…';
    return el;
  }

  async function _loadUsage() {
    const el = document.getElementById('settings-usage-display');
    if (!el) return;
    try {
      const data = await API.usage.get();
      const cost = data.total_cost;
      const tok  = Number(data.total_tokens_in) + Number(data.total_tokens_out);
      const sess = Number(data.sessions);
      el.innerHTML = `
        <div class="settings-usage-stat"><span>${sess}</span><label>sessions</label></div>
        <div class="settings-usage-stat"><span>${tok.toLocaleString()}</span><label>tokens</label></div>
        <div class="settings-usage-stat"><span>${cost == null ? 'unknown' : '$' + cost.toFixed(4)}</span><label>est. cost</label></div>
      `;
    } catch (_) {
      el.textContent = 'could not load usage data.';
    }
  }

  async function _save() {
    const updates = {};

    $body.querySelectorAll('[data-key]').forEach(el => {
      const key = el.dataset.key;
      const val = el.value;
      if (val !== undefined && val !== null) updates[key] = val;
    });

    for (const key of ['openai_api_key', 'anthropic_api_key']) {
      if (!updates[key]) delete updates[key];
    }

    try {
      await API.settings.update(updates);

      // Update badges
      $body.querySelectorAll('.settings-key-badge').forEach(b => {
        const inp = b.closest('.settings-key-wrap')?.querySelector('input');
        if (inp && inp.value) {
          b.textContent = 'set';
          b.className = 'settings-key-badge set';
          inp.dataset.saved = '1';
        }
      });

      if (_onSaved) _onSaved(updates);

      // Flash save button
      const btn = $body.querySelector('.settings-save-btn');
      if (btn) {
        btn.textContent = 'saved ✓';
        btn.style.background = 'var(--green)';
        setTimeout(() => {
          btn.textContent = 'save';
          btn.style.background = '';
        }, 1500);
      }
    } catch (err) {
      alert(`Failed to save settings: ${err.message}`);
    }
  }

  return { init, open, close };
})();
