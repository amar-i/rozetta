'use strict';

// ── Input handler ─────────────────────────────────────────────────────────────

const Input = (() => {
  const $bar      = document.getElementById('input-bar');
  const $text     = document.getElementById('input-text');
  const $btnSend  = document.getElementById('btn-send');
  const $btnStop  = document.getElementById('btn-stop');
  const $btnAttach = document.getElementById('btn-attach');
  const $pills    = document.getElementById('file-pills');
  const $overlay  = document.getElementById('file-drop-overlay');
  const $provSel  = document.getElementById('provider-select');
  const $modelSel = document.getElementById('model-select');
  const $costHint = document.getElementById('cost-hint');
  const $modelBadge = document.getElementById('model-badge');
  const $tokenCounter = document.getElementById('token-counter');

  let _pendingFiles = [];     // File objects queued for send
  let _onSend = null;
  let _onStop = null;
  let _streaming = false;
  let _sessionTokens = 0;
  let _sessionCost = 0;
  let _modelCosts = {};

  // Models available per provider
  const MODELS = {
    openai: ['gpt-5.4-mini', 'gpt-5.4'],
    anthropic: ['claude-opus-5-6', 'claude-sonnet-5-6', 'claude-haiku-5-5'],
  };

  // ── Public ────────────────────────────────────────────────────────────────

  function init({ onSend, onStop }) {
    _onSend = onSend;
    _onStop = onStop;

    // Auto-resize textarea
    $text.addEventListener('input', _autoResize);

    // Send on Enter (Shift+Enter = newline)
    $text.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        _trySend();
      }
    });

    // Update send button state
    $text.addEventListener('input', _updateSendState);

    $btnSend.addEventListener('click', _trySend);
    $btnStop.addEventListener('click', () => _onStop && _onStop());
    $btnAttach.addEventListener('click', _openFilePicker);

    // Provider/model selectors
    $provSel.addEventListener('change', () => {
      _populateModels($provSel.value);
      _updateCostHint();
    });
    $modelSel.addEventListener('input', _updateCostHint);

    // ── Drag and drop ─────────────────────────────────────────────────────
    // Global drag events
    document.body.addEventListener('dragenter', _onDragEnter);
    document.body.addEventListener('dragover',  (e) => e.preventDefault());
    document.body.addEventListener('dragleave', _onDragLeave);
    document.body.addEventListener('drop',      _onDrop);

    _updateSendState();
  }

  function setProvider(provider, model) {
    $provSel.value = provider || 'anthropic';
    _populateModels($provSel.value);
    if (model) $modelSel.value = model;
    _updateCostHint();
    _updateModelBadge();
  }

  function setModelCosts(costs) {
    _modelCosts = costs || {};
    _updateCostHint();
  }

  function setStreaming(active) {
    _streaming = active;
    $btnStop.classList.toggle('hidden', !active);
    $btnSend.disabled = active;
    $text.disabled = active;
    $provSel.disabled = active;
    $modelSel.disabled = active;
    for (const id of ['allow_run_target', 'allow_network']) document.getElementById(id).disabled = active;
    if (!active) $text.focus();
  }

  function addSessionUsage(tokens, cost) {
    _sessionTokens += tokens;
    _sessionCost = cost == null || _sessionCost == null ? null : _sessionCost + cost;
    _updateTokenCounter();
  }

  function resetSessionUsage() {
    _sessionTokens = 0;
    _sessionCost = 0;
    _updateTokenCounter();
  }

  function getProvider() { return $provSel.value; }
  function getModel()    { return $modelSel.value; }

  function clear() {
    _pendingFiles = [];
    _renderPills();
    $text.value = '';
    _autoResize();
    _updateSendState();
  }

  // ── Private ───────────────────────────────────────────────────────────────

  function _trySend() {
    if (_streaming) return;
    const text = $text.value.trim();
    if (!text && !_pendingFiles.length) return;
    if (_onSend) {
      _onSend(text, [..._pendingFiles], $provSel.value, $modelSel.value.trim());
    }
    clear();
  }

  function _populateModels(provider) {
    const list = MODELS[provider] || [];
    document.getElementById('models').replaceChildren(...list.map(id => new Option(id, id)));
    $modelSel.value = list[0] || '';
    _updateModelBadge();
  }

  function _updateCostHint() {
    const model = $modelSel.value;
    const costs = Object.hasOwn(_modelCosts, model) && _modelCosts[model];
    if (model === 'claude-haiku-5-5') {
      $costHint.textContent = '$0.10/$0.50 per 1M up to 100K, then $0.50/$2.50';
    } else if (costs) {
      const inp = (costs.input * 1_000_000).toFixed(2);
      const out = (costs.output * 1_000_000).toFixed(2);
      $costHint.textContent = `$${inp}/$${out} per 1M tokens`;
    } else {
      $costHint.textContent = '';
    }
    _updateModelBadge();
  }

  function _updateModelBadge() {
    $modelBadge.textContent = $modelSel.value;
  }

  function _updateTokenCounter() {
    if (_sessionTokens > 0) {
      const k = _sessionTokens >= 1000 ? (_sessionTokens / 1000).toFixed(1) + 'k' : _sessionTokens;
      const costStr = _sessionCost > 0 ? ` · ~$${_sessionCost.toFixed(4)}` : '';
      $tokenCounter.textContent = `${k} tokens${costStr}`;
    } else {
      $tokenCounter.textContent = '';
    }
  }

  function _updateSendState() {
    const hasContent = $text.value.trim().length > 0 || _pendingFiles.length > 0;
    $btnSend.disabled = !hasContent || _streaming;
  }

  function _autoResize() {
    $text.style.height = 'auto';
    $text.style.height = Math.min($text.scrollHeight, 180) + 'px';
  }

  // ── File handling ─────────────────────────────────────────────────────────

  function _openFilePicker() {
    const picker = document.createElement('input');
    picker.type = 'file';
    picker.multiple = true;
    picker.onchange = () => Array.from(picker.files).forEach(_addFile);
    picker.click();
  }

  function _addFile(file) {
    // Avoid duplicates by name
    if (_pendingFiles.find(f => f.name === file.name)) return;
    _pendingFiles.push(file);
    _renderPills();
    _updateSendState();
  }

  function _removeFile(name) {
    _pendingFiles = _pendingFiles.filter(f => f.name !== name);
    _renderPills();
    _updateSendState();
  }

  function _renderPills() {
    if (!_pendingFiles.length) {
      $pills.classList.add('hidden');
      $pills.innerHTML = '';
      return;
    }
    $pills.classList.remove('hidden');
    $pills.innerHTML = '';
    for (const f of _pendingFiles) {
      const pill = document.createElement('div');
      pill.className = 'file-pill';
      pill.innerHTML = `
        <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5">
          <path d="M4 2h6l4 4v9a1 1 0 01-1 1H3a1 1 0 01-1-1V3a1 1 0 011-1z"/>
          <path d="M10 2v4h4"/>
        </svg>
        <span>${_esc(f.name)}</span>
        <button class="file-pill-remove" title="Remove">
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5">
            <path d="M4 4l8 8M12 4l-8 8" stroke-linecap="round"/>
          </svg>
        </button>
      `;
      pill.querySelector('.file-pill-remove').addEventListener('click', () => _removeFile(f.name));
      $pills.appendChild(pill);
    }
  }

  // ── Drag and drop ─────────────────────────────────────────────────────────

  let _dragCount = 0;

  function _onDragEnter(e) {
    e.preventDefault();
    _dragCount++;
    if (_dragCount === 1) {
      document.body.classList.add('drag-over');
      $overlay.classList.remove('hidden');
    }
  }

  function _onDragLeave(e) {
    e.preventDefault();
    _dragCount--;
    if (_dragCount <= 0) {
      _dragCount = 0;
      document.body.classList.remove('drag-over');
      $overlay.classList.add('hidden');
    }
  }

  function _onDrop(e) {
    e.preventDefault();
    _dragCount = 0;
    document.body.classList.remove('drag-over');
    $overlay.classList.add('hidden');

    const items = [...(e.dataTransfer?.items || [])];
    const files = [...(e.dataTransfer?.files || [])];

    // Prefer items API (gives File objects directly in Electron)
    if (files.length) {
      for (const f of files) _addFile(f);
    }
  }

  function _esc(s) {
    return String(s || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  return {
    init,
    setProvider,
    setModelCosts,
    setStreaming,
    addSessionUsage,
    resetSessionUsage,
    getProvider,
    getModel,
    clear,
  };
})();
