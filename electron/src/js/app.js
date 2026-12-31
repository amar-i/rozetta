'use strict';

// ── App controller ────────────────────────────────────────────────────────────

const App = (() => {
  let _port        = null;
  let _activeSession = null;   // { id, name, provider, model }
  let _streaming   = false;

  const $title     = document.getElementById('session-title');
  const $btnNew    = document.getElementById('btn-new-session');

  // ── Bootstrap ─────────────────────────────────────────────────────────────

  async function _boot(port) {
    _port = port;
    API.init(port);

    Sidebar.init({ onSelect: _loadSession, onDelete: _deleteSession });
    Chat.init?.();
    Input.init({ onSend: _handleSend, onStop: _handleStop });
    Settings.init({ onSaved: _onSettingsSaved });

    $btnNew.addEventListener('click', _newSession);

    // Editable session title
    $title.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') { e.preventDefault(); $title.blur(); }
    });
    $title.addEventListener('blur', _renameActive);

    await _refresh();
  }

  // Load full session list and open most-recent if any
  async function _refresh() {
    let sessions = [];
    try { sessions = await API.sessions.list(); } catch (_) {}
    Sidebar.setSessions(sessions);

    if (sessions.length) {
      await _loadSession(sessions[0].id);
    } else {
      _setTitle('new session');
    }

    // Load model costs from settings for input hint
    try {
      const s = await API.settings.get();
      if (s.model_costs) Input.setModelCosts(s.model_costs);
      if (!_activeSession && s.provider) {
        Input.setProvider(s.provider || 'anthropic', s[`model_${s.provider}`]);
      }
    } catch (_) {}
  }

  // ── Session management ────────────────────────────────────────────────────

  async function _loadSession(sid) {
    if (_streaming) return;  // refuse mid-stream
    try {
      const data = await API.sessions.get(sid);
      _activeSession = { id: data.id, name: data.name, provider: data.provider, model: data.model };
      Sidebar.setActive(sid);
      _setTitle(data.name);
      Input.setProvider(data.provider, data.model);
      for (const id of ['allow_run_target', 'allow_network']) document.getElementById(id).checked = !!data[id];
      Input.resetSessionUsage();
      Chat.renderSession(data);
    } catch (err) {
      console.error('loadSession', err);
    }
  }

  async function _newSession() {
    if (_streaming) return;
    _activeSession = null;
    for (const id of ['allow_run_target', 'allow_network']) document.getElementById(id).checked = false;
    Sidebar.setActive(null);
    _setTitle('new session');
    Chat.clear();
    Input.clear();
    Input.resetSessionUsage();
    // Focus input
    document.getElementById('input-text')?.focus();
  }

  async function _deleteSession(sid) {
    try {
      await API.sessions.delete(sid);
      Sidebar.removeSession(sid);
      if (_activeSession?.id === sid) {
        await _newSession();
        const sessions = await API.sessions.list();
        if (sessions.length) await _loadSession(sessions[0].id);
      }
    } catch (err) {
      console.error('deleteSession', err);
    }
  }

  async function _renameActive() {
    if (!_activeSession) return;
    const newName = $title.textContent.trim();
    if (!newName || newName === _activeSession.name) return;
    try {
      await API.sessions.rename(_activeSession.id, newName);
      _activeSession.name = newName;
      Sidebar.updateSession({ id: _activeSession.id, name: newName });
    } catch (_) {}
  }

  // ── Message flow ──────────────────────────────────────────────────────────

  async function _handleSend(text, files, provider, model) {
    if (_streaming) return;

    // Create session if needed
    if (_activeSession && (_activeSession.provider !== provider || (_activeSession.model && _activeSession.model !== model))) {
      await _newSession();
    }
    if (!_activeSession) {
      try {
        const sess = await API.sessions.create(provider, model);
        _activeSession = { id: sess.id, name: sess.name, provider, model };
        Sidebar.updateSession(sess);
        Sidebar.setActive(sess.id);
        _setTitle(sess.name);
        Input.resetSessionUsage();
      } catch (err) {
        console.error('createSession', err);
        return;
      }
    }

    // Show user message immediately
    Chat.appendUserMsg(text, files);

    // Start streaming UI
    _setStreaming(true);
    Chat.startStreaming();

    try {
      await API.sendMessage(_activeSession.id, text, files, _handleEvent);
    } catch (err) {
      Chat.handleEvent({ type: 'error', error: err.message });
    }

    _setStreaming(false);

    // Reload session to get canonical message + updated name
    try {
      const data = await API.sessions.get(_activeSession.id);
      _activeSession.name = data.name;
      _setTitle(data.name);
      Sidebar.updateSession({ id: data.id, name: data.name, updated_at: data.updated_at, cost: data.cost });

      // Finalize with last assistant message
      const msgs = data.messages || [];
      const last = msgs.filter(m => m.role === 'assistant').pop();
      Chat.finalizeStreaming(last || null);
    } catch (_) {
      Chat.finalizeStreaming(null);
    }
  }

  function _handleEvent(event) {
    Chat.handleEvent(event);

    if (event.type === 'usage') {
      const tokens = (event.tokens_in || 0) + (event.tokens_out || 0);
      const cost   = event.cost;
      Input.addSessionUsage(tokens, cost);
    }
  }

  async function _handleStop() {
    if (!_activeSession || !_streaming) return;
    try { await API.sessions.stop(_activeSession.id); } catch (_) {}
  }

  function _setStreaming(active) {
    _streaming = active;
    Input.setStreaming(active);
    $title.contentEditable = active ? 'false' : 'true';
  }

  // ── Settings ──────────────────────────────────────────────────────────────

  function _onSettingsSaved(updates) {
    if (!_activeSession && updates.provider) Input.setProvider(updates.provider, updates['model_' + updates.provider]);
    if (updates.model_costs) {
      Input.setModelCosts(updates.model_costs);
    }
  }

  // ── Helpers ───────────────────────────────────────────────────────────────

  function _setTitle(name) {
    $title.textContent = name || 'new session';
  }

  // ── Entry point ───────────────────────────────────────────────────────────

  function start() {
    // Wait for Electron to provide the backend port
    window.rozetta.onBackendReady((port) => {
      _boot(port).catch(console.error);
    });

    window.rozetta.onBackendError((msg) => {
      document.body.innerHTML = `
        <div style="display:flex;align-items:center;justify-content:center;height:100vh;flex-direction:column;gap:16px;color:var(--text-muted);font-family:var(--font-mono)">
          <div style="font-size:32px">⚠</div>
          <div style="font-size:14px">Backend failed to start</div>
          <div style="font-size:12px;opacity:.5;max-width:400px;text-align:center">${_esc(msg)}</div>
        </div>`;
    });
  }

  function _esc(s) {
    return String(s || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  return { start };
})();

// ── Kick off ───────────────────────────────────────────────────────────────────
App.start();
