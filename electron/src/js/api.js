'use strict';

// ── API client ────────────────────────────────────────────────────────────────
// All HTTP calls + SSE streaming go through here.

const API = (() => {
  let BASE = '';

  function init(port) {
    BASE = `http://127.0.0.1:${port}`;
  }

  async function _json(method, path, body) {
    const opts = {
      method,
      redirect: 'error',
      headers: { 'X-Rozetta-Token': window.rozetta.token, 'Content-Type': 'application/json' },
    };
    if (body !== undefined) opts.body = JSON.stringify(body);
    const res = await fetch(BASE + path, opts);
    if (!res.ok) {
      const text = await res.text();
      throw new Error(`API ${method} ${path} → ${res.status}: ${text}`);
    }
    return res.json();
  }

  // ── Sessions ──────────────────────────────────────────────────────────────

  const sessions = {
    list:   ()              => _json('GET',    '/sessions'),
    get:    (sid)           => _json('GET',    `/sessions/${sid}`),
    create: (provider, model) => _json('POST', '/sessions', { provider, model }),
    delete: (sid)           => _json('DELETE', `/sessions/${sid}`),
    rename: (sid, name)     => _json('PATCH',  `/sessions/${sid}/name`, { name }),
    stop:   (sid)           => _json('POST',   `/sessions/${sid}/stop`),
  };

  // ── Send message with file attachments (SSE stream) ───────────────────────

  /**
   * Send a message to a session and stream back events.
   * @param {string}   sid       Session ID
   * @param {string}   text      Message text
   * @param {File[]}   files     Native File objects to attach
   * @param {function} onEvent   Called for each SSE event object
   * @returns {Promise<void>}    Resolves when stream ends
   */
  async function sendMessage(sid, text, files, onEvent) {
    const form = new FormData();
    for (const id of ['allow_run_target', 'allow_network']) {
      form.append(id, String(document.getElementById(id).checked));
    }
    form.append('text', text || '');
    for (const f of (files || [])) {
      form.append('files', f, f.name);
    }

    const res = await fetch(`${BASE}/sessions/${sid}/message`, {
      method: 'POST',
      redirect: 'error',
      headers: { 'X-Rozetta-Token': window.rozetta.token },
      body: form,
    });

    if (!res.ok) {
      const msg = await res.text();
      throw new Error(`Send failed: ${res.status} ${msg}`);
    }

    // Read SSE stream
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      // Split on double-newline (SSE event boundaries)
      const parts = buffer.split('\n\n');
      buffer = parts.pop(); // keep incomplete tail

      for (const part of parts) {
        const line = part.trim();
        if (!line.startsWith('data:')) continue;
        const raw = line.slice(5).trim();
        if (!raw) continue;
        try {
          const event = JSON.parse(raw);
          onEvent(event);
          if (event.type === 'done' || event.type === 'cancelled') return;
        } catch (_) {
          // Malformed JSON - skip
        }
      }
    }
  }

  // ── Settings ──────────────────────────────────────────────────────────────

  const settings = {
    get:    ()      => _json('GET', '/settings'),
    update: (data)  => _json('PUT', '/settings', data),
  };

  // ── Usage ─────────────────────────────────────────────────────────────────

  const usage = {
    get: () => _json('GET', '/usage'),
  };

  return { init, sessions, sendMessage, settings, usage };
})();
