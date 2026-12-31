'use strict';

// ── Chat renderer ─────────────────────────────────────────────────────────────

const Chat = (() => {
  const $area     = document.getElementById('chat-area');
  const $messages = document.getElementById('messages');
  const $empty    = document.getElementById('empty-state');

  // Live assistant message being built during streaming
  let _liveEl  = null;
  let _liveMid = null;
  let _liveToolEvents = null;
  let _liveBody = null;

  // ── Public ────────────────────────────────────────────────────────────────

  function clear() {
    $messages.innerHTML = '';
    _liveEl = null;
    _liveMid = null;
    _showEmpty(true);
  }

  /** Render a full session (messages + events arrays from GET /sessions/:id) */
  function renderSession(session) {
    clear();
    if (!session.messages?.length) return;
    _showEmpty(false);

    // Build event index keyed by msg_id
    const eventsByMsg = {};
    for (const ev of (session.events || [])) {
      const mid = ev.msg_id || '__none__';
      (eventsByMsg[mid] = eventsByMsg[mid] || []).push(ev);
    }

    for (const msg of session.messages) {
      const evs = eventsByMsg[msg.id] || [];
      if (msg.role === 'user') {
        _appendUserMsg(msg);
      } else if (msg.role === 'assistant') {
        _appendAssistantMsg(msg, evs);
      }
    }
    _scrollBottom();
  }

  /** Called when user sends a new message - immediately show it */
  function appendUserMsg(text, files) {
    _showEmpty(false);
    _appendUserMsg({ content: text, created_at: Date.now() / 1000, meta: { files } });
    _scrollBottom();
  }

  /** Start a new streaming assistant message */
  function startStreaming() {
    const el = document.createElement('div');
    el.className = 'msg assistant';

    const header = document.createElement('div');
    header.className = 'msg-header';
    header.innerHTML = `
      <span class="msg-role">rozetta</span>
      <span class="msg-time">${_fmtTime(Date.now() / 1000)}</span>
    `;

    const toolEvents = document.createElement('div');
    toolEvents.className = 'tool-events';

    const indicator = document.createElement('div');
    indicator.className = 'streaming-indicator';
    indicator.innerHTML = `<div class="spinner"></div><span>analyzing…</span>`;

    const body = document.createElement('div');
    body.className = 'msg-body';
    body.style.display = 'none';

    el.appendChild(header);
    el.appendChild(toolEvents);
    el.appendChild(indicator);
    el.appendChild(body);

    $messages.appendChild(el);
    _liveEl = el;
    _liveToolEvents = toolEvents;
    _liveBody = body;
    _liveMid = null;

    _showEmpty(false);
    _scrollBottom();
    return el;
  }

  /** Handle a streaming SSE event */
  function handleEvent(event) {
    if (!_liveEl) return;

    const type = event.type;

    if (type === 'thinking') {
      _addThinkingLine(event.content || '', event.step || 0);

    } else if (type === 'tool_call') {
      _addToolEvent(event);

    } else if (type === 'solved') {
      _stopSpinner('solved');
      _setBody(_liveBody, event.explanation || event.solution || '');
      _liveBody.style.display = '';
      if (event.solution) {
        const badge = document.createElement('div');
        badge.className = 'flag-badge';
        badge.innerHTML = `<svg viewBox="0 0 16 16" fill="currentColor" width="13" height="13">
          <path d="M3 2v12M3 2l8 4-8 4"/>
        </svg>${_esc(event.solution)}`;
        // Insert badge BEFORE body so finalizeStreaming's _setBody doesn't wipe it
        _liveEl.insertBefore(badge, _liveBody);
      }

    } else if (type === 'stopped') {
      _stopSpinner('');

    } else if (type === 'error') {
      _stopSpinner('');
      _liveBody.textContent = `error: ${event.error || 'unknown error'}`;
      _liveBody.style.color = 'var(--red)';
      _liveBody.style.display = '';

    } else if (type === 'cancelled') {
      _stopSpinner('stopped');

    } else if (type === 'usage') {
      _appendUsageMeta(event);

    } else if (type === 'done') {
      _finalize();
    }

    _scrollBottom();
  }

  /** Finalize streaming - called by app.js after stream ends */
  function finalizeStreaming(assistantMsg) {
    if (!_liveEl) return;
    _stopSpinner('');

    if (assistantMsg?.content) {
      const meta = assistantMsg.meta || {};

      // Only update body if it hasn't already been set by a 'solved' event
      const bodyAlreadySet = _liveBody.style.display !== 'none' && _liveBody.innerHTML.trim() !== '';
      if (!bodyAlreadySet) {
        _setBody(_liveBody, assistantMsg.content);
        _liveBody.style.display = '';
      }

      // Add flag badge if solved and not already present (badge was placed before body by solved event)
      const badgeAlready = !!_liveEl.querySelector('.flag-badge');
      if (meta.solved && assistantMsg.content && !badgeAlready) {
        const firstLine = assistantMsg.content.split('\n')[0].trim();
        const badge = document.createElement('div');
        badge.className = 'flag-badge';
        badge.innerHTML = `<svg viewBox="0 0 16 16" fill="currentColor" width="13" height="13">
          <path d="M3 2v12M3 2l8 4-8 4"/>
        </svg>${_esc(firstLine)}`;
        _liveEl.insertBefore(badge, _liveBody);
      }

      if (meta.steps) {
        const m = document.createElement('div');
        m.className = 'meta-row';
        m.textContent = `${meta.steps} steps${meta.duration ? ' · ' + meta.duration.toFixed(1) + 's' : ''}`;
        _liveEl.appendChild(m);
      }
    }

    _liveEl = null;
    _liveMid = null;
    _liveToolEvents = null;
    _liveBody = null;
    _scrollBottom();
  }

  // ── Private helpers ───────────────────────────────────────────────────────

  function _appendUserMsg(msg) {
    const el = document.createElement('div');
    el.className = 'msg user';

    const header = document.createElement('div');
    header.className = 'msg-header';
    header.innerHTML = `
      <span class="msg-role">you</span>
      <span class="msg-time">${_fmtTime(msg.created_at)}</span>
    `;

    const files = msg.meta?.files || [];
    if (files.length) {
      const pills = document.createElement('div');
      pills.className = 'msg-files';
      for (const f of files) {
        pills.innerHTML += `
          <div class="msg-file-pill">
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5">
              <path d="M4 2h6l4 4v9a1 1 0 01-1 1H3a1 1 0 01-1-1V3a1 1 0 011-1z"/>
              <path d="M10 2v4h4"/>
            </svg>
            ${_esc(f.filename || f.name || 'file')}
          </div>`;
      }
      el.appendChild(header);
      el.appendChild(pills);
    } else {
      el.appendChild(header);
    }

    if (msg.content && msg.content !== '(empty)') {
      const body = document.createElement('div');
      body.className = 'msg-body';
      _setBody(body, msg.content);
      el.appendChild(body);
    }

    $messages.appendChild(el);
  }

  function _appendAssistantMsg(msg, events) {
    const el = document.createElement('div');
    el.className = 'msg assistant';

    const meta = msg.meta || {};

    const header = document.createElement('div');
    header.className = 'msg-header';
    header.innerHTML = `
      <span class="msg-role">rozetta</span>
      <span class="msg-time">${_fmtTime(msg.created_at)}</span>
    `;
    el.appendChild(header);

    // Replay tool events (only render if there are actual tool_call entries)
    const toolCallEvents = events.filter(ev => ev.type === 'tool_call');
    if (toolCallEvents.length) {
      const toolEventsEl = document.createElement('div');
      toolEventsEl.className = 'tool-events';
      for (const ev of toolCallEvents) {
        toolEventsEl.appendChild(_makeToolEventEl(ev.data));
      }
      el.appendChild(toolEventsEl);
    }

    // Flag badge
    if (meta.solved && msg.content) {
      const firstLine = msg.content.split('\n')[0].trim();
      const badge = document.createElement('div');
      badge.className = 'flag-badge';
      badge.innerHTML = `<svg viewBox="0 0 16 16" fill="currentColor" width="13" height="13">
        <path d="M3 2v12M3 2l8 4-8 4"/>
      </svg>${_esc(firstLine)}`;
      el.appendChild(badge);
    }

    const body = document.createElement('div');
    body.className = 'msg-body';
    _setBody(body, msg.content || '');
    el.appendChild(body);

    if (meta.steps) {
      const m = document.createElement('div');
      m.className = 'meta-row';
      m.textContent = `${meta.steps} steps${meta.duration ? ' · ' + meta.duration.toFixed(1) + 's' : ''}`;
      el.appendChild(m);
    }

    $messages.appendChild(el);
  }

  function _addThinkingLine(content, step) {
    const existing = _liveEl?.querySelector('.thinking-line');
    if (existing) {
      existing.querySelector('span').textContent = _firstLine(content);
      return;
    }
    const el = document.createElement('div');
    el.className = 'thinking-line';
    el.innerHTML = `<div class="thinking-dot"></div><span>${_esc(_firstLine(content))}</span>`;
    _liveToolEvents.insertAdjacentElement('beforebegin', el);
  }

  function _addToolEvent(event) {
    const el = _makeToolEventEl(event);
    _liveToolEvents.appendChild(el);
  }

  function _makeToolEventEl(event) {
    const tool    = event.tool || '?';
    const args    = event.arguments || {};
    const output  = event.output || '';
    const elapsed = event.elapsed ? event.elapsed.toFixed(1) + 's' : '';

    // Format args for display: target/command/pattern, etc.
    const argStr = _fmtArgs(args);

    const el = document.createElement('div');
    el.className = 'tool-event';

    el.innerHTML = `
      <div class="tool-event-header">
        <svg class="tool-chevron" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5">
          <path d="M6 4l4 4-4 4" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        <span class="tool-name">${_esc(tool)}</span>
        <span class="tool-args">${_esc(argStr)}</span>
        <span class="tool-elapsed">${_esc(elapsed)}</span>
      </div>
      <div class="tool-event-body">
        <pre>${_esc(output)}</pre>
      </div>
    `;

    el.querySelector('.tool-event-header').addEventListener('click', () => {
      el.classList.toggle('open');
    });

    return el;
  }

  function _stopSpinner(label) {
    const indicator = _liveEl?.querySelector('.streaming-indicator');
    if (indicator) indicator.remove();

    const thinking = _liveEl?.querySelector('.thinking-line');
    if (thinking) {
      if (label === 'solved') {
        thinking.innerHTML = `<div class="solved-dot"></div><span style="color:var(--green);font-style:normal;font-size:12px">${_esc(label)}</span>`;
      } else if (label) {
        thinking.querySelector('span').textContent = label;
      } else {
        thinking.remove();
      }
    }
  }

  function _appendUsageMeta(event) {
    if (!_liveEl) return;
    const m = document.createElement('div');
    m.className = 'meta-row';
    const costStr = event.cost ? ` · ~$${event.cost.toFixed(5)}` : '';
    const tokStr  = event.tokens_in ? `${(event.tokens_in + event.tokens_out).toLocaleString()} tokens` : '';
    if (tokStr || costStr) {
      m.textContent = tokStr + costStr;
      _liveEl.appendChild(m);
    }
  }

  function _finalize() {
    // spinner already removed by other events; nothing else to do
  }

  function _setBody(el, text) {
    // Basic markdown-ish rendering
    el.innerHTML = _renderMarkdown(text);
  }

  function _renderMarkdown(text) {
    if (!text) return '';

    // Escape HTML first
    let s = text
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

    // Code blocks (``` ... ```)
    s = s.replace(/```[\w]*\n?([\s\S]*?)```/g, (_, code) =>
      `<pre><code>${code.trimEnd()}</code></pre>`
    );

    // Inline code
    s = s.replace(/`([^`]+)`/g, '<code>$1</code>');

    // Bold
    s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');

    // Italic
    s = s.replace(/\*([^*]+)\*/g, '<em>$1</em>');

    // Lines → paragraphs
    const paras = s.split(/\n{2,}/);
    s = paras
      .map(p => {
        // Already a block element?
        if (p.startsWith('<pre>') || p.startsWith('<ul>') || p.startsWith('<ol>')) return p;
        // Convert single newlines inside paragraph to <br>
        return `<p>${p.replace(/\n/g, '<br>')}</p>`;
      })
      .join('\n');

    return s;
  }

  function _firstLine(text) {
    return (text || '').split('\n')[0].slice(0, 80);
  }

  function _fmtArgs(args) {
    if (!args || typeof args !== 'object') return '';
    const priority = ['target', 'command', 'pattern', 'address', 'offset', 'host', 'url'];
    for (const k of priority) {
      if (args[k] !== undefined) {
        const v = String(args[k]);
        return v.length > 40 ? v.slice(0, 40) + '…' : v;
      }
    }
    const keys = Object.keys(args).filter(k => k !== 'code');
    if (!keys.length) return '';
    const v = String(args[keys[0]]);
    return v.length > 40 ? v.slice(0, 40) + '…' : v;
  }

  function _fmtTime(ts) {
    if (!ts) return '';
    const d = new Date(ts * 1000);
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }

  function _esc(s) {
    return String(s || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function _scrollBottom() {
    $area.scrollTop = $area.scrollHeight;
  }

  function _showEmpty(show) {
    $empty.style.display = show ? '' : 'none';
    $messages.style.display = show ? 'none' : '';
  }

  return {
    clear,
    renderSession,
    appendUserMsg,
    startStreaming,
    handleEvent,
    finalizeStreaming,
  };
})();
