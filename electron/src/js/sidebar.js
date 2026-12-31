'use strict';

// ── Sidebar ───────────────────────────────────────────────────────────────────

const Sidebar = (() => {
  let _sessions = [];
  let _activeId = null;
  let _onSelect = null;
  let _onDelete = null;

  const $list   = document.getElementById('session-list');
  const $search = document.getElementById('search-input');
  const $usage  = document.getElementById('usage-badge');

  // ── Public API ────────────────────────────────────────────────────────────

  function init({ onSelect, onDelete }) {
    _onSelect = onSelect;
    _onDelete = onDelete;

    $search.addEventListener('input', () => _render($search.value.trim().toLowerCase()));
  }

  function setSessions(sessions) {
    _sessions = sessions;
    _render($search.value.trim().toLowerCase());
    _updateUsage();
  }

  function setActive(sid) {
    _activeId = sid;
    _render($search.value.trim().toLowerCase());
  }

  function updateSession(updated) {
    const idx = _sessions.findIndex(s => s.id === updated.id);
    if (idx >= 0) {
      _sessions[idx] = { ..._sessions[idx], ...updated };
    } else {
      _sessions.unshift(updated);
    }
    // Sort by updated_at desc
    _sessions.sort((a, b) => b.updated_at - a.updated_at);
    _render($search.value.trim().toLowerCase());
    _updateUsage();
  }

  function removeSession(sid) {
    _sessions = _sessions.filter(s => s.id !== sid);
    _render($search.value.trim().toLowerCase());
    _updateUsage();
  }

  // ── Rendering ─────────────────────────────────────────────────────────────

  function _render(filter) {
    $list.innerHTML = '';

    const filtered = filter
      ? _sessions.filter(s => s.name.toLowerCase().includes(filter))
      : _sessions;

    if (!filtered.length) {
      const empty = document.createElement('div');
      empty.className = 'session-group-label';
      empty.textContent = filter ? 'no matches' : 'no sessions yet';
      empty.style.textAlign = 'center';
      empty.style.padding = '24px 12px';
      $list.appendChild(empty);
      return;
    }

    // Group by date
    const groups = _groupByDate(filtered);
    for (const [label, items] of groups) {
      const groupEl = document.createElement('div');
      groupEl.className = 'session-group-label';
      groupEl.textContent = label;
      $list.appendChild(groupEl);

      for (const s of items) {
        $list.appendChild(_makeItem(s));
      }
    }
  }

  function _makeItem(s) {
    const el = document.createElement('div');
    el.className = 'session-item' + (s.id === _activeId ? ' active' : '');
    el.dataset.id = s.id;

    const name = document.createElement('div');
    name.className = 'session-item-name';
    name.textContent = s.name;

    const actions = document.createElement('div');
    actions.className = 'session-item-actions';

    const btnDel = document.createElement('button');
    btnDel.innerHTML = `<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5">
      <path d="M4 4l8 8M12 4l-8 8" stroke-linecap="round"/>
    </svg>`;
    btnDel.title = 'Delete session';
    btnDel.addEventListener('click', (e) => {
      e.stopPropagation();
      if (confirm(`Delete "${s.name}"?`)) _onDelete(s.id);
    });

    actions.appendChild(btnDel);
    el.appendChild(name);
    el.appendChild(actions);

    el.addEventListener('click', () => _onSelect(s.id));
    return el;
  }

  function _groupByDate(sessions) {
    const map = new Map();
    const now = Date.now();
    const today     = _dayStart(now);
    const yesterday = today - 86400000;
    const week      = today - 6 * 86400000;
    const month     = today - 29 * 86400000;

    for (const s of sessions) {
      const ts = s.updated_at * 1000;
      let label;
      if (ts >= today)     label = 'today';
      else if (ts >= yesterday) label = 'yesterday';
      else if (ts >= week) label = 'this week';
      else if (ts >= month) label = 'this month';
      else label = 'older';

      if (!map.has(label)) map.set(label, []);
      map.get(label).push(s);
    }
    return map;
  }

  function _dayStart(ts) {
    const d = new Date(ts);
    d.setHours(0, 0, 0, 0);
    return d.getTime();
  }

  function _updateUsage() {
    const total = _sessions.reduce((s, x) => s + (x.cost || 0), 0);
    if (total > 0 && !_sessions.some(x => x.cost === null)) {
      $usage.textContent = `$${total.toFixed(4)}`;
      $usage.style.display = '';
    } else {
      $usage.style.display = 'none';
    }
  }

  return { init, setSessions, setActive, updateSession, removeSession };
})();
