/**
 * ══════════════════════════════════════════════════════════════
 *  LIVE CRYPTO CONSOLE  ·  CryptoVault
 *  Real-time visualization of every cryptographic operation.
 *  Shows algorithm name, lab reference, input/output, and timing.
 * ══════════════════════════════════════════════════════════════
 */
const CryptoLog = (() => {
  let entries = [];
  let _lastId  = null;

  const ICONS = {
    keygen : '🔑', encrypt : '🔐', decrypt : '🔓',
    hash   : '🔏', sign    : '✍️',  verify  : '✅',
    wrap   : '📦', unwrap  : '📬', info    : 'ℹ️', error: '❌'
  };
  const STATUS_SYMBOL = { processing: '⏳', success: '✓', error: '✗' };
  const STATUS_CLASS  = { processing: 'log-processing', success: 'log-success', error: 'log-error' };

  function _render() {
    const el = document.getElementById('console-entries');
    if (!el) return;
    el.innerHTML = entries.map(e => `
      <div class="log-entry ${STATUS_CLASS[e.status]}">
        <div class="log-header">
          <span class="log-icon">${ICONS[e.type] || '⚙️'}</span>
          <span class="log-alg">${e.algorithm}</span>
          <span class="log-stat ${STATUS_CLASS[e.status]}">
            ${STATUS_SYMBOL[e.status]}
            ${e.status}${e.duration != null ? ` · ${e.duration}ms` : ''}
          </span>
        </div>
        <div class="log-row"><span class="log-lbl">IN ▸</span><span class="log-val">${e.input}</span></div>
        <div class="log-row"><span class="log-lbl">OUT▸</span><span class="log-val">${e.output}</span></div>
      </div>`).join('');
  }

  function _trunc(s, n = 28) {
    if (!s) return '—';
    s = String(s);
    return s.length > n ? s.slice(0, n) + '…' : s;
  }

  /* Public API */
  function add(type, algorithm, input, output, status = 'processing') {
    const id = Symbol();
    entries.unshift({ id, type, algorithm,
      input:  _trunc(input),
      output: _trunc(output),
      status, startTime: performance.now(), duration: null });
    if (entries.length > 80) entries.pop();
    _lastId = id;
    _render();
    return id;
  }

  function update(status, output) {
    const e = entries.find(x => x.id === _lastId);
    if (!e) return;
    e.status   = status;
    e.output   = _trunc(output);
    e.duration = Math.round(performance.now() - e.startTime);
    _render();
  }

  function clear() { entries = []; _render(); }

  function init() {
    const btn = document.getElementById('btn-console-clear');
    if (btn) btn.addEventListener('click', clear);
    const tog = document.getElementById('btn-console-toggle');
    const aside = document.getElementById('crypto-console');
    if (tog && aside) {
      tog.addEventListener('click', () => {
        aside.classList.toggle('console-hidden');
        tog.textContent = aside.classList.contains('console-hidden') ? '▶ Show' : '◀ Hide';
      });
    }
    add('info', 'CryptoVault initialized', 'All modules loaded', 'Ready', 'success');
  }

  return { add, update, clear, init };
})();
