/* PhantomGuard - in-app assistant panel */

const Assistant = (() => {
  const $ = (s, r = document) => r.querySelector(s);
  const state = { open: false, ready: false, busy: false, history: [], scanId: null,
                  info: null, wired: false };

  const esc = (s) => String(s ?? '').replace(/[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  /** Minimal, safe markdown: bold, code, and line breaks. Everything is
   *  escaped first - model output is never injected as HTML. */
  function fmt(text) {
    return esc(text)
      .replace(/`([^`\n]+)`/g, '<code>$1</code>')
      .replace(/\*\*([^*\n]+)\*\*/g, '<strong>$1</strong>')
      .replace(/^[-*]\s+(.+)$/gm, '• $1')
      .replace(/\n{2,}/g, '<br><br>')
      .replace(/\n/g, '<br>');
  }

  /* ------------------------------------------------------------------ */
  function mount() {
    if ($('#assistant')) return;
    const el = document.createElement('div');
    el.id = 'assistant';
    el.innerHTML = `
      <button id="ai-fab" title="Ask PhantomGuard">
        <span class="fab-core">AI</span>
      </button>
      <section id="ai-panel" hidden>
        <header class="ai-head">
          <div class="ai-id">
            <span class="ai-avatar">✦</span>
            <div><strong>PhantomGuard Assistant</strong>
              <small id="ai-model">checking…</small></div>
          </div>
          <div class="ai-actions">
            <button class="icon-btn" id="ai-clear" title="Clear conversation">⟲</button>
            <button class="icon-btn" id="ai-close" title="Close">×</button>
          </div>
        </header>
        <div class="ai-body" id="ai-body"></div>
        <div class="ai-suggest" id="ai-suggest"></div>
        <form class="ai-input" id="ai-form">
          <textarea id="ai-text" rows="1" placeholder="Ask anything, or paste a message to check…"></textarea>
          <button type="submit" id="ai-send" title="Send">Send</button>
        </form>
        <div class="ai-foot">Runs on your own API key. PhantomGuard's detectors produce
          every score - the assistant only explains them.</div>
      </section>`;
    document.body.appendChild(el);
    wire();
  }

  function wire() {
    if (state.wired) return;
    state.wired = true;
    // Must not forward the click Event into toggle(force) - a MouseEvent is
    // truthy, so the panel would open and never close from this button.
    $('#ai-fab').addEventListener('click', () => toggle());
    $('#ai-close').addEventListener('click', () => toggle(false));
    $('#ai-clear').addEventListener('click', reset);
    $('#ai-form').addEventListener('submit', (e) => { e.preventDefault(); send(); });
    $('#ai-body').addEventListener('click', (e) => {
      const b = e.target.closest('[data-open-scan]');
      if (b) { toggle(false); App.openScan(b.dataset.openScan); }
    });

    const ta = $('#ai-text');
    ta.addEventListener('input', () => {
      ta.style.height = 'auto';
      ta.style.height = Math.min(ta.scrollHeight, 150) + 'px';
    });
    ta.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); }
    });
    addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && state.open) toggle(false);
    });
  }

  /* ------------------------------------------------------------------ */
  async function refresh() {
    try {
      state.info = await API.assistantStatus();
      state.ready = state.info.ready;
      $('#ai-model').textContent = state.ready
        ? `${state.info.label || state.info.provider} · automatic model`
        : 'no API key connected';
      $('#ai-fab').classList.toggle('dim', !state.ready);
      renderSuggestions();
      if (!state.history.length) greet();
    } catch (_) { /* signed out */ }
  }

  function renderSuggestions() {
    const host = $('#ai-suggest');
    if (!state.ready || state.history.length) { host.innerHTML = ''; return; }
    host.innerHTML = (state.info?.suggestions || []).map(
      (s) => `<button class="ai-chip">${esc(s)}</button>`).join('');
    host.querySelectorAll('.ai-chip').forEach((b) => {
      b.addEventListener('click', () => { $('#ai-text').value = b.textContent; send(); });
    });
  }

  function greet() {
    const body = $('#ai-body');
    body.innerHTML = state.ready
      ? bubble('assistant',
          "Hi - I'm here to explain what PhantomGuard finds and tell you what to do "
          + "about it.\n\nPaste a suspicious message and I'll run it through the "
          + "detectors and walk you through the result, or ask me about anything "
          + "on screen.")
      : `<div class="ai-setup">
           <div class="ai-setup-ico" aria-hidden="true">KEY</div>
           <strong>Connect an AI provider</strong>
           <p>The assistant can use an API key from OpenAI, Anthropic, Gemini, Groq,
              or OpenRouter, or a local Ollama model. You can connect multiple
              providers; PhantomGuard retries the remaining providers if one fails.
              Stored keys are encrypted on this device.</p>
           <button class="btn primary small" id="ai-goto-keys">Add an API key</button>
         </div>`;
    const go = $('#ai-goto-keys');
    if (go) go.addEventListener('click', () => {
      toggle(false);
      App.go('settings');
      setTimeout(() => $('#keys-card')?.scrollIntoView({ behavior: 'instant' }), 260);
    });
  }

  function bubble(role, text, cls = '') {
    return `<div class="ai-msg ${role} ${cls}">${
      role === 'assistant' ? '<span class="ai-avatar sm">AI</span>' : ''
    }<div class="ai-text">${fmt(text)}</div></div>`;
  }

  function scanCard(ev) {
    const lvl = ev.level || 'low';
    return `<div class="ai-scan ${esc(lvl)}">
      <div class="ai-scan-score">${Math.round(ev.seps ?? 0)}</div>
      <div><strong>${esc(ev.label || '')}</strong>
        <small>I ran that through the detectors - SEPS ${Math.round(ev.seps ?? 0)}/100</small></div>
      ${ev.scan_id ? `<button class="linkish" data-open-scan="${esc(ev.scan_id)}">full report</button>` : ''}
    </div>`;
  }

  /* ------------------------------------------------------------------ */
  async function send() {
    const ta = $('#ai-text');
    const message = ta.value.trim();
    if (!message || state.busy) return;
    if (!state.ready) return App.toast('No provider connected',
      'Add an API key in Settings → AI Assistant', 'err');

    state.busy = true;
    ta.value = '';
    ta.style.height = 'auto';
    $('#ai-suggest').innerHTML = '';
    $('#ai-send').disabled = true;

    const body = $('#ai-body');
    if (!state.history.length) body.innerHTML = '';
    body.insertAdjacentHTML('beforeend', bubble('user', message));

    const id = 'r' + Math.random().toString(36).slice(2, 8);
    body.insertAdjacentHTML('beforeend',
      `<div class="ai-msg assistant" id="${id}"><span class="ai-avatar sm">✦</span>
         <div class="ai-text"><span class="ai-typing"><i></i><i></i><i></i></span></div></div>`);
    scrollDown();

    const target = $('#' + id + ' .ai-text');
    let acc = '';

    try {
      await API.assistantChat(
        { message, history: state.history, scan_id: state.scanId },
        (ev) => {
          if (ev.type === 'scan') {
            // before the whole message, not inside its flex row
            target.closest('.ai-msg').insertAdjacentHTML('beforebegin', scanCard(ev));
            if (App.refreshAfterScan) App.refreshAfterScan();
          } else if (ev.type === 'delta') {
            acc += ev.text;
            target.innerHTML = fmt(acc);
            scrollDown();
          } else if (ev.type === 'error') {
            target.innerHTML = `<span class="ai-err">${esc(ev.message)}</span>`;
          }
        }
      );
    } catch (e) {
      target.innerHTML = `<span class="ai-err">${esc(e.message)}</span>`;
    }

    if (acc) {
      state.history.push({ role: 'user', content: message });
      state.history.push({ role: 'assistant', content: acc });
      if (state.history.length > 16) state.history = state.history.slice(-16);
    }
    state.busy = false;
    $('#ai-send').disabled = false;
    scrollDown();
    ta.focus();
  }

  function scrollDown() {
    const b = $('#ai-body');
    if (b) b.scrollTop = b.scrollHeight;
  }

  function reset() {
    state.history = [];
    greet();
    renderSuggestions();
  }

  function toggle(force) {
    state.open = force === undefined ? !state.open : force;
    $('#ai-panel').hidden = !state.open;
    $('#ai-fab').classList.toggle('active', state.open);
    document.body.classList.toggle('ai-open', state.open);
    if (state.open) { refresh(); setTimeout(() => $('#ai-text').focus(), 120); }
  }

  /** Tell the assistant which scan the user is looking at. */
  function setScan(id) { state.scanId = id || null; }

  function ask(text) {
    mount();
    toggle(true);
    $('#ai-text').value = text;
    setTimeout(send, 250);
  }

  return { mount, refresh, toggle, setScan, ask, reset };
})();
