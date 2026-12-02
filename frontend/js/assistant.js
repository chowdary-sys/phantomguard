/* PhantomGuard - in-app assistant panel */

const Assistant = (() => {
  const $ = (s, r = document) => r.querySelector(s);
  const state = { open: false, ready: false, busy: false, history: [],
                  info: null, wired: false };

  const esc = (s) => String(s ?? '').replace(/[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  /** Minimal, safe markdown: bold, code, and line breaks. FAQ text is escaped
   *  before it is rendered as HTML. */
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
      <button id="ai-fab" type="button" title="Ask about the PhantomGuard website"
              aria-label="Open website Q and A">
        <span class="fab-core">Q&amp;A</span>
      </button>
      <section id="ai-panel" hidden>
        <header class="ai-head">
          <div class="ai-id">
            <span class="ai-avatar">✦</span>
            <div><strong>Website Q&amp;A</strong>
              <small id="ai-model">checking the local guide…</small></div>
          </div>
          <div class="ai-actions">
            <button class="icon-btn" id="ai-clear" title="Clear conversation">⟲</button>
            <button class="icon-btn" id="ai-close" title="Close">×</button>
          </div>
        </header>
        <div class="ai-body" id="ai-body"></div>
        <div class="ai-suggest" id="ai-suggest"></div>
        <form class="ai-input" id="ai-form">
          <textarea id="ai-text" rows="1" placeholder="Ask how to use PhantomGuard…"></textarea>
          <button type="submit" id="ai-send" title="Send">Send</button>
        </form>
        <div class="ai-foot">Answers questions about this website. To check a message or file, open Scan.</div>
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
        ? `${state.info.label} · ${state.info.faq_count} local questions`
        : 'local guide unavailable';
      $('#ai-fab').classList.toggle('dim', !state.ready);
      renderSuggestions();
      if (!state.history.length) greet();
      const count = state.info.faq_count || 416;
      const foot = $('.ai-foot');
        if (foot) foot.textContent =
          `Website Q&A · ${count} question variations · no provider key needed. Use Scan to analyse content.`;
    } catch (error) {
      state.ready = false;
      $('#ai-model').textContent = 'local guide unavailable';
      if (!state.history.length) greet();
      App.toast('Guide unavailable', error.message || 'Check the PhantomGuard server connection.', 'err');
    }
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
          "Hi! I can explain how to use PhantomGuard.\n\nAsk me about scanning, "
          + "monitoring, history, learning, your profile, or privacy settings. "
          + "I answer questions about this website only. To check a suspicious message "
          + "or file, open the Scan section.")
      : bubble('assistant',
          "The website Q&A guide is unavailable right now. Check your connection to "
          + "the PhantomGuard server and try again. You can still use the Scan pages "
          + "when the server is available.");
  }

  function bubble(role, text, cls = '') {
    return `<div class="ai-msg ${role} ${cls}">${
      role === 'assistant' ? '<span class="ai-avatar sm">AI</span>' : ''
    }<div class="ai-text">${fmt(text)}</div></div>`;
  }

  /* ------------------------------------------------------------------ */
  async function send() {
    const ta = $('#ai-text');
    const message = ta.value.trim();
    if (!message || state.busy) return;
    if (!state.ready) return App.toast('Guide unavailable',
      'Check that the PhantomGuard server is running.', 'err');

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
        { message },
        (ev) => {
          if (ev.type === 'delta') {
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

  function ask(text) {
    mount();
    state.open = true;
    $('#ai-panel').hidden = false;
    $('#ai-fab').classList.add('active');
    document.body.classList.add('ai-open');
    const input = $('#ai-text');
    input.value = text;
    const ready = state.ready ? Promise.resolve() : refresh();
    ready.then(() => {
      if (state.ready && input.value === text) send();
    });
    setTimeout(() => input.focus(), 120);
  }

  return { mount, refresh, toggle, ask, reset };
})();
