/* PhantomGuard - API client (token-aware) */
const API = (() => {
  // Backend origin. '' = same origin (served by FastAPI); set in config.js when hosted separately.
  const BASE = (window.PG_API_BASE || '').replace(/\/$/, '');
  const KEY = 'pg.token';
  let token = null;
  try { token = localStorage.getItem(KEY); } catch (_) { token = null; }

  const onUnauthorized = [];

  function setToken(t) {
    token = t || null;
    try { t ? localStorage.setItem(KEY, t) : localStorage.removeItem(KEY); } catch (_) {}
  }

  function headers(extra) {
    const h = { ...(extra || {}) };
    if (token) h.Authorization = 'Bearer ' + token;
    return h;
  }

  async function req(path, opts = {}) {
    const res = await fetch(BASE + path, { ...opts, headers: headers(opts.headers) });
    if (res.status === 401 && token) {
      setToken(null);
      onUnauthorized.forEach((fn) => { try { fn(); } catch (_) {} });
      throw new Error('Your session has expired - please sign in again.');
    }
    if (!res.ok) {
      let detail = res.statusText;
      try { const j = await res.json(); detail = j.detail || detail; } catch (_) {}
      const err = new Error(detail);
      err.status = res.status;
      throw err;
    }
    return res.status === 204 ? null : res.json();
  }

  const json = (path, body, method = 'POST') => req(path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body || {}),
  });

  const form = (path, fd) => req(path, { method: 'POST', body: fd });

  return {
    get token() { return token; },
    setToken,
    onUnauthorized(fn) { onUnauthorized.push(fn); },

    /* ---- auth ---- */
    authConfig: () => req('/api/auth/config'),
    registerAccount: (email, password) =>
      json('/api/auth/register', { email, password }),
    passwordLogin: (email, password) =>
      json('/api/auth/password-login', { email, password }),
    setPassword: (current_password, new_password) =>
      json('/api/auth/password', { current_password, new_password }),
    // destination is an email address or a phone number; channel says which.
    requestCode: (destination, channel = 'email') =>
      json('/api/auth/request-code', { destination, channel }),
    verifyCode: (destination, code, channel = 'email') =>
      json('/api/auth/verify', { destination, code, channel }),
    securityLogin: (destination, question_id, answer) =>
      json('/api/auth/security-login', { destination, question_id, answer }),
    setSecurityQuestion: (question_id, answer) =>
      json('/api/auth/security-question', { question_id, answer }),
    linkIdentifier: (destination, channel, code) =>
      json('/api/auth/link', { destination, channel, code }),
    me: () => req('/api/auth/me'),
    logout: () => json('/api/auth/logout'),
    logoutAll: () => json('/api/auth/logout-all'),
    setProfile: (display_name) => json('/api/auth/profile', { display_name }),

    /* ---- consent ---- */
    consentTerms: () => req('/api/consent/terms'),
    grantConsent: (grants) => json('/api/consent', grants),
    revokeConsent: () => json('/api/consent', undefined, 'DELETE'),

    /* ---- scanning ---- */
    scanText: (text, title) => json('/api/scan/text', { text, title }),
    scanVoice: (file, transcribe) => {
      const fd = new FormData();
      fd.append('file', file);
      fd.append('transcribe', transcribe ? 'true' : 'false');
      return form('/api/scan/voice', fd);
    },
    scanVideo: (file) => {
      const fd = new FormData();
      fd.append('file', file);
      return form('/api/scan/video', fd);
    },
    scanMulti: ({ text, audio, video, title }) => {
      const fd = new FormData();
      if (text) fd.append('text', text);
      if (audio) fd.append('audio', audio);
      if (video) fd.append('video', video);
      if (title) fd.append('title', title);
      return form('/api/scan/multi', fd);
    },
    /** Route a single file to whichever layer suits it. */
    scanFile(file) {
      const t = (file.type || '').toLowerCase();
      const name = (file.name || '').toLowerCase();
      if (t.startsWith('audio/') || /\.(wav|mp3|m4a|ogg|flac|opus|amr|aac)$/.test(name)) {
        return this.scanVoice(file, true);
      }
      if (t.startsWith('video/') || t.startsWith('image/') ||
          /\.(mp4|mov|mkv|webm|avi|m4v|jpg|jpeg|png|bmp|webp)$/.test(name)) {
        return this.scanVideo(file);
      }
      return file.text().then((txt) => this.scanText(txt.slice(0, 50000), file.name));
    },

    /* ---- data ---- */
    history: (q = {}) => {
      const p = new URLSearchParams(Object.entries(q).filter(([, v]) => v));
      return req('/api/history?' + p);
    },
    scan: (id) => req('/api/scan/' + id),
    feedback: (scan_id, verdict, note) => json('/api/feedback', { scan_id, verdict, note }),
    stats: (scope) => req('/api/stats' + (scope ? '?scope=' + scope : '')),
    status: () => req('/api/status'),
    publicEngines: () => req('/api/public/engines'),
    events: (limit = 80) => req('/api/events?limit=' + limit),

    /* ---- monitor ---- */
    monitorStatus: () => req('/api/monitor/status'),
    monitorConfig: () => req('/api/monitor/config'),
    setMonitorConfig: (cfg) => json('/api/monitor/config', cfg),
    monitorStart: () => json('/api/monitor/start'),
    monitorStop: () => json('/api/monitor/stop'),

    /* ---- learning ---- */
    learnRun: (force) => json('/api/learn/run', { force: !!force }),
    learnRuns: () => req('/api/learn/runs'),

    /* ---- api keys ---- */
    listKeys: () => req('/api/keys'),
    addKey: (body) => json('/api/keys', body),
    testKey: (body) => json('/api/keys/test', body),
    updateKey: (id, body) => json('/api/keys/' + id, body, 'PATCH'),
    deleteKey: (id) => json('/api/keys/' + id, undefined, 'DELETE'),

    /* ---- assistant ---- */
    assistantStatus: () => req('/api/assistant/status'),

    /** Streams server-sent events; calls onEvent for each one. */
    async assistantChat(body, onEvent) {
      const res = await fetch(BASE + '/api/assistant/chat', {
        method: 'POST',
        headers: headers({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(body),
      });
      if (res.status === 401) {
        setToken(null);
        onUnauthorized.forEach((fn) => { try { fn(); } catch (_) {} });
        throw new Error('Your session has expired - please sign in again.');
      }
      if (!res.ok) {
        let detail = res.statusText;
        try { detail = (await res.json()).detail || detail; } catch (_) {}
        throw new Error(detail);
      }
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = '';
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        const parts = buf.split('\n\n');
        buf = parts.pop();                      // keep the incomplete tail
        for (const part of parts) {
          const line = part.split('\n').find((l) => l.startsWith('data:'));
          if (!line) continue;
          try { onEvent(JSON.parse(line.slice(5).trim())); } catch (_) {}
        }
      }
    },

    /* ---- live ---- */
    live(onEvent, onState) {
      let ws = null, retry = 0, closed = false;
      const connect = () => {
        if (!token) { onState('dead'); return; }
        const origin = BASE ? new URL(BASE) : location;
        const proto = origin.protocol === 'https:' ? 'wss' : 'ws';
        ws = new WebSocket(
          `${proto}://${origin.host}/api/live?token=${encodeURIComponent(token)}`
        );
        ws.onopen = () => { retry = 0; onState('live'); };
        ws.onmessage = (e) => { try { onEvent(JSON.parse(e.data)); } catch (_) {} };
        ws.onclose = (e) => {
          if (closed) return;
          onState('dead');
          if (e.code === 4401) return;       // rejected - don't hammer
          retry = Math.min(retry + 1, 6);
          setTimeout(connect, 900 * retry);
        };
        ws.onerror = () => { try { ws.close(); } catch (_) {} };
      };
      connect();
      return { close() { closed = true; try { ws.close(); } catch (_) {} } };
    },
  };
})();
