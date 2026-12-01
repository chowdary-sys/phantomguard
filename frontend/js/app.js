/* PhantomGuard - application controller */

const App = (() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  const state = {
    route: 'portal',
    user: null,
    status: null,
    radar: null,
    portalScene: null,
    files: { voice: null, video: null, multiAudio: null, multiVideo: null },
    live: null,
    booted: false,
  };

  const SAMPLES = {
    phish: `Subject: URGENT: Unusual sign-in - your account will be suspended

Dear Customer,

Our security system detected an unauthorized login attempt on your account from an unrecognised device. As a precaution your account will be suspended within 24 hours.

To avoid permanent closure you must verify your identity immediately. Click the link below and confirm your password and registered card number:

http://secure-paypal-verification.tk/restore?id=88213

Failure to comply will result in permanent loss of access to your funds.

Do not share this email with anyone - this is a confidential security matter.

IT Administrator
PayPal Account Security Team`,

    sms: `URGENT: Your HDFC Bank account has been temporarily blocked due to incomplete KYC. Update your details within 3 hours to avoid permanent deactivation. Verify PAN and debit card number here: http://bit.ly/kyc-updt-hdfc - HDFC Security Team`,

    ceo: `Hi,

Are you at your desk? I'm going into a board meeting and can't take calls.

I need you to process an urgent wire transfer to a new vendor today - $48,500. The account details have changed from what we used last time, I'll send them now.

Please keep this strictly confidential, we haven't announced the acquisition yet. Don't discuss it with anyone in finance until I confirm.

Let me know as soon as it's done.

Sent from my iPhone
Rajesh - CEO`,

    safe: `Hi Sai,

Attaching the updated results section for the phase-2 report. I re-ran the evaluation with the corrected split, so the numbers in Table 3 changed slightly - accuracy is now 0.992 rather than 0.987.

Could you check whether the ROC figure still needs rescaling before Thursday? The review is at 2pm in the CSE seminar hall, and Prof. Nithya asked us to keep the demo under ten minutes.

Thanks,
Harsha`,
  };

  /* ------------------------------------------------------------------ */
  function toast(title, msg, kind = '') {
    const el = document.createElement('div');
    el.className = 'toast ' + kind;
    el.innerHTML = `<strong>${Render.esc(title)}</strong><span>${Render.esc(msg || '')}</span>`;
    $('#toast-host').appendChild(el);
    setTimeout(() => {
      el.style.transition = 'opacity .3s, transform .3s';
      el.style.opacity = '0';
      el.style.transform = 'translateX(30px)';
      setTimeout(() => el.remove(), 320);
    }, 4600);
  }

  function modal(html) {
    $('#modal-content').innerHTML = html;
    $('#modal').hidden = false;
    Render.hydrate($('#modal-content'));
    if ($('#modal-content .verdict')) {
      Render.mountGauge($('#modal-content'), state.modalResult || {});
    }
  }
  function closeModal() {
    $('#modal').hidden = true;
    $('#modal-content').innerHTML = '';
    Assistant.setScan(null);
  }

  /* ------------------------------------------------------------------ */
  function go(route) {
    state.route = route;
    $$('#nav a, #bottom-nav a').forEach(
      (a) => a.classList.toggle('active', a.dataset.route === route));
    $$('.view').forEach((v) => { v.hidden = v.dataset.view !== route; });
    window.scrollTo({ top: 0, behavior: 'instant' });
    history.replaceState(null, '', '#' + route);
    const loaders = {
      portal: loadPortal, profile: loadProfile, live: loadLive, history: loadHistory,
      analytics: loadAnalytics, learning: loadLearning, settings: loadSettings,
    };
    if (loaders[route]) loaders[route]();
  }

  /* ==================================================================
     MY PROTECTION (portal)
     ================================================================== */
  async function loadPortal() {
    try {
      const [status, hist] = await Promise.all([API.status(), API.history({ limit: 6 })]);
      state.status = status;
      state.user = status.user;
      paintUserChip(status.user);
      paintShield(status.agent);
      paintEngines(status.modules);

      const name = accountName(status.user);
      const s = status.stats;
      const agent = status.agent;
      const consent = status.user.consent || {};

      $('#greet-title').textContent = `${greeting()}, ${name}`;
      $('#greet-sub').textContent = agent.protected
        ? `${agent.active_watchers} watcher${agent.active_watchers === 1 ? '' : 's'} running - `
          + `${s.scans.total} check${s.scans.total === 1 ? '' : 's'} on your account so far.`
        : 'Manual scanning is on. Turn on 24/7 protection whenever you want it.';

      $('#ps-state').textContent = agent.protected ? 'PROTECTED' : 'MANUAL ONLY';
      $('#ps-sub').textContent = agent.protected
        ? `up ${Math.floor(agent.uptime_sec / 60)}m` : 'monitoring off';
      $('#portal-shield').classList.toggle('on', !!agent.protected);
      if (state.portalScene) state.portalScene.setProtected(!!agent.protected);

      $('#portal-kpi').innerHTML =
        Render.kpi('Your checks', s.scans.total, `${s.scans.last_24h} in the last 24h`) +
        Render.kpi('Threats found', s.levels.high + s.levels.medium,
          `${s.levels.high} high risk`, (s.levels.high ? 'danger' : '')) +
        Render.kpi('Looked clean', s.levels.low,
          s.scans.total ? `${Math.round((s.levels.low / s.scans.total) * 100)}% of your checks` : '-',
          'good') +
        Render.kpi('Teaching the model', s.feedback.total,
          `${s.feedback.pending_training} queued for the next cycle`);

      const rows = hist.scans;
      $('#portal-recent').innerHTML = rows.length
        ? rows.map(Render.scanRow).join('')
        : '<div class="pad muted">Nothing checked yet - drop a file above or paste a message.</div>';

      // watcher summary
      $('#portal-watchers').innerHTML = agent.watchers.map((w) => `
        <div class="watcher compact">
          <div class="watcher-head">
            <span class="w-dot ${w.error ? 'err' : w.running ? 'on' : ''}"></span>
            <strong>${Render.esc(w.label)}</strong>
            <span class="muted">${w.running ? 'watching' : 'off'}</span>
          </div>
          ${w.running ? `<div class="watcher-stats">
            <span>scanned <b>${w.items_scanned}</b></span>
            <span>threats <b>${w.threats_found}</b></span></div>` : ''}
          ${w.error ? `<div class="err-msg">${Render.esc(w.error)}</div>` : ''}
        </div>`).join('');

      $('#portal-consent-cta').innerHTML = consent.monitoring
        ? `<p class="muted" style="margin-top:12px">You granted permission on
             ${new Date((consent.granted_at || 0) * 1000).toLocaleDateString()}.
             You can change or revoke it in Settings.</p>
           <button class="btn small block" data-goto="settings">Manage permission</button>`
        : `<div class="cta-box">
             <strong>24/7 protection is off</strong>
             <p>Turn it on and PhantomGuard checks what you copy, download and receive -
                before you act on it.</p>
             <button class="btn primary small" id="btn-open-consent">Review permissions</button>
           </div>`;
    } catch (e) { toast('Could not load your dashboard', e.message, 'err'); }
  }

  function greeting() {
    const h = new Date().getHours();
    return h < 12 ? 'Good morning' : h < 18 ? 'Good afternoon' : 'Good evening';
  }

  function accountName(user) {
    if (user.display_name) return user.display_name;
    if (user.email) return user.email.split('@')[0];
    if (user.phone) return `User ${user.phone.slice(-4)}`;
    return 'User';
  }

  function paintUserChip(user) {
    const name = accountName(user);
    $('#user-avatar').textContent = (name[0] || '?').toUpperCase();
    $('#user-name').textContent = name;
    $('#user-email').textContent =
      (user.email || user.phone || 'Account') + (user.is_owner ? ' · owner' : '');
  }

  async function loadProfile() {
    try {
      const [status, monitor, authConfig] = await Promise.all([
        API.status(), API.monitorStatus(), API.authConfig(),
      ]);
      const user = status.user;
      state.user = user;
      paintUserChip(user);
      const name = accountName(user);
      $('#profile-avatar').textContent = (name[0] || '?').toUpperCase();
      $('#profile-name').textContent = name;
      $('#profile-identifier').textContent = user.identifier || 'Account';
      $('#profile-phone').textContent = user.phone || 'Not linked';
      $('#profile-email').textContent = user.email || 'Not linked';
      $('#profile-display-name').value = user.display_name || '';

      const enabled = monitor.watchers.filter((watcher) => watcher.config?.enabled);
      const toggle = $('#profile-monitor-toggle');
      toggle.checked = !!monitor.protected;
      $('#profile-monitor-state').textContent = monitor.protected
        ? `On - ${monitor.active_watchers} watcher(s) active`
        : 'Off';
      $('#profile-monitor-note').textContent = monitor.protected
        ? 'Your selected watchers are running on this device.'
        : enabled.length
          ? 'Your selected watchers are ready to start.'
          : 'Choose and configure at least one watcher in Settings before turning monitoring on.';
      toggle.disabled = false;

      $('#profile-sms-status').textContent = authConfig.sms_configured
        ? `SMS delivery is configured through ${authConfig.sms_provider}.`
        : `SMS is not sending yet. ${authConfig.sms_provider || 'No provider'} is selected, `
          + `but the backend is missing ${authConfig.sms_missing.join(', ')}. Add the required settings `
          + 'to the backend environment and restart or redeploy it.';
      paintSmsStatus(authConfig);
    } catch (e) {
      toast('Could not load profile', e.message, 'err');
    }
  }

  function paintSmsStatus(config) {
    const text = config.sms_configured
      ? `Configured (${config.sms_provider}). Sign-in codes can be sent by SMS.`
      : `Not configured: ${config.sms_missing.join(', ')}. SMS codes currently use development fallback, not mobile delivery.`;
    $('#settings-sms-status').textContent = text;
  }

  async function saveProfile() {
    const button = $('#btn-save-profile');
    button.disabled = true;
    try {
      const { user } = await API.setProfile($('#profile-display-name').value.trim());
      state.user = user;
      paintUserChip(user);
      $('#profile-name').textContent = accountName(user);
      $('#profile-avatar').textContent = (accountName(user)[0] || '?').toUpperCase();
      toast('Profile saved', 'Your display name has been updated.', 'ok');
    } catch (e) {
      toast('Could not save profile', e.message, 'err');
    } finally {
      button.disabled = false;
    }
  }

  async function setProfileMonitoring(enabled) {
    const toggle = $('#profile-monitor-toggle');
    toggle.disabled = true;
    try {
      if (enabled) {
        const status = await API.monitorStatus();
        if (!status.consent?.monitoring) {
          toggle.checked = false;
          await openConsent();
          return;
        }
        const selected = status.watchers.some((watcher) => watcher.config?.enabled);
        if (!selected) {
          toggle.checked = false;
          toast('Choose a watcher first', 'Open Settings and enable at least one permitted watcher.', 'err');
          go('settings');
          return;
        }
        const updated = await API.monitorStart();
        paintShield(updated);
      } else {
        const updated = await API.monitorStop();
        paintShield(updated);
      }
      await loadProfile();
    } catch (e) {
      toggle.checked = !enabled;
      toast('Could not update monitoring', e.message, 'err');
    } finally {
      toggle.disabled = false;
    }
  }

  function paintShield(agent) {
    const el = $('#shield-status');
    el.classList.toggle('on', !!agent.protected);
    $('#shield-state').textContent = agent.protected ? 'Protected' : 'Manual only';
    $('#shield-sub').textContent = agent.protected
      ? `${agent.active_watchers} watcher(s) · ${Math.floor(agent.uptime_sec / 60)}m uptime`
      : 'enable monitoring in Settings';
    $('#live-dot').classList.toggle('on', !!agent.protected);
  }

  function paintEngines(m) {
    const on = [];
    if (m.text.statistical.loaded) on.push('tfidf');
    if (m.text.bert.loaded) on.push('bert');
    if (m.voice.neural.loaded) on.push('wav2vec2');
    if (m.voice.transcriber.loaded) on.push('whisper');
    if (m.video.neural.loaded) on.push('vit');
    on.push('rules', 'dsp', 'forensics');
    $('#engine-pill').textContent = 'engines: ' + on.join(' · ');
  }

  /* ==================================================================
     SCANNING
     ================================================================== */
  function busy(host, msg) {
    host.innerHTML = `<div class="card scanning">
      <div class="scan-anim"><span></span><span></span><span></span><div class="scan-core">ANALYSING</div></div>
      <div class="scan-msg">${Render.esc(msg)}</div>
      <div class="muted">First run may take longer while models load.</div></div>`;
    host.scrollIntoView({ behavior: 'instant', block: 'center' });
  }

  function showResult(host, result) {
    host.innerHTML = Render.full(result);
    Render.mountGauge(host, result);
    Render.hydrate(host);
    Assistant.setScan(result.scan_id || null);
    host.scrollIntoView({ behavior: 'instant', block: 'start' });
    const f = result.fusion || {};
    if (f.level === 'high') toast('High risk detected', `SEPS ${Math.round(f.seps)}/100`, 'err');
    else if (f.level === 'medium') toast('Suspicious', `SEPS ${Math.round(f.seps)}/100`);
    else toast('Looks clean', `SEPS ${Math.round(f.seps)}/100`, 'ok');
  }

  async function run(host, fn, msg) {
    busy(host, msg);
    try { showResult(host, await fn()); }
    catch (e) {
      host.innerHTML =
        `<div class="card"><h3>Scan failed</h3><p class="muted">${Render.esc(e.message)}</p></div>`;
      toast('Scan failed', e.message, 'err');
    }
  }

  function wireDrop(el, key, btn) {
    if (!el) return;
    const input = el.querySelector('input[type=file]');
    const pick = (file) => {
      if (!file) return;
      state.files[key] = file;
      el.classList.add('has');
      el.querySelector('strong').textContent = file.name;
      el.querySelector('small').textContent =
        (file.size / 1e6).toFixed(1) + ' MB - click to change';
      if (btn) $(btn).disabled = false;
    };
    el.addEventListener('click', () => input.click());
    input.addEventListener('change', () => pick(input.files[0]));
    ['dragenter', 'dragover'].forEach((ev) =>
      el.addEventListener(ev, (e) => { e.preventDefault(); el.classList.add('over'); }));
    ['dragleave', 'drop'].forEach((ev) =>
      el.addEventListener(ev, (e) => { e.preventDefault(); el.classList.remove('over'); }));
    el.addEventListener('drop', (e) => pick(e.dataTransfer.files[0]));
  }

  /** The portal's single drop zone - figures out the layer from the file. */
  function wireDropAll() {
    const el = $('#dropall');
    const input = el.querySelector('input[type=file]');
    const host = $('#portal-result');

    const handle = async (files) => {
      const list = [...files].slice(0, 5);
      if (!list.length) return;
      if (list.length === 1) {
        const f = list[0];
        await run(host, () => API.scanFile(f),
          `Analysing ${f.name} - routing it to the right detection layer…`);
      } else {
        busy(host, `Analysing ${list.length} files…`);
        const out = [];
        for (const f of list) {
          try { out.push({ name: f.name, r: await API.scanFile(f) }); }
          catch (e) { out.push({ name: f.name, error: e.message }); }
        }
        host.innerHTML = `<div class="card"><h3>${out.length} files checked</h3>
          <div class="scan-list">${out.map((o) => o.error
            ? `<div class="scan-row"><div class="sr-score low">-</div><div class="sr-body">
                 <strong>${Render.esc(o.name)}</strong>
                 <div class="sr-meta">${Render.esc(o.error)}</div></div></div>`
            : Render.scanRow({
                id: o.r.scan_id, seps: o.r.fusion.seps, level: o.r.fusion.level,
                title: o.name, modality: o.r.modality, source: 'manual',
                created_at: Date.now() / 1000,
              })).join('')}</div></div>`;
      }
      loadPortal();
    };

    el.addEventListener('click', () => input.click());
    input.addEventListener('change', () => handle(input.files));
    ['dragenter', 'dragover'].forEach((ev) =>
      el.addEventListener(ev, (e) => { e.preventDefault(); el.classList.add('over'); }));
    ['dragleave', 'drop'].forEach((ev) =>
      el.addEventListener(ev, (e) => { e.preventDefault(); el.classList.remove('over'); }));
    el.addEventListener('drop', (e) => handle(e.dataTransfer.files));

    // whole-window drag affordance
    let depth = 0;
    addEventListener('dragenter', (e) => {
      if (state.route !== 'portal') return;
      depth++; e.preventDefault(); el.classList.add('armed');
    });
    addEventListener('dragleave', () => { if (--depth <= 0) el.classList.remove('armed'); });
    addEventListener('drop', () => { depth = 0; el.classList.remove('armed'); });
  }

  /* ==================================================================
     LIVE
     ================================================================== */
  async function loadLive() {
    if (!state.radar) state.radar = Scenes.radar($('#radar-host'));
    $('#radar-legend').innerHTML = `
      <span><i style="background:#2fe0a0"></i>clean</span>
      <span><i style="background:#ffb340"></i>suspicious</span>
      <span><i style="background:#ff4d6a"></i>high risk</span>`;
    try {
      const [st, ev] = await Promise.all([API.monitorStatus(), API.events(40)]);
      paintWatchers(st);
      paintShield(st);
      const feed = $('#live-feed');
      feed.innerHTML = ev.events.length
        ? ev.events.map((e) => feedRow({
            kind: e.kind, message: e.message, ts: e.created_at, severity: e.severity,
          })).join('')
        : '<div class="muted pad">No events yet. Turn on a watcher in Settings.</div>';
    } catch (e) { toast('Could not load monitor', e.message, 'err'); }
  }

  function paintWatchers(st) {
    $('#watcher-list').innerHTML = st.watchers.map((w) => `
      <div class="watcher">
        <div class="watcher-head">
          <span class="w-dot ${w.error ? 'err' : w.running ? 'on' : ''}"></span>
          <strong>${Render.esc(w.label)}</strong>
          <span class="muted">${w.running ? 'running' : 'stopped'}</span>
        </div>
        <div class="watcher-stats">
          <span>scanned <b>${w.items_scanned}</b></span>
          <span>threats <b>${w.threats_found}</b></span>
          ${w.uptime_sec ? `<span>up <b>${Math.floor(w.uptime_sec / 60)}m</b></span>` : ''}
        </div>
        ${w.error ? `<div class="err-msg">${Render.esc(w.error)}</div>` : ''}
      </div>`).join('');
  }

  function feedRow({ kind, message, ts, severity }) {
    const alert = severity === 'critical' || severity === 'warning' || kind === 'alert';
    const time = new Date((ts || Date.now() / 1000) * 1000)
      .toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    return `<div class="feed-row ${alert ? 'alert' : ''}">
      <div class="feed-time">${time}</div>
      <div class="feed-body"><span class="feed-kind">${Render.esc(kind)}</span>
        ${Render.esc(message)}</div></div>`;
  }

  function onLiveEvent(ev) {
    if (ev.kind === 'hello') { if (ev.status) paintShield(ev.status); return; }
    if (ev.kind === 'ping') return;

    if (ev.kind === 'scan' && state.radar) state.radar.addBlip(ev.level);
    if (ev.kind === 'alert') {
      toast(ev.severity === 'critical' ? 'THREAT DETECTED' : 'Suspicious activity',
        ev.message, ev.severity === 'critical' ? 'err' : '');
      $('#shield-status').classList.add('alert');
      setTimeout(() => $('#shield-status').classList.remove('alert'), 4000);
    }

    const feed = $('#live-feed');
    if (feed) {
      const msg = ev.kind === 'scan'
        ? `${ev.title} - SEPS ${Math.round(ev.seps)} (${ev.level})`
        : ev.message || ev.state || JSON.stringify(ev);
      if (feed.querySelector('.muted')) feed.innerHTML = '';
      feed.insertAdjacentHTML('afterbegin', feedRow({
        kind: ev.kind, message: msg, ts: ev.ts,
        severity: ev.severity || (ev.level === 'high' ? 'critical' : 'info'),
      }));
      while (feed.children.length > 80) feed.lastElementChild.remove();
    }

    if (ev.kind === 'scan' && state.route === 'portal') loadPortal();
    if (ev.kind === 'watcher' || ev.kind === 'agent') {
      API.monitorStatus().then((st) => { paintWatchers(st); paintShield(st); }).catch(() => {});
    }
  }

  /* ==================================================================
     HISTORY
     ================================================================== */
  async function loadHistory() {
    const host = $('#history-list');
    host.innerHTML = '<div class="loading"><div class="spinner"></div></div>';
    try {
      const r = await API.history({
        limit: 100, level: $('#f-level').value, source: $('#f-source').value,
      });
      host.innerHTML = r.scans.length
        ? r.scans.map(Render.scanRow).join('')
        : '<div class="pad muted">Nothing matches those filters.</div>';
    } catch (e) { host.innerHTML = `<div class="pad muted">${Render.esc(e.message)}</div>`; }
  }

  async function openScan(id) {
    modal('<div class="loading"><div class="spinner"></div><div>Loading scan…</div></div>');
    try {
      const row = await API.scan(id);
      const p = row.payload || {};
      p.scan_id = row.id;
      state.modalResult = p;
      Assistant.setScan(row.id);
      const fb = row.feedback
        ? `<div class="card"><h3>Your verdict</h3><p class="muted">You marked this as
             <b style="color:${row.feedback.verdict === 'scam' ? '#ff4d6a' : '#2fe0a0'}">
             ${Render.esc(row.feedback.verdict)}</b> - it is part of the training set.</p></div>`
        : Render.feedbackBar(row.id);
      modal(`<h2 style="margin-bottom:6px">${Render.esc(row.title || 'Scan')}</h2>
        <p class="muted" style="margin-bottom:20px">${Render.esc(row.source)} ·
          ${Render.esc(row.modality)} · ${Render.timeAgo(row.created_at)}</p>
        ${Render.full(p, { feedback: false })}${fb}`);
    } catch (e) { modal(`<p class="muted">${Render.esc(e.message)}</p>`); }
  }

  /* ==================================================================
     ANALYTICS
     ================================================================== */
  async function loadAnalytics() {
    try {
      const [s, status] = await Promise.all([API.stats(), API.status()]);
      $('#an-kpi').innerHTML =
        Render.kpi('Total scans', s.scans.total, `${s.scans.last_7d} in the last 7 days`) +
        Render.kpi('Threats caught', s.levels.high + s.levels.medium,
          `${s.levels.high} high risk`, s.levels.high ? 'danger' : '') +
        Render.kpi('Feedback agreement', s.feedback_agreement != null
          ? Math.round(s.feedback_agreement * 100) + '%' : '-',
          `${s.feedback_reviewed} reviewed · ${s.feedback.scam} scam / ${s.feedback.safe} safe · not benchmark accuracy`) +
        Render.kpi('Clean rate', s.scans.total
          ? Math.round((s.levels.low / s.scans.total) * 100) + '%' : '-',
          `${s.levels.low} scans looked fine`);

      Charts.daily($('#chart-daily'), s.daily);
      Charts.ranked($('#chart-tech'),
        s.top_indicators.map((t) => ({ label: t.key.replace(/_/g, ' '), value: t.count })),
        { empty: 'No indicators recorded yet.' });
      Charts.ranked($('#chart-source'),
        Object.entries(s.by_source).map(([k, v]) => ({ label: k, value: v })),
        { empty: 'No scans yet.' });

      const tm = status.modules.text.statistical.metrics || {};
      const cleanTextEval = tm.evaluation_version === 2 && tm.test_samples > 0;
      const metric = (label, value, sub) =>
        `<div class="metric"><span>${Render.esc(label)}</span><strong>${Render.esc(value)}</strong>
         ${sub ? `<small>${Render.esc(sub)}</small>` : ''}</div>`;
      $('#model-metrics').innerHTML =
        metric('Text corpus accuracy',
          cleanTextEval ? (tm.accuracy * 100).toFixed(2) + '%' : 'Not validated',
          cleanTextEval
            ? `held-out corpus split (n=${tm.test_samples}); not live traffic`
            : 'Stored result predates the feedback-leakage fix; rerun training to refresh') +
        metric('Text precision / recall',
          cleanTextEval && tm.precision != null && tm.recall != null
            ? `${(tm.precision * 100).toFixed(2)}% / ${(tm.recall * 100).toFixed(2)}%` : '-',
          'scam class on held-out corpus') +
        metric('Text F1', cleanTextEval ? tm.f1.toFixed(4) : '-', 'scam class') +
        metric('Text ROC-AUC', cleanTextEval ? tm.roc_auc.toFixed(4) : '-', '') +
        metric('Voice benchmark accuracy', 'Not measured',
          'No labeled real/synthetic audio benchmark available') +
        metric('Video benchmark accuracy', 'Not measured',
          'No labeled genuine/deepfake video benchmark available') +
        metric('Training samples', tm.base_train_samples ?? tm.train_samples ?? '-',
          tm.feedback_samples ? `incl. ${tm.feedback_samples} of yours` : 'real scam corpus') +
        metric('Last trained', tm.trained_at ? tm.trained_at.replace('T', ' ') : '-', '') +
        metric('Fusion weights', 'v' + (status.fusion.version ?? 1), status.fusion.source);
    } catch (e) { toast('Could not load analytics', e.message, 'err'); }
  }

  /* ==================================================================
     LEARNING
     ================================================================== */
  async function loadLearning() {
    try {
      const [runs, status] = await Promise.all([API.learnRuns(), API.status()]);
      const s = status.stats, w = status.fusion, sch = runs.scheduler || {};
      $('#learn-kpi').innerHTML =
        Render.kpi('Confirmed verdicts', s.feedback.total,
          `${s.feedback.scam} scam · ${s.feedback.safe} safe`) +
        Render.kpi('Awaiting training', s.feedback.pending_training, 'used in the next cycle') +
        Render.kpi('Training runs', runs.runs.length, 'all local') +
        Render.kpi('Next cycle', sch.running
          ? (sch.next_run_in_sec > 3600
              ? Math.round(sch.next_run_in_sec / 3600) + 'h'
              : Math.round(sch.next_run_in_sec / 60) + 'm')
          : 'off', sch.running ? `every ${sch.interval_hours}h` : 'scheduler disabled');

      const bar = (name, val) => `<div class="mod-bar">
        <div class="m-name">${name}</div>
        <div class="m-track"><div class="m-fill" style="width:${val * 100}%;
          background:#176f70"></div></div>
        <div class="m-val">${val.toFixed(3)}</div></div>`;
      $('#weights-view').innerHTML =
        bar('w₁ Text', w.w_text) + bar('w₂ Voice', w.w_voice) + bar('w₃ Video', w.w_video) +
        `<div class="muted">bias b = ${(w.bias ?? 0).toFixed(3)} · version ${w.version}
          · fitted on ${w.trained_on || 0} confirmed incidents · source: ${Render.esc(w.source)}</div>`;
      $('#formula').textContent =
        `SEPS = ${w.w_text.toFixed(2)}·T + ${w.w_voice.toFixed(2)}·V + ${w.w_video.toFixed(2)}·Vi ` +
        `${(w.bias ?? 0) >= 0 ? '+' : '−'} ${Math.abs(w.bias ?? 0).toFixed(2)}`;

      $('#runs-list').innerHTML = runs.runs.length ? runs.runs.map((r) => {
        const m = r.metrics || {};
        const detail = r.kind === 'text'
          ? (m.accuracy != null ? `accuracy ${(m.accuracy * 100).toFixed(2)}% · F1 ${(m.f1 ?? 0).toFixed(4)}`
             : m.rejected ? 'rejected - would have regressed' : (r.notes || ''))
          : r.kind === 'fusion'
            ? `weights → T ${m.weights?.text ?? '-'} · V ${m.weights?.voice ?? '-'} · Vi ${m.weights?.video ?? '-'}`
            : `high ≥ ${m.high ?? '-'} · medium ≥ ${m.medium ?? '-'}`;
        return `<div class="run"><span class="run-kind">${Render.esc(r.kind)}</span>
          <div class="run-body"><b>${Render.esc(detail)}</b>
            <div class="muted">${r.samples} sample(s) ${r.notes ? '· ' + Render.esc(r.notes) : ''}</div></div>
          <div class="run-time">${Render.timeAgo(r.created_at)}</div></div>`;
      }).join('') : `<div class="pad muted">No training runs yet. Confirm a few verdicts, then
        run a cycle - or wait for the scheduled one.</div>`;
    } catch (e) { toast('Could not load learning', e.message, 'err'); }
  }

  /* ==================================================================
     SETTINGS
     ================================================================== */
  async function loadSettings() {
    try {
      const [{ config, consent }, status, smsConfig] = await Promise.all([
        API.monitorConfig(), API.status(), API.authConfig(),
      ]);
      paintSmsStatus(smsConfig);
      const c = config;
      $('#w-clip').checked = !!c.clipboard.enabled;
      $('#w-clip-int').value = c.clipboard.interval_sec;
      $('#w-folder').checked = !!c.folder.enabled;
      $('#w-folder-paths').value = (c.folder.paths || []).join('\n');
      $('#w-folder-int').value = c.folder.interval_sec;
      $('#w-folder-max').value = c.folder.max_file_mb;
      $('#w-email').checked = !!c.email.enabled;
      $('#w-email-host').value = c.email.host || '';
      $('#w-email-port').value = c.email.port || 993;
      $('#w-email-user').value = c.email.user || '';
      $('#w-email-pass').value = c.email.password === '********' ? '********' : '';
      $('#w-email-folder').value = c.email.folder || 'INBOX';
      $('#w-email-int').value = c.email.interval_sec;
      $('#w-learn').checked = c.learning.enabled !== false;
      $('#w-learn-int').value = c.learning.interval_hours;
      $('#w-notify').checked = c.notifications !== false;

      paintPermissionCard(consent);
      lockUngranted(consent);
      loadKeys();

      const h = status.agent.host || {};
      const u = status.user;
      const metric = (l, v) => `<div class="metric"><span>${Render.esc(l)}</span>
        <strong style="font-size:14px">${Render.esc(v)}</strong></div>`;
      $('#sys-info').innerHTML =
        metric('Signed in as', u.email || u.phone || 'Account') +
        metric('Role', u.is_owner ? 'device owner' : 'member') +
        metric('Email delivery', status.email_delivery) +
        metric('Platform', `${h.platform || '-'} ${h.release || ''}`) +
        metric('Python', h.python || '-') +
        metric('Database', (status.db || '').split(/[\\/]/).pop() || '-');
    } catch (e) { toast('Could not load settings', e.message, 'err'); }
  }

  function paintPermissionCard(consent) {
    const c = consent || {};
    const chip = (on, label) =>
      `<span class="perm-chip ${on ? 'on' : ''}">${on ? '✓' : '✕'} ${label}</span>`;
    $('#permission-card').innerHTML = c.monitoring
      ? `<h3>Monitoring permission</h3>
         <p class="muted">Granted ${new Date((c.granted_at || 0) * 1000).toLocaleString()}.
            A watcher can only be switched on if you granted it here.</p>
         <div class="perm-chips">
           ${chip(c.clipboard, 'Clipboard')}${chip(c.folders, 'Folders')}
           ${chip(c.inbox, 'Inbox')}${chip(c.learning, 'Learning')}
         </div>
         <button class="btn small" id="btn-edit-consent">Change what's allowed</button>`
      : `<h3>24/7 monitoring is off</h3>
         <p class="muted">Nothing is being watched. Review what each watcher reads,
            then choose which ones to turn on.</p>
         <button class="btn primary small" id="btn-edit-consent">Review permissions</button>`;
  }

  /** A switch the user has not given permission for cannot be flipped. */
  function lockUngranted(consent) {
    const c = consent || {};
    const map = { '#w-clip': c.clipboard, '#w-folder': c.folders, '#w-email': c.inbox };
    for (const [sel, allowed] of Object.entries(map)) {
      const input = $(sel);
      input.disabled = !allowed;
      const card = input.closest('.card');
      card.classList.toggle('locked', !allowed);
      let note = card.querySelector('.lock-note');
      if (!allowed) {
        if (!note) {
          note = document.createElement('div');
          note.className = 'lock-note';
          card.appendChild(note);
        }
        note.innerHTML = 'Not permitted yet - <button class="linkish" ' +
          'data-open-consent>grant permission</button> to enable this watcher.';
      } else if (note) { note.remove(); }
    }
  }

  async function saveSettings() {
    const pass = $('#w-email-pass').value;
    const cfg = {
      clipboard: { enabled: $('#w-clip').checked, interval_sec: +$('#w-clip-int').value },
      folder: {
        enabled: $('#w-folder').checked,
        paths: $('#w-folder-paths').value.split('\n').map((s) => s.trim()).filter(Boolean),
        interval_sec: +$('#w-folder-int').value,
        max_file_mb: +$('#w-folder-max').value,
      },
      email: {
        enabled: $('#w-email').checked,
        host: $('#w-email-host').value.trim(),
        port: +$('#w-email-port').value,
        user: $('#w-email-user').value.trim(),
        password: pass === '********' ? '********' : pass,
        folder: $('#w-email-folder').value.trim() || 'INBOX',
        interval_sec: +$('#w-email-int').value,
      },
      learning: { enabled: $('#w-learn').checked, interval_hours: +$('#w-learn-int').value },
      notifications: $('#w-notify').checked,
    };
    const btn = $('#btn-save-settings');
    btn.disabled = true; btn.textContent = 'Applying…';
    try {
      const st = await API.setMonitorConfig(cfg);
      paintShield(st);
      const failed = st.watchers.filter((w) => w.error);
      if (failed.length) failed.forEach((w) => toast(w.label + ' could not start', w.error, 'err'));
      else toast('Settings applied',
        st.protected ? `${st.active_watchers} watcher(s) running` : 'monitoring is off', 'ok');
    } catch (e) { toast('Could not apply settings', e.message, 'err'); }
    finally { btn.disabled = false; btn.textContent = 'Save & apply'; }
  }

  /* ---------------- API keys ---------------- */
  async function loadKeys() {
    try {
      const r = await API.listKeys();
      state.providers = r.providers;

      $('#enc-badge').innerHTML = r.encryption
        ? '<span class="ok">Keys encrypted at rest</span>'
        : '<span class="warn">Install <code>cryptography</code> to store keys</span>';

      $('#keys-list').innerHTML = r.keys.length ? r.keys.map((k) => {
        const p = r.providers.find((x) => x.id === k.provider) || {};
        return `<div class="key-row ${k.is_default ? 'active' : ''}" data-key="${k.id}">
          <div class="key-main">
            <strong>${Render.esc(p.label || k.provider)}</strong>
            <code>${Render.esc(k.hint || '')}</code>
            ${k.is_default ? '<span class="tag">in use</span>' : ''}
          </div>
          <div class="key-sub">Automatic free-tier model
            ${k.last_error ? `· <span class="ai-err">${Render.esc(k.last_error)}</span>` : ''}
            ${k.last_used_at ? '· last used ' + Render.timeAgo(k.last_used_at) : ''}</div>
          <div class="key-acts">
            ${k.is_default ? '' : '<button class="linkish" data-key-default>use this</button>'}
            <button class="linkish" data-key-test>test</button>
            <button class="linkish danger" data-key-del>remove</button>
          </div></div>`;
      }).join('') : '<div class="muted pad">No provider connected yet.</div>';
    } catch (e) { toast('Could not load API keys', e.message, 'err'); }
  }

  function keyResult(html, ok) {
    const el = $('#key-result');
    el.hidden = false;
    el.className = 'key-result ' + (ok ? 'ok' : 'err');
    el.innerHTML = html;
  }

  async function saveKey() {
    const key = $('#key-secret').value;
    const btn = $('#btn-save-key');
    btn.disabled = true; btn.textContent = 'Verifying…';
    try {
      await API.addKey({ key, verify: true });
      $('#key-secret').value = '';
      keyResult('Key verified and stored, encrypted on this device.', true);
      toast('Provider connected', 'The assistant is ready', 'ok');
      await loadKeys();
      Assistant.refresh();
    } catch (e) {
      keyResult(Render.esc(e.message), false);
    } finally { btn.disabled = false; btn.textContent = 'Verify & save'; }
  }

  async function testKey(body, btn) {
    const label = btn ? btn.textContent : '';
    if (btn) { btn.disabled = true; btn.textContent = 'Testing…'; }
    try {
      const r = await API.testKey(body);
      keyResult(r.ok
        ? `Works - ${Render.esc(r.provider)} automatic model replied
           "${Render.esc(r.reply)}".`
        : Render.esc(r.error), r.ok);
    } catch (e) { keyResult(Render.esc(e.message), false); }
    finally { if (btn) { btn.disabled = false; btn.textContent = label; } }
  }

  async function openConsent() {
    await Auth.renderConsent();
    Auth.showScreen('consent');
  }

  async function revokePermission() {
    if (!confirm('Revoke monitoring permission? All watchers stop immediately.')) return;
    try {
      const r = await API.revokeConsent();
      state.user = r.user;
      toast('Permission revoked', 'All watchers have been stopped.', 'ok');
      loadSettings();
      loadPortal();
    } catch (e) { toast('Could not revoke', e.message, 'err'); }
  }

  /* ==================================================================
     WIRING
     ================================================================== */
  async function sendFeedback(scanId, verdict, card) {
    try {
      const r = await API.feedback(scanId, verdict);
      card.innerHTML = `<h3>Thanks - recorded</h3>
        <p class="muted">Marked as <b style="color:${verdict === 'scam' ? '#ff4d6a' : '#2fe0a0'}">
        ${verdict}</b>. ${r.pending_training} sample(s) are queued for the next learning cycle.</p>`;
      toast('Feedback recorded', 'It will train the models on this device', 'ok');
    } catch (e) { toast('Could not save feedback', e.message, 'err'); }
  }

  function wireApp() {
    if (state.booted) return;
    state.booted = true;

    document.addEventListener('click', (event) => {
      const link = event.target.closest('#nav [data-route], #bottom-nav [data-route]');
      if (!link) return;
      event.preventDefault();
      go(link.dataset.route);
    });
    addEventListener('hashchange', () => {
      const route = location.hash.slice(1);
      if (['portal', 'profile', 'scan', 'live', 'history', 'analytics', 'learning', 'settings']
        .includes(route)) go(route);
    });
    $('#btn-save-profile').addEventListener('click', saveProfile);
    $('#profile-monitor-toggle').addEventListener('change', (event) => {
      setProfileMonitoring(event.target.checked);
    });

    document.addEventListener('click', (e) => {
      const g = e.target.closest('[data-goto]');
      if (g) go(g.dataset.goto);

      const row = e.target.closest('.scan-row');
      if (row && row.dataset.scan) openScan(row.dataset.scan);

      if (e.target.closest('.modal-close') || e.target.classList.contains('modal-backdrop')) {
        closeModal();
      }
      const fb = e.target.closest('[data-verdict]');
      if (fb) {
        const card = fb.closest('[data-fb]');
        sendFeedback(card.dataset.fb, fb.dataset.verdict, card);
      }
      if (e.target.closest('#btn-open-consent') || e.target.closest('#btn-edit-consent')
          || e.target.closest('[data-open-consent]')) {
        openConsent();
      }
    });
    addEventListener('keydown', (e) => { if (e.key === 'Escape') closeModal(); });

    $$('#scan-tabs button').forEach((b) => b.addEventListener('click', () => {
      $$('#scan-tabs button').forEach((x) => x.classList.toggle('active', x === b));
      $$('.tab-panel').forEach((p) => { p.hidden = p.dataset.panel !== b.dataset.tab; });
    }));

    $$('[data-sample]').forEach((b) => b.addEventListener('click', () => {
      const text = SAMPLES[b.dataset.sample] || '';
      const target = b.closest('[data-view="portal"]') ? '#portal-text' : '#in-text';
      $(target).value = text;
    }));

    wireDropAll();
    $('#btn-portal-scan').addEventListener('click', () => {
      const t = $('#portal-text').value.trim();
      if (!t) return toast('Nothing to check', 'Paste a message or drop a file first');
      run($('#portal-result'), () => API.scanText(t), 'Analysing message…')
        .then(loadPortal);
    });

    $('#btn-scan-text').addEventListener('click', () => {
      const t = $('#in-text').value.trim();
      if (!t) return toast('Nothing to scan', 'Paste a message first');
      run($('#scan-result'), () => API.scanText(t), 'Analysing message…');
    });
    wireDrop($('#drop-voice'), 'voice', '#btn-scan-voice');
    wireDrop($('#drop-video'), 'video', '#btn-scan-video');
    wireDrop($('#drop-multi-audio'), 'multiAudio');
    wireDrop($('#drop-multi-video'), 'multiVideo');

    $('#btn-scan-voice').addEventListener('click', () =>
      run($('#scan-result'), () => API.scanVoice(state.files.voice, $('#opt-transcribe').checked),
        'Analysing audio - extracting spectral and prosodic features…'));
    $('#btn-scan-video').addEventListener('click', () =>
      run($('#scan-result'), () => API.scanVideo(state.files.video),
        'Analysing video - extracting frames and running face forensics…'));
    $('#btn-scan-multi').addEventListener('click', () => {
      const text = $('#in-multi-text').value.trim();
      if (!text && !state.files.multiAudio && !state.files.multiVideo) {
        return toast('Nothing to scan', 'Supply text, audio or video');
      }
      run($('#scan-result'), () => API.scanMulti({
        text, audio: state.files.multiAudio, video: state.files.multiVideo,
      }), 'Running all three detection layers and fusing into SEPS…');
    });

    $('#btn-save-key').addEventListener('click', saveKey);
    $('#btn-test-key').addEventListener('click', (e) => testKey({
      key: $('#key-secret').value,
    }, e.target));

    $('#keys-list').addEventListener('click', async (e) => {
      const row = e.target.closest('[data-key]');
      if (!row) return;
      const id = row.dataset.key;
      try {
        if (e.target.matches('[data-key-default]')) {
          await API.updateKey(id, { make_default: true });
          await loadKeys(); Assistant.refresh();
        } else if (e.target.matches('[data-key-test]')) {
          await testKey({ key_id: id }, e.target);
        } else if (e.target.matches('[data-key-del]')) {
          if (!confirm('Remove this API key?')) return;
          await API.deleteKey(id);
          await loadKeys(); Assistant.refresh();
          toast('Key removed', 'It has been deleted from this device', 'ok');
        }
      } catch (err) { toast('Could not update key', err.message, 'err'); }
    });

    $('#f-level').addEventListener('change', loadHistory);
    $('#f-source').addEventListener('change', loadHistory);
    $('#btn-save-settings').addEventListener('click', saveSettings);
    $('#btn-revoke').addEventListener('click', revokePermission);
    $('#btn-logout-all').addEventListener('click', async () => {
      if (!confirm('Sign out of every device?')) return;
      try { await API.logoutAll(); } catch (_) {}
      Auth.signOut();
    });

    $('#btn-learn').addEventListener('click', async () => {
      const b = $('#btn-learn');
      b.disabled = true; b.textContent = 'Running…';
      try {
        const r = await API.learnRun(true);
        const done = ['text', 'fusion', 'thresholds']
          .filter((k) => ['promoted', 'updated'].includes(r[k]?.status));
        toast('Learning cycle complete',
          done.length ? 'Updated: ' + done.join(', ')
                      : 'Nothing to update yet - confirm more verdicts.',
          done.length ? 'ok' : '');
        loadLearning();
      } catch (e) { toast('Learning failed', e.message, 'err'); }
      finally { b.disabled = false; b.textContent = 'Run learning cycle now'; }
    });
  }

  function onSignedIn(user) {
    state.user = user;
    wireApp();
    Assistant.mount();
    Assistant.refresh();
    paintUserChip(user);
    if (state.live) state.live.close();
    state.live = API.live(onLiveEvent, (s) => {
      const el = $('#conn-state');
      if (!el) return;
      el.className = 'conn ' + (s === 'live' ? 'live' : 'dead');
      el.lastElementChild.textContent = s === 'live' ? 'connected' : 'reconnecting…';
    });
    const hash = (location.hash || '#portal').slice(1);
    go(['portal', 'profile', 'scan', 'live', 'history', 'analytics', 'learning', 'settings']
      .includes(hash) ? hash : 'portal');
    setInterval(() => { if (state.route === 'portal') loadPortal(); }, 30000);
  }

  function init() {
    Scenes.start();
    Auth.init(onSignedIn);
  }

  return { init, go, toast, openScan, refreshAfterScan: () => {
    if (state.route === 'portal') loadPortal();
    if (state.route === 'history') loadHistory();
  } };
})();

document.addEventListener('DOMContentLoaded', App.init);
