/* PhantomGuard - application controller */

const App = (() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const MONITOR_HISTORY_KINDS = new Set([
    'agent', 'watcher_start', 'watcher_stop', 'watcher_error', 'threat', 'alert',
  ]);
  const PERMISSION_GUARDS = [
    { consent: 'clipboard', watcher: 'clipboard', input: '#scan-permission-clipboard',
      status: '#scan-permission-state-clipboard', label: 'Clipboard Guard' },
    { consent: 'folders', watcher: 'folder', input: '#scan-permission-folders',
      status: '#scan-permission-state-folder', label: 'Folder Guard' },
    { consent: 'inbox', watcher: 'email', input: '#scan-permission-inbox',
      status: '#scan-permission-state-email', label: 'Inbox Guard' },
  ];

  const ROUTES = {
    portal: { view: 'portal', title: 'My Protection', description: 'Your protection status and recent checks.' },
    profile: { view: 'profile', title: 'Profile', description: 'Your account, active sessions, and privacy permissions.' },
    scan: { view: 'scan', title: 'Scan', description: 'Analyse a message, a call recording or a video - or all three as one incident.' },
    live: { view: 'live', title: 'Live Monitoring', description: 'Choose when your permitted watchers are active.' },
    history: { view: 'history', title: 'Activity History', description: 'Scans and live-monitoring events together, with their recorded times.' },
    analytics: { view: 'analytics', title: 'Analytics', description: 'What is being detected, and how the system is performing.' },
    learning: { view: 'learning', title: 'Continuous Learning', description: 'Learn practical ways to recognise social-engineering attempts and verify requests.' },
    settings: { view: 'settings', title: 'Settings', description: 'Each watcher is opt-in. Configure permitted sources and privacy controls.' },
    'text-message-detection': {
      view: 'scan', tab: 'text', title: 'Text & Message Detection',
      description: 'Check messages and email for manipulation signals, suspicious links, and other indicators.',
    },
    'image-scam-detection': {
      view: 'scan', tab: 'video', title: 'Image Scam Detection',
      description: 'Upload an image for analysis with the existing image and video detection layer.',
    },
    'voice-scam-detection': {
      view: 'scan', tab: 'voice', title: 'Voice Scam Detection',
      description: 'Analyse an audio recording and review the acoustic signals and spoken-content findings.',
    },
    'video-deepfake-detection': {
      view: 'scan', tab: 'video', title: 'Video & Deepfake Detection',
      description: 'Upload a video for frame-level checks and review the available forensic indicators.',
    },
    'document-scanner': {
      view: 'scan', tab: 'text', title: 'Document Scanner',
      description: 'Analyse supported text-based documents without opening or executing them.',
    },
    'website-url-scanner': {
      view: 'scan', tab: 'text', title: 'Website & URL Scanner',
      description: 'Check a URL using the existing text and link-forensics analysis; the link is not visited.',
    },
    'live-center': {
      view: 'live', title: 'Live Monitoring Center',
      description: 'View your monitoring status, permitted sources, recent events, and controls.',
    },
    'threat-alerts': {
      view: 'live', title: 'Real-Time Threat Alerts',
      description: 'Review threat notifications recorded by your monitoring activity.',
      focus: '#live-threat-alerts',
    },
    'agent-status': {
      view: 'live', title: 'Monitoring Agent Status',
      description: 'Check which monitoring agents are running and whether a source needs attention.',
      focus: '#watcher-list',
    },
    'threat-analytics': {
      view: 'analytics', title: 'Threat Analytics',
      description: 'Explore scan totals, risk levels, channels, and available time-based statistics.',
    },
    'ai-threat-intelligence': { view: 'intelligence' },
    'scan-history': {
      view: 'history', title: 'Scan History',
      description: 'Search previous scans, filter by risk or source, and open a saved scan report.',
      historyKind: 'scans',
    },
    'threat-reports': { view: 'reports' },
    'learning-center': {
      view: 'learning', title: 'Security Learning Center',
      description: 'Learn practical ways to recognise social-engineering attempts and verify requests.',
    },
    'scam-tutorials': {
      view: 'learning', title: 'Scam Awareness Tutorials',
      description: 'Explore short guides to message manipulation, synthetic media, and safer decisions.',
      focus: '#learning-library-title',
    },
    'security-quiz': {
      view: 'learning', title: 'Security Quiz',
      description: 'Practise how to respond to suspicious and high-pressure requests.',
      focus: '#learning-quiz-title',
    },
    'profile-devices': {
      view: 'profile', title: 'Profile & Devices',
      description: 'Manage your account details, active sign-in sessions, and privacy permissions.',
    },
    'settings-privacy': {
      view: 'settings', title: 'Settings & Privacy',
      description: 'Control which sources PhantomGuard may monitor and how those guards are configured.',
    },
    'help-support': { view: 'support' },
  };

  const state = {
    route: 'portal',
    view: 'portal',
    user: null,
    status: null,
    monitorStatus: null,
    monitorConsent: null,
    portalScene: null,
    files: { voice: null, video: null, multiAudio: null, multiVideo: null },
    live: null,
    profileLink: null,
    historyEntries: null,
    historyRequest: 0,
    historyVisible: 25,
    historyRefreshTimer: null,
    contentScrollTimer: null,
    contentScrollActive: false,
    historyRenderPending: false,
    historyPendingPreserve: false,
    liveHistoryRenderPending: false,
    liveHistoryRequest: 0,
    liveHistoryLoaded: false,
    reportScans: [],
    reportPayload: null,
    reportRequest: 0,
    documentFile: null,
    liveHistoryTimer: null,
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
  }

  /* ------------------------------------------------------------------ */
  function go(route) {
    const config = ROUTES[route] || ROUTES.portal;
    state.route = route;
    state.view = config.view;
    $$('#nav a').forEach((a) => a.classList.toggle('active', a.dataset.route === route));
    $$('#bottom-nav a').forEach(
      (a) => a.classList.toggle('active', a.dataset.route === config.view));
    const activeNavLink = $$('#nav a').find((a) => a.dataset.route === route);
    if (activeNavLink) {
      const group = activeNavLink.closest('.nav-group');
      if (group) group.open = true;
      activeNavLink.scrollIntoView({ block: 'nearest' });
    }
    closeMobileNav();
    $$('.view').forEach((v) => { v.hidden = v.dataset.view !== config.view; });
    window.scrollTo({ top: 0, behavior: 'instant' });
    history.replaceState(null, '', '#' + route);
    const view = $(`.view[data-view="${config.view}"]`);
    const heading = view?.querySelector('.view-head h2');
    const description = view?.querySelector('.view-head p');
    if (config.title && heading) heading.textContent = config.title;
    if (config.description && description) description.textContent = config.description;
    if (config.view === 'history') $('#f-kind').value = config.historyKind || 'all';
    if (config.view === 'scan') {
      if (config.tab) {
        $$('#scan-tabs button').forEach((button) =>
          button.classList.toggle('active', button.dataset.tab === config.tab));
        $$('.tab-panel').forEach((panel) => { panel.hidden = panel.dataset.panel !== config.tab; });
      }
      updateScanRoutePanels(route);
    }
    const loaders = {
      portal: loadPortal, profile: loadProfile, scan: loadScan, live: loadLive,
      history: loadHistory, analytics: loadAnalytics, learning: loadLearning,
      settings: loadSettings, reports: loadReports,
    };
    if (loaders[config.view]) loaders[config.view]();
    if (config.focus) {
      requestAnimationFrame(() =>
        $(config.focus, view)?.scrollIntoView({ behavior: 'smooth', block: 'start' }));
    }
  }

  function closeMobileNav() {
    $('#sidebar').classList.remove('open');
    $('#mobile-nav-toggle').setAttribute('aria-expanded', 'false');
  }

  function updateScanRoutePanels(route) {
    const isDocument = route === 'document-scanner';
    const isUrl = route === 'website-url-scanner';
    $('#text-scan-card').hidden = isDocument || isUrl;
    $('#document-scan-card').hidden = !isDocument;
    $('#url-scan-card').hidden = !isUrl;
  }

  function goToScanPermissions() {
    go('scan');
    requestAnimationFrame(() => {
      $('#scan-permissions').scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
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
      const [status, monitor, authConfig, account] = await Promise.all([
        API.status(), API.monitorStatus(), API.authConfig(), API.me(),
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
      $('#profile-password-note').textContent = user.has_password
        ? 'Password sign-in is enabled. Enter your current password to change it.'
        : 'No password is set. Choose one to enable sign-in without email or SMS delivery.';
      $('#profile-current-password-field').hidden = !user.has_password;
      $('#profile-current-password').value = '';
      $('#profile-new-password').value = '';
      $('#profile-confirm-password').value = '';
      $('#profile-link-email').textContent = user.email || 'Not linked';
      $('#profile-link-phone').textContent = user.phone || 'Not linked';
      const questions = authConfig.security_questions || [];
      const securityQuestion = account.user?.security_question_id || '';
      const securitySelect = $('#profile-security-question');
      securitySelect.replaceChildren(new Option('Choose a question', ''));
      questions.forEach((question) => {
        securitySelect.add(new Option(question.label, question.id));
      });
      securitySelect.value = securityQuestion;
      $('#profile-security-state').textContent = securityQuestion
        ? 'Security-question sign-in is enabled. You can update the question and answer here.'
        : 'Not set up yet. Add a question and answer to enable sign-in without a code.';
      $('#profile-security-answer').value = '';
      $('#profile-security-confirm').value = '';
      const missingChannel = !user.email ? 'email' : !user.phone ? 'sms' : null;
      $('#profile-link-form').hidden = !missingChannel;
      $('#profile-link-complete').hidden = !!missingChannel;
      if (!state.profileLink && missingChannel) {
        $('#profile-link-channel').value = missingChannel;
      }
      updateProfileLinkFields();
      paintProfileSessions(account.sessions || []);

      paintMonitoringControls(monitor);

    } catch (e) {
      toast('Could not load profile', e.message, 'err');
    }
  }

  function paintMonitoringControls(monitor) {
    const watchers = monitor.watchers || [];
    const enabled = watchers.filter((watcher) => watcher.config?.enabled);
    const toggles = [
      '#profile-monitor-toggle', '#settings-monitor-toggle',
    ];
    toggles.forEach((selector) => {
      const toggle = $(selector);
      toggle.checked = !!monitor.protected;
      toggle.disabled = false;
    });
    $('#live-monitor-on').hidden = !!monitor.protected;
    $('#live-monitor-off').hidden = !monitor.protected;
    $('#profile-monitor-state').textContent = monitor.protected
      ? `On - ${monitor.active_watchers} watcher(s) active`
      : 'Off';
    $('#profile-monitor-note').textContent = monitor.protected
      ? 'Your selected watchers are running on this device.'
      : enabled.length
        ? 'Your selected watchers are ready to start.'
        : 'Choose and configure at least one watcher in Settings before turning monitoring on.';
    $('#settings-monitor-state').textContent = monitor.protected
      ? `On - ${monitor.active_watchers} watcher(s) active`
      : 'Off';
    $('#settings-monitor-note').textContent = monitor.protected
      ? 'Your permitted watchers are running on this device.'
      : enabled.length
        ? 'Your selected watchers are ready. Turn monitoring on when you are ready.'
        : 'Enable and configure a permitted watcher below before turning monitoring on.';
    $('#live-monitor-state').textContent = monitor.protected
      ? `On · ${monitor.active_watchers} watcher${monitor.active_watchers === 1 ? '' : 's'} active`
      : 'Off';
    $('#live-monitor-note').textContent = monitor.protected
      ? 'Your selected, permitted sources are being checked on this device.'
      : enabled.length
        ? 'Your sources are ready. Turn monitoring on whenever you are ready.'
        : 'Choose and permit at least one guard in Scan before turning monitoring on.';
  }

  function updateProfileLinkFields() {
    const channel = $('#profile-link-channel').value;
    const email = channel === 'email';
    const input = $('#profile-link-destination');
    input.type = email ? 'email' : 'tel';
    input.autocomplete = email ? 'email' : 'tel';
    input.placeholder = email ? 'you@example.com' : '+91 98765 43210';
    $('#profile-link-label').textContent = email ? 'Email address' : 'Mobile number';
    const pending = !!state.profileLink;
    $('#profile-link-channel').disabled = pending;
    input.disabled = pending;
    $('#btn-profile-link-send').disabled = pending;
  }

  function paintProfileSessions(sessions) {
    const active = sessions.filter((session) => session.expires_at * 1000 > Date.now());
    $('#profile-session-summary').textContent =
      `${active.length} active session${active.length === 1 ? '' : 's'} for this account.`;
    $('#profile-sessions').innerHTML = active.length
      ? active.slice(0, 5).map((session) => `
          <div class="profile-session">
            <strong>${Render.esc((session.user_agent || 'Unknown device').slice(0, 110))}</strong>
            <small>Last active ${Render.timeAgo(session.last_seen || session.created_at)}</small>
            <time>${new Date(session.created_at * 1000).toLocaleDateString()}</time>
          </div>`).join('')
      : '<p class="muted">No active sessions found.</p>';
  }

  async function sendProfileLinkCode() {
    const channel = $('#profile-link-channel').value;
    const destination = $('#profile-link-destination').value.trim();
    if (!destination) {
      return toast('Enter a sign-in method', 'Add an email address or mobile number first.', 'err');
    }
    const button = $('#btn-profile-link-send');
    button.disabled = true;
    try {
      const result = await API.linkIdentifier(destination, channel);
      state.profileLink = { destination, channel };
      $('#profile-link-verify').hidden = false;
      $('#profile-link-code').value = '';
      updateProfileLinkFields();
      const note = result.delivered
        ? `A verification code was sent to ${result.masked}.`
        : (result.note || `Delivery is not configured (${result.delivery}).`);
      $('#profile-link-note').textContent = note;
      const localHost = ['localhost', '127.0.0.1', '[::1]', '::1']
        .includes(location.hostname);
      if (result.dev_code && localHost) {
        $('#profile-link-note').textContent += ` Local development code: ${result.dev_code}`;
      }
      $('#profile-link-code').focus();
    } catch (e) {
      toast('Could not send verification code', e.message, 'err');
    } finally {
      if (!state.profileLink) button.disabled = false;
    }
  }

  async function verifyProfileLink() {
    const pending = state.profileLink;
    const code = $('#profile-link-code').value.replace(/\D/g, '');
    if (!pending) return toast('Request a code first', 'Verify the new email or phone number.', 'err');
    if (code.length !== 6) return toast('Enter the full code', 'Use all six digits.', 'err');
    const button = $('#btn-profile-link-verify');
    button.disabled = true;
    try {
      await API.linkIdentifier(pending.destination, pending.channel, code);
      state.profileLink = null;
      $('#profile-link-verify').hidden = true;
      $('#profile-link-note').textContent = 'Sign-in method linked successfully.';
      $('#profile-link-destination').value = '';
      $('#profile-link-code').value = '';
      await loadProfile();
      toast('Sign-in method linked', 'You can now use it to receive a login code.', 'ok');
    } catch (e) {
      toast('Could not verify sign-in method', e.message, 'err');
    } finally {
      button.disabled = false;
    }
  }

  function cancelProfileLink() {
    state.profileLink = null;
    $('#profile-link-verify').hidden = true;
    $('#profile-link-note').textContent = '';
    $('#profile-link-code').value = '';
    updateProfileLinkFields();
  }

  async function saveSecurityQuestion() {
    const questionId = $('#profile-security-question').value;
    const answer = $('#profile-security-answer').value;
    const confirmation = $('#profile-security-confirm').value;
    if (!questionId) {
      return toast('Choose a security question', 'Select the question you will use at sign-in.', 'err');
    }
    if (answer.trim().length < 8) {
      return toast('Answer is too short', 'Use at least 8 characters and choose a unique answer.', 'err');
    }
    if (answer !== confirmation) {
      return toast('Answers do not match', 'Enter the same answer in both fields.', 'err');
    }

    const button = $('#btn-save-security-question');
    button.disabled = true;
    button.textContent = 'Saving…';
    try {
      const result = await API.setSecurityQuestion(questionId, answer);
      $('#profile-security-question').value = result.user.security_question_id || questionId;
      $('#profile-security-answer').value = '';
      $('#profile-security-confirm').value = '';
      $('#profile-security-state').textContent =
        'Security-question sign-in is enabled. Your answer is stored as a salted hash.';
      toast('Security question saved', 'You can use it as an alternative to your password.', 'ok');
    } catch (e) {
      toast('Could not save security question', e.message, 'err');
    } finally {
      button.disabled = false;
      button.textContent = 'Save security question';
    }
  }

  async function savePassword() {
    const current = $('#profile-current-password').value;
    const next = $('#profile-new-password').value;
    const confirmation = $('#profile-confirm-password').value;
    if (next.length < 12 || next.length > 256) {
      return toast('Password is too short', 'Use 12 to 256 characters.', 'err');
    }
    if (next !== confirmation) {
      return toast('Passwords do not match', 'Enter the new password twice.', 'err');
    }

    const button = $('#btn-save-password');
    button.disabled = true;
    button.textContent = 'Saving…';
    try {
      await API.setPassword(current, next);
      $('#profile-current-password').value = '';
      $('#profile-new-password').value = '';
      $('#profile-confirm-password').value = '';
      $('#profile-current-password-field').hidden = false;
      $('#profile-password-note').textContent =
        'Password sign-in is enabled. Enter your current password to change it.';
      toast('Password saved', 'You can now sign in without email or SMS delivery.', 'ok');
    } catch (e) {
      toast('Could not save password', e.message, 'err');
    } finally {
      button.disabled = false;
      button.textContent = 'Save password';
    }
  }

  async function signOutEverywhere() {
    if (!confirm('Sign out of every device?')) return;
    try { await API.logoutAll(); } catch (_) {}
    Auth.signOut();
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
    const toggles = [$('#profile-monitor-toggle'), $('#settings-monitor-toggle')];
    const buttons = [$('#live-monitor-on'), $('#live-monitor-off')];
    [...toggles, ...buttons].forEach((control) => { control.disabled = true; });
    try {
      if (enabled) {
        const status = await API.monitorStatus();
        if (!status.consent?.monitoring) {
          toggles.forEach((toggle) => { toggle.checked = false; });
          toast('Permission needed', 'Choose the guards you want in Scan → Monitoring permissions.', 'err');
          goToScanPermissions();
          return;
        }
        const selected = status.watchers.some((watcher) => watcher.config?.enabled);
        if (!selected) {
          toggles.forEach((toggle) => { toggle.checked = false; });
          toast('Choose a guard first', 'Select and permit at least one guard in Scan → Monitoring permissions.', 'err');
          goToScanPermissions();
          return;
        }
        const updated = await API.monitorStart();
        paintShield(updated);
      } else {
        const updated = await API.monitorStop();
        paintShield(updated);
      }
      await Promise.all([loadProfile(), loadSettings()]);
    } catch (e) {
      toggles.forEach((toggle) => { toggle.checked = !enabled; });
      toast('Could not update monitoring', e.message, 'err');
    } finally {
      [...toggles, ...buttons].forEach((control) => { control.disabled = false; });
    }
  }

  function paintShield(agent) {
    const el = $('#shield-status');
    el.classList.toggle('on', !!agent.protected);
    $('#shield-state').textContent = agent.protected ? 'Protected' : 'Manual only';
    $('#shield-sub').textContent = agent.protected
      ? `${agent.active_watchers} watcher(s) · ${Math.floor(agent.uptime_sec / 60)}m uptime`
      : 'enable monitoring in Settings';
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
     SCAN PERMISSIONS
     ================================================================== */
  async function loadScan() {
    try {
      const [monitor, response] = await Promise.all([
        API.monitorStatus(), API.monitorConfig(),
      ]);
      state.monitorStatus = monitor;
      paintMonitoringControls(monitor);
      paintScanPermissions(monitor, response.config, response.consent || monitor.consent);
    } catch (e) {
      toast('Could not load guard permissions', e.message, 'err');
    }
  }

  function paintScanPermissions(monitor, config, consent = {}) {
    state.monitorConsent = consent || {};
    for (const guard of PERMISSION_GUARDS) {
      const allowed = !!state.monitorConsent[guard.consent];
      const watcher = (monitor.watchers || [])
        .find((item) => item.key === guard.watcher);
      const checkbox = $(guard.input);
      checkbox.checked = allowed;

      const email = config?.email || {};
      const inboxReady = !!(email.host && email.user && email.password);
      const status = watcher?.error
        ? `Needs attention: ${watcher.error}`
        : watcher?.running
          ? 'Running'
          : !allowed
            ? 'Permission not granted'
            : guard.watcher === 'email' && !inboxReady
              ? 'Needs IMAP setup in Settings'
              : 'Permitted · stopped';
      const statusEl = $(guard.status);
      statusEl.textContent = status;
      statusEl.classList.toggle('running', !!watcher?.running);
      statusEl.classList.toggle('guard-error', !!watcher?.error);
    }

    const selected = PERMISSION_GUARDS.some((guard) => $(guard.input).checked);
    const running = (monitor.watchers || []).filter((watcher) => watcher.running).length;
    const saveButton = $('#btn-save-scan-permissions');
    saveButton.disabled = !selected;
    saveButton.textContent = selected
      ? 'Grant permission & start selected guards'
      : 'Select at least one guard';
    $('#btn-revoke-scan-permissions').disabled =
      !state.monitorConsent.monitoring && !monitor.protected;
    $('#scan-permission-summary').textContent = running
      ? `${running} guard${running === 1 ? '' : 's'} running`
      : state.monitorConsent.monitoring ? 'Permission granted · monitoring stopped' : 'No guards permitted';
    const email = config?.email || {};
    $('#scan-permission-message').textContent =
      state.monitorConsent.inbox && !(email.host && email.user && email.password)
      ? 'Inbox permission is saved, but Inbox Guard needs a host, username, and app password in Settings before it can start.'
      : 'Saving grants permission and starts only the selected, configured guards.';
  }

  async function saveScanPermissions() {
    const button = $('#btn-save-scan-permissions');
    const grants = {
      monitoring: true,
      clipboard: $('#scan-permission-clipboard').checked,
      folders: $('#scan-permission-folders').checked,
      inbox: $('#scan-permission-inbox').checked,
      learning: state.monitorConsent?.learning ?? true,
    };
    if (!grants.clipboard && !grants.folders && !grants.inbox) return;

    button.disabled = true;
    button.textContent = 'Applying permissions…';
    try {
      const result = await API.grantConsent(grants);
      state.user = result.user;
      await loadScan();
      (result.notes || []).forEach((note) => toast('Guard setup', note));
      const active = result.agent?.active_watchers || 0;
      toast(active ? 'Monitoring started' : 'Permissions saved',
        active ? `${active} selected guard(s) are running.`
          : 'No selected guard is running yet; check each guard status and Settings.',
        active ? 'ok' : '');
      if (state.view === 'live') await loadLive();
    } catch (e) {
      toast('Could not apply guard permissions', e.message, 'err');
    } finally {
      const selected = PERMISSION_GUARDS.some((guard) => $(guard.input).checked);
      button.disabled = !selected;
      button.textContent = selected
        ? 'Grant permission & start selected guards'
        : 'Select at least one guard';
    }
  }

  async function revokeScanPermissions() {
    if (!confirm('Stop all guards and revoke every monitoring permission?')) return;
    const button = $('#btn-revoke-scan-permissions');
    button.disabled = true;
    try {
      const result = await API.revokeConsent();
      state.user = result.user;
      await Promise.all([loadScan(), loadProfile(), loadSettings()]);
      toast('Permissions revoked', 'All monitoring guards have been stopped.', 'ok');
      if (state.view === 'live') await loadLive();
    } catch (e) {
      toast('Could not revoke permissions', e.message, 'err');
    } finally {
      button.disabled =
        !state.monitorConsent?.monitoring && !state.monitorStatus?.protected;
    }
  }

  /* ==================================================================
     LIVE
     ================================================================== */
  async function loadLive() {
    try {
      const [st] = await Promise.all([API.monitorStatus(), loadLiveHistory()]);
      paintMonitoringControls(st);
      paintWatchers(st);
      paintShield(st);
    } catch (e) { toast('Could not load monitor', e.message, 'err'); }
  }

  async function loadLiveHistory() {
    const host = $('#live-history-list');
    const alertHost = $('#live-threat-alert-list');
    const request = ++state.liveHistoryRequest;
    if (!state.liveHistoryLoaded) {
      host.innerHTML = '<div class="loading"><div class="spinner"></div></div>';
      alertHost.innerHTML = '<div class="loading"><div class="spinner"></div></div>';
    }
    try {
      const [scanResponse, eventResponse] = await Promise.all([
        API.history({ limit: 200 }), API.events(200),
      ]);
      if (request !== state.liveHistoryRequest) return;
      if (state.view === 'live' && state.contentScrollActive) {
        state.liveHistoryRenderPending = true;
        return;
      }
      const entries = [
        ...(scanResponse.scans || [])
          .filter((scan) => scan.source !== 'manual')
          .map((scan) => ({ type: 'scan', timestamp: scan.created_at, scan })),
        ...(eventResponse.events || [])
          .filter((event) => MONITOR_HISTORY_KINDS.has(event.kind))
          .map((event) => ({ type: 'monitor', timestamp: event.created_at, event })),
      ].filter((entry) => {
        const selected = $('#live-history-source').value;
        if (!selected) return true;
        const source = entry.type === 'scan'
          ? entry.scan.source
          : entry.event.watcher;
        return source === selected;
      }).sort((a, b) => b.timestamp - a.timestamp);
      host.innerHTML = entries.length
        ? entries.map(historyEntry).join('')
        : '<div class="pad muted">No live monitoring activity matches this guard yet.</div>';
      const alerts = (eventResponse.events || [])
        .filter((event) => ['threat', 'alert'].includes(event.kind))
        .sort((a, b) => b.created_at - a.created_at);
      alertHost.innerHTML = alerts.length
        ? alerts.map((event) => historyEntry({
          type: 'monitor', timestamp: event.created_at, event,
        })).join('')
        : '<div class="pad muted">No recorded threat alerts yet.</div>';
      state.liveHistoryLoaded = true;
    } catch (e) {
      if (request !== state.liveHistoryRequest) return;
      if (!state.liveHistoryLoaded) {
        host.innerHTML = `<div class="pad muted">${Render.esc(e.message)}</div>`;
        alertHost.innerHTML = `<div class="pad muted">${Render.esc(e.message)}</div>`;
      } else {
        toast('Could not refresh monitoring activity', e.message, 'err');
      }
    }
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

  function onLiveEvent(ev) {
    if (ev.kind === 'hello') { if (ev.status) paintShield(ev.status); return; }
    if (ev.kind === 'ping') return;

    if (ev.kind === 'alert') {
      toast(ev.severity === 'critical' ? 'THREAT DETECTED' : 'Suspicious activity',
        ev.message, ev.severity === 'critical' ? 'err' : '');
      $('#shield-status').classList.add('alert');
      setTimeout(() => $('#shield-status').classList.remove('alert'), 4000);
    }

    if (ev.kind === 'scan' && state.view === 'portal') loadPortal();
    if (state.view === 'history' &&
        ['scan', 'alert', 'watcher', 'agent', 'feedback', 'threat',
          'watcher_start', 'watcher_stop', 'watcher_error'].includes(ev.kind)) {
      scheduleHistoryRefresh();
    }
    if (state.view === 'live' &&
        ['scan', 'alert', 'watcher', 'agent', 'threat',
          'watcher_start', 'watcher_stop', 'watcher_error'].includes(ev.kind)) {
      scheduleLiveHistoryRefresh();
    }
    if (['watcher', 'agent'].includes(ev.kind) && state.view === 'live') {
      API.monitorStatus().then((st) => {
        paintMonitoringControls(st);
        paintWatchers(st);
        paintShield(st);
      }).catch(() => {});
    }
  }

  function scheduleHistoryRefresh() {
    clearTimeout(state.historyRefreshTimer);
    state.historyRefreshTimer = setTimeout(() => loadHistory({ preservePosition: true }), 450);
  }

  function scheduleLiveHistoryRefresh() {
    clearTimeout(state.liveHistoryTimer);
    state.liveHistoryTimer = setTimeout(() => loadLiveHistory(), 450);
  }

  /* ==================================================================
     HISTORY
     ================================================================== */
  async function loadHistory({ preservePosition = false } = {}) {
    const host = $('#history-list');
    const request = ++state.historyRequest;
    if (!state.historyEntries) {
      host.innerHTML = '<div class="loading"><div class="spinner"></div></div>';
    }
    try {
      const [scanResponse, eventResponse] = await Promise.all([
        API.history({ limit: 200 }), API.events(200),
      ]);
      if (request !== state.historyRequest) return;
      state.historyEntries = [
        ...(scanResponse.scans || [])
          .map((scan) => ({ type: 'scan', timestamp: scan.created_at, scan })),
        ...(eventResponse.events || [])
          .filter((event) => MONITOR_HISTORY_KINDS.has(event.kind))
          .map((event) => ({ type: 'monitor', timestamp: event.created_at, event })),
      ].sort((a, b) => b.timestamp - a.timestamp);
      renderHistory({ preservePosition });
    } catch (e) {
      if (request !== state.historyRequest) return;
      if (!state.historyEntries) {
        host.innerHTML = `<div class="pad muted">${Render.esc(e.message)}</div>`;
        $('#history-count').textContent = '';
      } else {
        toast('Could not refresh activity history', e.message, 'err');
      }
    }
  }

  function renderHistory({ preservePosition = false } = {}) {
    if (!state.historyEntries) return;
    if (state.view === 'history' && state.contentScrollActive) {
      state.historyRenderPending = true;
      state.historyPendingPreserve ||= preservePosition;
      return;
    }
    const host = $('#history-list');
    const anchor = preservePosition
      ? [...host.querySelectorAll('[data-history-key]')].find((entry) => {
        const rect = entry.getBoundingClientRect();
        return rect.bottom > 0 && rect.top < window.innerHeight;
      })
      : null;
    const anchorKey = anchor?.dataset.historyKey;
    const anchorTop = anchor?.getBoundingClientRect().top;
    const kind = $('#f-kind').value;
    const level = $('#f-level').value;
    const source = $('#f-source').value;
    const query = $('#history-search').value.trim().toLocaleLowerCase();
    const filtered = state.historyEntries.filter((entry) => {
      if (kind === 'scans' && entry.type !== 'scan') return false;
      if (kind === 'monitoring' && entry.type === 'scan' &&
          entry.scan.source === 'manual') return false;
      if (entry.type === 'scan') {
        if (level && entry.scan.level !== level) return false;
        if (source && entry.scan.source !== source) return false;
      } else {
        const eventLevel = entry.event.severity === 'critical' ? 'high'
          : entry.event.severity === 'warning' ? 'medium' : 'low';
        if (level && eventLevel !== level) return false;
        if (source && entry.event.watcher !== source) return false;
      }
      if (query) {
        const searchable = entry.type === 'scan'
          ? [entry.scan.title, entry.scan.excerpt, entry.scan.modality,
            entry.scan.source, entry.scan.level]
          : [entry.event.message, entry.event.kind, entry.event.watcher,
            entry.event.severity];
        if (!searchable.some((value) => String(value || '').toLocaleLowerCase().includes(query))) {
          return false;
        }
      }
      return true;
    });
    if (anchorKey) {
      const anchorIndex = filtered.findIndex((entry) => historyEntryKey(entry) === anchorKey);
      if (anchorIndex >= state.historyVisible) state.historyVisible = anchorIndex + 1;
    }
    const visible = filtered.slice(0, state.historyVisible);
    host.innerHTML = visible.length
      ? visible.map(historyEntry).join('')
      : '<div class="pad muted">Nothing matches those filters. Try a different search or filter.</div>';
    if (anchorKey) {
      const restored = [...host.querySelectorAll('[data-history-key]')]
        .find((entry) => entry.dataset.historyKey === anchorKey);
      if (restored) window.scrollBy({ top: restored.getBoundingClientRect().top - anchorTop, behavior: 'instant' });
    }
    $('#history-count').textContent = filtered.length
      ? `Showing ${visible.length} of ${filtered.length} matching records`
      : 'No matching records';
    $('#history-more').hidden = visible.length >= filtered.length;
  }

  function historyEntryKey(entry) {
    if (entry.type === 'scan') return `scan:${entry.scan.id}`;
    const event = entry.event;
    return `event:${event.id || `${entry.timestamp}:${event.kind}:${event.watcher || ''}`}`;
  }

  function historyEntry(entry) {
    const date = new Date(entry.timestamp * 1000);
    const iso = Number.isNaN(date.getTime()) ? '' : date.toISOString();
    const time = Number.isNaN(date.getTime())
      ? 'Time unavailable'
      : date.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
    if (entry.type === 'scan') {
      const scan = entry.scan;
      const level = ['high', 'medium', 'low'].includes(scan.level) ? scan.level : 'low';
      const feedback = scan.feedback
        ? `<span class="tag fb-${Render.esc(scan.feedback.verdict)}">you: ${Render.esc(scan.feedback.verdict)}</span>`
        : '';
      return `<button class="history-entry history-scan scan-row" type="button"
        data-history-key="scan:${Render.esc(scan.id)}" data-scan="${Render.esc(scan.id)}">
        <span class="history-marker ${Render.esc(level)}">SCAN</span>
        <span class="history-entry-body">
          <strong>${Render.esc(scan.title || scan.excerpt || 'Untitled scan')}</strong>
          <span class="history-entry-meta"><span class="tag">${Render.esc(scan.modality)}</span>
            <span class="tag">${Render.esc(scan.source)}</span>${feedback}</span>
        </span>
        <span class="history-entry-side"><span class="sr-score ${Render.esc(level)}">${scan.seps != null ? Math.round(scan.seps) : '-'}</span>
          <time ${iso ? `datetime="${Render.esc(iso)}"` : ''}>${Render.esc(time)}</time></span>
      </button>`;
    }
    const event = entry.event;
    const severity = ['critical', 'warning'].includes(event.severity) ? ' alert' : '';
    const source = event.watcher ? event.watcher.replace(/_/g, ' ') : event.kind.replace(/_/g, ' ');
    return `<article class="history-entry history-monitor${severity}"
      data-history-key="${Render.esc(historyEntryKey(entry))}">
      <span class="history-marker monitor">LIVE</span>
      <span class="history-entry-body">
        <strong>${Render.esc(event.message || 'Monitoring event')}</strong>
        <span class="history-entry-meta"><span class="tag">${Render.esc(source)}</span>
          <span class="tag">${Render.esc(event.kind.replace(/_/g, ' '))}</span></span>
      </span>
      <time ${iso ? `datetime="${Render.esc(iso)}"` : ''}>${Render.esc(time)}</time>
    </article>`;
  }

  async function openScan(id) {
    modal('<div class="loading"><div class="spinner"></div><div>Loading scan…</div></div>');
    try {
      const row = await API.scan(id);
      const p = row.payload || {};
      p.scan_id = row.id;
      state.modalResult = p;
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
        Render.kpi('Total scans', s.scans.total, 'all saved scans') +
        Render.kpi('Scans this week', s.scans.last_7d, 'last 7 days') +
        Render.kpi('Threats detected', s.levels.high + s.levels.medium,
          'high and suspicious results', s.levels.high ? 'danger' : '') +
        Render.kpi('High-risk threats', s.levels.high,
          'based on saved scan classifications', s.levels.high ? 'danger' : '') +
        Render.kpi('Clean results', s.levels.low, 'low-risk scan results', 'good') +
        Render.kpi('Feedback agreement', s.feedback_agreement != null
          ? Math.round(s.feedback_agreement * 100) + '%' : '-',
          `${s.feedback_reviewed} reviewed · ${s.feedback.scam} scam / ${s.feedback.safe} safe · not benchmark accuracy`) +
        Render.kpi('Clean rate', s.scans.total
          ? Math.round((s.levels.low / s.scans.total) * 100) + '%' : '-',
          'of all saved scans');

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
      const [runs, status, history] = await Promise.all([
        API.learnRuns(), API.status(), API.history({ limit: 6 }),
      ]);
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
      $('#learning-scan-history').innerHTML = (history.scans || []).length
        ? history.scans.map((scan) => historyEntry({
          type: 'scan', timestamp: scan.created_at, scan,
        })).join('')
        : '<div class="pad muted">Your completed scans will appear here with their recorded times.</div>';
    } catch (e) { toast('Could not load learning', e.message, 'err'); }
  }

  async function loadReports() {
    const request = ++state.reportRequest;
    const select = $('#report-scan-select');
    $('#btn-prepare-report').disabled = true;
    $('#btn-prepare-report').textContent = 'Prepare report';
    $('#btn-print-report').disabled = true;
    $('#report-preview').innerHTML = '';
    $('#report-status').textContent = 'Loading saved scan results…';
    select.innerHTML = '<option value="">Loading your scans…</option>';
    state.reportPayload = null;
    try {
      const response = await API.history({ limit: 200 });
      if (request !== state.reportRequest) return;
      state.reportScans = response.scans || [];
      if (!state.reportScans.length) {
        select.innerHTML = '<option value="">No saved scans yet</option>';
        $('#report-status').textContent = 'Run a scan first; its saved result can then be turned into a report.';
        return;
      }
      select.innerHTML = '<option value="">Choose a saved scan</option>' +
        state.reportScans.map((scan) => {
          const date = new Date(scan.created_at * 1000).toLocaleString();
          const title = scan.title || scan.excerpt || 'Untitled scan';
          return `<option value="${Render.esc(scan.id)}">${Render.esc(date)} · ` +
            `${Render.esc((scan.level || 'unknown').toUpperCase())} · ${Render.esc(title)}</option>`;
        }).join('');
      $('#report-status').textContent =
        `${state.reportScans.length} saved scan(s) available. Select one to prepare a report.`;
      $('#btn-prepare-report').disabled = false;
    } catch (error) {
      if (request !== state.reportRequest) return;
      select.innerHTML = '<option value="">Scan history unavailable</option>';
      $('#report-status').textContent = error.message || 'Could not load saved scans.';
      toast('Could not load report sources', error.message, 'err');
    }
  }

  async function prepareReport() {
    const id = $('#report-scan-select').value;
    if (!id) {
      $('#report-status').textContent = 'Choose a saved scan first.';
      return;
    }
    const request = ++state.reportRequest;
    const button = $('#btn-prepare-report');
    button.disabled = true;
    button.textContent = 'Preparing…';
    $('#btn-print-report').disabled = true;
    $('#report-status').textContent = 'Loading the saved scan report…';
    try {
      const row = await API.scan(id);
      if (request !== state.reportRequest || $('#report-scan-select').value !== id) return;
      const payload = row.payload || {};
      const date = new Date(row.created_at * 1000);
      const timestamp = Number.isNaN(date.getTime()) ? 'Time unavailable' : date.toLocaleString();
      const score = row.seps ?? payload.fusion?.seps;
      const level = row.level || payload.fusion?.level || 'unknown';
      const indicators = [
        ...(payload.text?.indicators || []),
        ...(payload.voice?.indicators || []),
        ...(payload.video?.indicators || []),
      ];
      const indicatorList = indicators.length
        ? `<ul>${indicators.map((item) => `<li><strong>${Render.esc(item.name || 'Indicator')}</strong>` +
          `${item.description || item.detail ? ` — ${Render.esc(item.description || item.detail)}` : ''}</li>`).join('')}</ul>`
        : '<p class="muted">No suspicious indicators were returned in the saved result.</p>';
      const recommendation = payload.fusion?.recommendation
        || 'No recommendation was included in the saved result.';
      const title = row.title || 'Scan report';
      state.reportPayload = { row, payload, title, timestamp, score, level, indicatorList, recommendation };
      $('#report-preview').innerHTML = `
        <article class="card report-preview-card">
          <div class="section-title-row"><div><span class="section-kicker">SAVED SCAN REPORT</span>
            <h3>${Render.esc(title)}</h3></div><span class="tag">${Render.esc(timestamp)}</span></div>
          <div class="report-summary">
            <div><span>Risk score</span><strong>${score == null ? 'Not available' : `${Math.round(score)} / 100`}</strong></div>
            <div><span>Risk level</span><strong>${Render.esc(level)}</strong></div>
            <div><span>Modality</span><strong>${Render.esc(row.modality || 'Not recorded')}</strong></div>
            <div><span>Source</span><strong>${Render.esc(row.source || 'Not recorded')}</strong></div>
          </div>
          <h3>Suspicious indicators</h3>${indicatorList}
          <h3>Recommendation</h3><p>${Render.esc(recommendation)}</p>
          <details class="report-details"><summary>Show full saved analysis</summary>
            <div class="report-full-result">${Render.full(payload, { feedback: false })}</div>
          </details>
        </article>`;
      const preview = $('#report-preview');
      Render.hydrate(preview);
      Render.mountGauge(preview, payload);
      $('#report-status').textContent =
        'Report ready. Review the saved results, then choose Print / Save as PDF.';
      $('#btn-print-report').disabled = false;
    } catch (error) {
      if (request !== state.reportRequest) return;
      $('#report-status').textContent = error.message || 'Could not prepare this report.';
      toast('Could not prepare report', error.message, 'err');
    } finally {
      if (request === state.reportRequest) {
        button.disabled = !$('#report-scan-select').value;
        button.textContent = 'Prepare report';
      }
    }
  }

  function printReport() {
    const report = state.reportPayload;
    if (!report) return toast('No report prepared', 'Choose and prepare a saved scan first.');
    const sheet = $('#report-print-sheet');
    const score = report.score == null ? 'Not available' : `${Math.round(report.score)} / 100`;
    sheet.innerHTML = `
      <header class="print-report-head">
        <p>PHANTOMGUARD · SOCIAL ENGINEERING DEFENSE</p>
        <h1>Threat scan report</h1>
        <h2>${Render.esc(report.title)}</h2>
        <p>${Render.esc(report.timestamp)}</p>
      </header>
      <section class="print-report-summary">
        <p><strong>Risk score:</strong> ${Render.esc(score)}</p>
        <p><strong>Risk level:</strong> ${Render.esc(report.level)}</p>
        <p><strong>Modality:</strong> ${Render.esc(report.row.modality || 'Not recorded')}</p>
        <p><strong>Source:</strong> ${Render.esc(report.row.source || 'Not recorded')}</p>
      </section>
      <section><h2>Suspicious indicators</h2>${report.indicatorList}</section>
      <section><h2>Recommendation</h2><p>${Render.esc(report.recommendation)}</p></section>
      <section class="print-full-analysis"><h2>Full saved analysis</h2>
        ${Render.full(report.payload, { feedback: false })}</section>`;
    sheet.hidden = false;
    sheet.setAttribute('aria-hidden', 'false');
    const previousTitle = document.title;
    document.title = `PhantomGuard - ${report.title}`;
    window.print();
    document.title = previousTitle;
    sheet.hidden = true;
    sheet.setAttribute('aria-hidden', 'true');
    sheet.replaceChildren();
  }

  /* ==================================================================
     SETTINGS
     ================================================================== */
  async function loadSettings() {
    try {
      const [{ config, consent }, status] = await Promise.all([
        API.monitorConfig(), API.status(),
      ]);
      paintMonitoringControls(status.agent);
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

      const h = status.agent.host || {};
      const u = status.user;
      const metric = (l, v) => `<div class="metric"><span>${Render.esc(l)}</span>
        <strong style="font-size:14px">${Render.esc(v)}</strong></div>`;
      $('#sys-info').innerHTML =
        metric('Signed in as', u.email || u.phone || 'Account') +
        metric('Role', u.is_owner ? 'device owner' : 'member') +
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
         <button class="btn small" data-goto="scan" data-scroll-to="#scan-permissions">
           Change what's allowed
         </button>`
      : `<h3>24/7 monitoring is off</h3>
         <p class="muted">Nothing is being watched. Review what each watcher reads,
            then choose which ones to turn on.</p>
         <button class="btn primary small" data-goto="scan" data-scroll-to="#scan-permissions">
           Review permissions
         </button>`;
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
          'data-goto="scan" data-scroll-to="#scan-permissions">grant permission</button> ' +
          'to enable this watcher.';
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
    $('#mobile-nav-toggle').addEventListener('click', () => {
      const sidebar = $('#sidebar');
      const open = !sidebar.classList.contains('open');
      sidebar.classList.toggle('open', open);
      $('#mobile-nav-toggle').setAttribute('aria-expanded', String(open));
    });
    document.addEventListener('click', (event) => {
      if ($('#sidebar').classList.contains('open') &&
          !event.target.closest('#sidebar, #mobile-nav-toggle')) closeMobileNav();
    });
    addEventListener('hashchange', () => {
      const route = location.hash.slice(1);
      if (Object.prototype.hasOwnProperty.call(ROUTES, route)) go(route);
    });
    addEventListener('scroll', () => {
      if (!['history', 'live'].includes(state.view)) return;
      state.contentScrollActive = true;
      clearTimeout(state.contentScrollTimer);
      state.contentScrollTimer = setTimeout(() => {
        state.contentScrollActive = false;
        if (state.view === 'history' && state.historyRenderPending) {
          const preservePosition = state.historyPendingPreserve;
          state.historyRenderPending = false;
          state.historyPendingPreserve = false;
          renderHistory({ preservePosition });
        }
        if (state.view === 'live' && state.liveHistoryRenderPending) {
          state.liveHistoryRenderPending = false;
          loadLiveHistory();
        }
      }, 240);
    }, { passive: true });
    $('#btn-save-profile').addEventListener('click', saveProfile);
    $('#profile-monitor-toggle').addEventListener('change', (event) => {
      setProfileMonitoring(event.target.checked);
    });
    $('#settings-monitor-toggle').addEventListener('change', (event) => {
      setProfileMonitoring(event.target.checked);
    });
    $('#live-monitor-on').addEventListener('click', () => setProfileMonitoring(true));
    $('#live-monitor-off').addEventListener('click', () => setProfileMonitoring(false));
    $('#btn-save-scan-permissions').addEventListener('click', saveScanPermissions);
    $('#btn-revoke-scan-permissions').addEventListener('click', revokeScanPermissions);
    PERMISSION_GUARDS.forEach((guard) => {
      $(guard.input).addEventListener('change', () => {
        const selected = PERMISSION_GUARDS.some((item) => $(item.input).checked);
        const button = $('#btn-save-scan-permissions');
        button.disabled = !selected;
        button.textContent = selected
          ? 'Grant permission & start selected guards'
          : 'Select at least one guard';
      });
    });

    document.addEventListener('click', (e) => {
      const g = e.target.closest('[data-goto]');
      if (g) {
        go(g.dataset.goto);
        if (g.dataset.scrollTo) {
          requestAnimationFrame(() => {
            $(g.dataset.scrollTo)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
          });
        }
      }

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
    });
    addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { closeModal(); closeMobileNav(); }
    });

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
    $('#document-file').addEventListener('change', (event) => {
      state.documentFile = event.target.files?.[0] || null;
      $('#btn-scan-document').disabled = !state.documentFile;
    });
    $('#btn-scan-document').addEventListener('click', async () => {
      const file = state.documentFile;
      if (!file) return toast('Choose a document', 'Select a supported text-based file first.');
      if (!/\.(txt|eml|md|csv|html?)$/i.test(file.name)) {
        return toast('Unsupported document', 'Use a TXT, EML, MD, CSV, or HTML file.');
      }
      if (file.size > 5 * 1024 * 1024) {
        return toast('Document is too large', 'Choose a text-based file smaller than 5 MB.');
      }
      try {
        const text = (await file.text()).slice(0, 50000);
        if (!text.trim()) return toast('Document is empty', 'Choose a file containing readable text.');
        run($('#scan-result'), () => API.scanText(text, file.name), 'Analysing document text…');
      } catch (error) {
        toast('Could not read document', error.message || 'Choose a readable text-based file.', 'err');
      }
    });
    $('#btn-scan-url').addEventListener('click', () => {
      const value = $('#url-scan-input').value.trim();
      if (!value) return toast('Enter a website URL', 'Paste the address you want to check.');
      let url;
      try { url = new URL(value); } catch (_) {
        return toast('Invalid URL', 'Enter a complete address such as https://example.com.');
      }
      if (!['http:', 'https:'].includes(url.protocol)) {
        return toast('Unsupported URL', 'Only http and https addresses can be checked.');
      }
      run($('#scan-result'), () => API.scanText(url.href, 'Website URL check'),
        'Checking URL indicators without visiting the website…');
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

    $('#profile-link-channel').addEventListener('change', updateProfileLinkFields);
    $('#btn-profile-link-send').addEventListener('click', sendProfileLinkCode);
    $('#btn-profile-link-verify').addEventListener('click', verifyProfileLink);
    $('#btn-profile-link-cancel').addEventListener('click', cancelProfileLink);
    $('#btn-save-password').addEventListener('click', savePassword);
    $('#btn-save-security-question').addEventListener('click', saveSecurityQuestion);
    $('#btn-profile-logout-all').addEventListener('click', signOutEverywhere);

    ['f-kind', 'f-level', 'f-source'].forEach((selector) =>
      $('#' + selector).addEventListener('change', () => renderHistory()));
    $('#history-search').addEventListener('input', () => renderHistory());
    $('#history-more').addEventListener('click', () => {
      state.historyVisible += 25;
      renderHistory();
    });
    $('#live-history-source').addEventListener('change', loadLiveHistory);
    $('#btn-prepare-report').addEventListener('click', prepareReport);
    $('#btn-print-report').addEventListener('click', printReport);
    $('#report-scan-select').addEventListener('change', () => {
      state.reportRequest++;
      state.reportPayload = null;
      $('#report-preview').innerHTML = '';
      $('#btn-prepare-report').disabled = !$('#report-scan-select').value;
      $('#btn-prepare-report').textContent = 'Prepare report';
      $('#btn-print-report').disabled = true;
      $('#report-status').textContent = 'Prepare the selected scan to preview its report.';
    });
    $('#btn-support-guide').addEventListener('click', () =>
      Assistant.ask('How do I use PhantomGuard?'));
    $('#btn-save-settings').addEventListener('click', saveSettings);
    $('#btn-revoke').addEventListener('click', revokePermission);
    $('#btn-logout-all').addEventListener('click', async () => {
      await signOutEverywhere();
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
    $('#learning-quiz').addEventListener('click', (event) => {
      const choice = event.target.closest('[data-quiz-correct]');
      if (!choice) return;
      const correct = choice.dataset.quizCorrect === 'true';
      $$('#learning-quiz [data-quiz-correct]').forEach((option) => {
        option.disabled = true;
        if (option.dataset.quizCorrect === 'true') option.classList.add('correct');
        else if (option === choice) option.classList.add('incorrect');
      });
      const feedback = $('#quiz-feedback');
      feedback.textContent = correct
        ? 'Correct. Verify through a trusted channel before taking action on an urgent request.'
        : 'Not quite. A familiar voice can be imitated; call back using a number you already trust.';
      feedback.className = `quiz-feedback ${correct ? 'good' : 'warning'}`;
      $('#btn-quiz-retry').hidden = false;
    });
    $('#btn-quiz-retry').addEventListener('click', () => {
      $$('#learning-quiz [data-quiz-correct]').forEach((option) => {
        option.disabled = false;
        option.classList.remove('correct', 'incorrect');
      });
      const feedback = $('#quiz-feedback');
      feedback.textContent = 'Choose an answer to see why verification matters.';
      feedback.className = 'quiz-feedback muted';
      $('#btn-quiz-retry').hidden = true;
    });
  }

  function onSignedIn(user) {
    if (state.user?.id && state.user.id !== user.id) {
      state.historyEntries = null;
      state.historyRequest++;
      state.liveHistoryLoaded = false;
      state.liveHistoryRequest++;
      state.reportPayload = null;
      state.reportScans = [];
      state.reportRequest++;
    }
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
    go(Object.prototype.hasOwnProperty.call(ROUTES, hash) ? hash : 'portal');
    setInterval(() => { if (state.view === 'portal') loadPortal(); }, 30000);
  }

  function init() {
    Scenes.start();
    Auth.init(onSignedIn);
  }

  return { init, go, toast, openScan, refreshAfterScan: () => {
    if (state.view === 'portal') loadPortal();
    if (state.view === 'history') loadHistory();
  } };
})();

document.addEventListener('DOMContentLoaded', App.init);
