/* PhantomGuard - sign-in gate and permission screen */

const Auth = (() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  const state = { destination: '', channel: 'sms', config: null, terms: null,
                  user: null, resendAt: 0, passwordMode: 'login' };

  /** Email or phone: everything downstream reads from one place. */
  function setChannel(channel) {
    state.channel = channel === 'sms' ? 'sms' : 'email';
    $$('#auth-tabs .auth-tab').forEach((b) => {
      const on = b.dataset.channel === state.channel;
      b.classList.toggle('is-on', on);
      b.setAttribute('aria-selected', String(on));
    });
    $('#field-email').hidden = state.channel !== 'email';
    $('#field-phone').hidden = state.channel !== 'sms';
    $('#auth-card [data-step="email"] h2').textContent =
      state.channel === 'sms' ? 'Sign in with your phone' : 'Sign in with your email';
    $('#auth-card [data-step="email"] p').textContent =
      state.channel === 'sms'
        ? "We'll text you a one-time code. No password to remember, none to leak."
        : "We'll email you a one-time code. No password to remember, none to leak.";
    $('#btn-send-code').textContent =
      state.channel === 'sms' ? 'Text me a sign-in code' : 'Email me a sign-in code';
    $('#auth-error').hidden = true;
    const input = state.channel === 'sms' ? $('#auth-phone') : $('#auth-email');
    setTimeout(() => input.focus(), 50);
    renderModeNote();
  }

  function currentValue() {
    return (state.channel === 'sms' ? $('#auth-phone') : $('#auth-email'))
      .value.trim();
  }

  /** Says honestly whether the current channel can really deliver. */
  function renderModeNote() {
    const el = $('#auth-mode-note');
    if (!el) return;
    el.hidden = false;
    const cfg = state.config;
    if (!cfg) { el.textContent = ''; return; }
    const sms = state.channel === 'sms';
    if (sms ? cfg.sms_configured : cfg.smtp_configured) {
      el.textContent = sms
        ? 'Codes are sent by text message.'
        : 'Codes are sent to your inbox.';
      return;
    }
    if (sms) {
      el.textContent = '';
      el.hidden = true;
      return;
    }
    el.textContent =
      'Email code delivery is unavailable. Use password sign-in, or configure an email provider on the backend.';
  }
  let onSignedIn = () => {};

  /* ------------------------------------------------------------------ */
  function showScreen(which) {
    $('#gate').hidden = which !== 'gate';
    $('#consent').hidden = which !== 'consent';
    $('#shell').hidden = which !== 'app';
    document.body.classList.toggle('gated', which !== 'app');
  }

  function step(name) {
    $$('#auth-card .auth-step').forEach((s) => { s.hidden = s.dataset.step !== name; });
    $('#auth-error').hidden = true;
    if (name === 'email') {
      const input = state.channel === 'sms' ? $('#auth-phone') : $('#auth-email');
      setTimeout(() => input?.focus(), 60);
    }
    if (name === 'password') {
      setTimeout(() => $('#auth-account-email').focus(), 60);
    }
    if (name === 'security') {
      setTimeout(() => $('#security-identifier').focus(), 60);
    }
    if (name === 'code') setTimeout(() => $$('#otp-row input')[0]?.focus(), 60);
  }

  function fail(message) {
    const el = $('#auth-error');
    el.textContent = message;
    el.hidden = false;
    el.animate(
      [{ transform: 'translateX(-7px)' }, { transform: 'translateX(7px)' },
       { transform: 'translateX(0)' }],
      { duration: 240, easing: 'ease-out' }
    );
  }

  const otpValue = () => $$('#otp-row input').map((i) => i.value).join('');

  function renderPasswordMode() {
    const registering = state.passwordMode === 'register';
    $('#password-auth-heading').textContent = registering ? 'Create your account' : 'Sign in';
    $('#password-auth-description').textContent = registering
      ? 'Create a private account with an email address and password. Email ownership is not verified.'
      : 'Sign in with your email and password. No email or SMS service is needed.';
    $('#auth-confirm-password-field').hidden = !registering;
    $('#auth-account-password').autocomplete =
      registering ? 'new-password' : 'current-password';
    $('#btn-password-auth').textContent = registering ? 'Create account' : 'Sign in';
    $('#password-auth-toggle-label').textContent =
      registering ? 'Already have an account?' : 'New to PhantomGuard?';
    $('#btn-toggle-password-mode').textContent =
      registering ? 'Sign in' : 'Create account';
  }

  async function passwordAuth() {
    const email = $('#auth-account-email').value.trim();
    const password = $('#auth-account-password').value;
    const registering = state.passwordMode === 'register';
    if (!email || !$('#auth-account-email').checkValidity()) {
      return fail('Enter a valid email address.');
    }
    if (!password) return fail('Enter your password.');
    if (registering && password.length < 12) {
      return fail('Use a password with at least 12 characters.');
    }
    if (registering &&
        password !== $('#auth-account-password-confirm').value) {
      return fail('The passwords do not match.');
    }

    const button = $('#btn-password-auth');
    button.disabled = true;
    button.textContent = registering ? 'Creating account…' : 'Signing in…';
    try {
      const result = registering
        ? await API.registerAccount(email, password)
        : await API.passwordLogin(email, password);
      API.setToken(result.token);
      state.user = result.user;
      await afterSignIn(result.user);
    } catch (e) {
      step('password');
      fail(e.message);
    } finally {
      button.disabled = false;
      renderPasswordMode();
    }
  }

  function clearOtp() {
    $$('#otp-row input').forEach((i) => { i.value = ''; });
    $$('#otp-row input')[0].focus();
  }

  /* ------------------------------------------------------------------ */
  /** `explicit` lets Resend target the destination the server already
   *  confirmed, rather than re-reading a field the user may have edited. */
  async function sendCode(explicit) {
    const value = explicit || currentValue();
    if (state.channel === 'email') {
      if (!/^[^@\s]+@[^@\s.]+\.[^@\s]{2,}$/.test(value)) {
        return fail('Enter a valid email address.');
      }
    } else if (value.replace(/[^\d]/g, '').length < 8) {
      // Loose on purpose: the server normalises to E.164 and is the authority.
      return fail('Enter a valid phone number with its country code.');
    }
    const btn = $('#btn-send-code');
    btn.disabled = true;
    btn.textContent = 'Sending…';
    try {
      const r = await API.requestCode(value, state.channel);
      state.destination = r.destination;
      state.channel = r.channel;
      $('#auth-sent-to').textContent = r.destination;
      $('#auth-ttl').textContent = Math.round(r.expires_in / 60);
      $('#auth-code-head').textContent =
        r.channel === 'sms' ? 'Check your phone' : 'Check your email';
      $('#auth-back').textContent =
        r.channel === 'sms' ? '← change number' : '← change email';
      step('code');
      clearOtp();
      startResendTimer(r.resend_after || 45);

      const dev = $('#dev-code');
      const localHost = ['localhost', '127.0.0.1', '[::1]', '::1']
        .includes(location.hostname);
      if (r.dev_code && localHost) {
        const what = r.channel === 'sms'
          ? ['no SMS gateway is configured', 'PG_SMS_PROVIDER',
             'send real text messages']
          : ['SMTP is not configured', 'PG_SMTP_*', 'send real email'];
        dev.hidden = false;
        dev.innerHTML =
          `<strong>Dev mode - ${what[0]}</strong>
           <span>Your code is <code>${r.dev_code}</code>. It was also printed to the
           server console. Set <code>${what[1]}</code> to ${what[2]}.</span>`;
      } else {
        dev.hidden = true;
        if (!r.delivered && r.note) fail(r.note);
      }
    } catch (e) {
      fail(e.message);
    } finally {
      btn.disabled = false;
      btn.textContent =
        state.channel === 'sms' ? 'Text me a sign-in code' : 'Email me a sign-in code';
    }
  }

  function startResendTimer(seconds) {
    const btn = $('#btn-resend');
    state.resendAt = Date.now() + seconds * 1000;
    const tick = () => {
      const left = Math.ceil((state.resendAt - Date.now()) / 1000);
      if (left > 0) {
        btn.disabled = true;
        btn.textContent = `Resend code in ${left}s`;
        setTimeout(tick, 500);
      } else {
        btn.disabled = false;
        btn.textContent = 'Resend code';
      }
    };
    tick();
  }

  async function verify() {
    const code = otpValue();
    if (code.length !== 6) return fail('Enter all six digits.');
    $('#auth-busy-text').textContent = 'Verifying…';
    step('busy');
    try {
      const r = await API.verifyCode(state.destination, code, state.channel);
      API.setToken(r.token);
      state.user = r.user;
      await afterSignIn(r.user);
    } catch (e) {
      step('code');
      clearOtp();
      fail(e.message);
    }
  }

  async function securityLogin() {
    const destination = $('#security-identifier').value.trim();
    const questionId = $('#security-question').value;
    const answer = $('#security-answer').value;
    if (!destination) return fail('Enter your email address or mobile number.');
    if (!questionId) return fail('Choose the security question you saved in Profile.');
    if (!answer) return fail('Enter your security answer.');

    const button = $('#btn-security-login');
    button.disabled = true;
    button.textContent = 'Signing in…';
    try {
      const result = await API.securityLogin(destination, questionId, answer);
      API.setToken(result.token);
      $('#security-answer').value = '';
      state.user = result.user;
      await afterSignIn(result.user);
    } catch (e) {
      fail(e.message);
    } finally {
      button.disabled = false;
      button.textContent = 'Sign in with security answer';
    }
  }

  function renderSecurityQuestions() {
    const select = $('#security-question');
    const questions = state.config?.security_questions || [];
    select.replaceChildren(new Option('Choose the question you saved', ''));
    questions.forEach((question) => {
      select.add(new Option(question.label, question.id));
    });
    $('#btn-show-security').closest('.auth-security-option').hidden = !questions.length;
  }

  /* ------------------------------------------------------------------ */
  async function afterSignIn(user) {
    state.user = user;
    if (!user.consent) {
      await renderConsent();
      showScreen('consent');
    } else {
      showScreen('app');
      onSignedIn(user);
    }
  }

  /* ------------------------------------------------------------------ */
  async function renderConsent() {
    if (!state.terms) state.terms = await API.consentTerms();
    const t = state.terms;
    $('#consent-summary').textContent = t.summary;

    $('#consent-items').innerHTML = t.items.map((it) => `
      <label class="consent-item">
        <input type="checkbox" data-grant="${it.key}" ${it.key === 'learning' ? 'checked' : ''}>
        <div class="ci-body">
          <div class="ci-head"><strong>${it.title}</strong><span class="ci-switch"></span></div>
          <div class="ci-row"><span>Reads</span><p>${it.reads}</p></div>
          <div class="ci-row"><span>Why</span><p>${it.why}</p></div>
          <div class="ci-row"><span>Kept</span><p>${it.retained}</p></div>
        </div>
      </label>`).join('');

    $('#consent-rights').innerHTML = t.rights.map((r) => `<li>${r}</li>`).join('');

    const accept = $('#consent-accept');
    const grant = $('#btn-consent-grant');
    const sync = () => {
      const any = $$('#consent-items input[data-grant]').some((i) => i.checked);
      grant.disabled = !(accept.checked && any);
      grant.textContent = any ? 'Turn on protection' : 'Select at least one option';
    };
    accept.onchange = sync;
    $$('#consent-items input[data-grant]').forEach((i) => { i.onchange = sync; });
    sync();
  }

  async function grantConsent() {
    const grants = { monitoring: true };
    $$('#consent-items input[data-grant]').forEach((i) => {
      grants[i.dataset.grant] = i.checked;
    });
    // "monitoring" only means something if a watcher was actually chosen
    grants.monitoring = !!(grants.clipboard || grants.folders || grants.inbox);
    const btn = $('#btn-consent-grant');
    btn.disabled = true;
    btn.textContent = 'Applying…';
    try {
      const r = await API.grantConsent(grants);
      state.user = r.user;
      showScreen('app');
      onSignedIn(r.user);
      (r.notes || []).forEach((n) => App.toast('Protection', n));
      if (r.agent && r.agent.protected) {
        App.toast('Protection is on',
          `${r.agent.active_watchers} watcher(s) running`, 'ok');
      }
    } catch (e) {
      btn.disabled = false;
      btn.textContent = 'Turn on protection';
      App.toast('Could not save permission', e.message, 'err');
    }
  }

  async function skipConsent() {
    try {
      const r = await API.grantConsent({
        monitoring: false, clipboard: false, folders: false, inbox: false, learning: true,
      });
      state.user = r.user;
    } catch (_) {}
    showScreen('app');
    onSignedIn(state.user);
  }

  /* ------------------------------------------------------------------ */
  async function signOut() {
    try { await API.logout(); } catch (_) {}
    API.setToken(null);
    state.user = null;
    location.reload();
  }

  /* ------------------------------------------------------------------ */
  function wireOtpInputs() {
    const inputs = $$('#otp-row input');
    inputs.forEach((input, i) => {
      input.addEventListener('input', () => {
        input.value = input.value.replace(/\D/g, '').slice(0, 1);
        if (input.value && i < inputs.length - 1) inputs[i + 1].focus();
        if (otpValue().length === 6) verify();
      });
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Backspace' && !input.value && i > 0) inputs[i - 1].focus();
        if (e.key === 'ArrowLeft' && i > 0) inputs[i - 1].focus();
        if (e.key === 'ArrowRight' && i < inputs.length - 1) inputs[i + 1].focus();
        if (e.key === 'Enter') verify();
      });
      input.addEventListener('paste', (e) => {
        e.preventDefault();
        const digits = (e.clipboardData.getData('text') || '').replace(/\D/g, '').slice(0, 6);
        digits.split('').forEach((d, k) => { if (inputs[k]) inputs[k].value = d; });
        inputs[Math.min(digits.length, 5)].focus();
        if (digits.length === 6) verify();
      });
    });
  }

  /* ------------------------------------------------------------------ */
  async function init(signedInCallback) {
    onSignedIn = signedInCallback || (() => {});
    wireOtpInputs();

    // Arrow wrappers on purpose: passing these functions directly hands them
    // the click Event as their first argument.
    $('#btn-send-code').addEventListener('click', () => sendCode());
    $('#btn-show-security').addEventListener('click', () => step('security'));
    $('#auth-security-back').addEventListener('click', () => step('password'));
    $('#btn-security-login').addEventListener('click', securityLogin);
    $('#btn-password-auth').addEventListener('click', passwordAuth);
    $('#btn-toggle-password-mode').addEventListener('click', () => {
      state.passwordMode = state.passwordMode === 'register' ? 'login' : 'register';
      renderPasswordMode();
      $('#auth-error').hidden = true;
      $('#auth-account-password').value = '';
      $('#auth-account-password-confirm').value = '';
    });
    $('#btn-show-code').addEventListener('click', () => step('email'));
    $('#btn-show-password').addEventListener('click', () => step('password'));
    ['#auth-account-email', '#auth-account-password',
      '#auth-account-password-confirm'].forEach((sel) => {
      $(sel).addEventListener('keydown', (e) => {
        if (e.key === 'Enter') passwordAuth();
      });
    });
    ['#auth-email', '#auth-phone'].forEach((sel) => {
      $(sel).addEventListener('keydown', (e) => {
        if (e.key === 'Enter') sendCode();
      });
    });
    ['#security-identifier', '#security-answer'].forEach((sel) => {
      $(sel).addEventListener('keydown', (e) => {
        if (e.key === 'Enter') securityLogin();
      });
    });
    $$('#auth-tabs .auth-tab').forEach((b) => {
      b.addEventListener('click', () => setChannel(b.dataset.channel));
    });
    $('#btn-verify').addEventListener('click', verify);
    $('#btn-resend').addEventListener('click',
                                     () => sendCode(state.destination || undefined));
    $('#auth-back').addEventListener('click', () => { step('email'); });
    $('#btn-consent-grant').addEventListener('click', grantConsent);
    $('#btn-consent-skip').addEventListener('click', skipConsent);
    $('#btn-signout').addEventListener('click', signOut);
    API.onUnauthorized(() => { showScreen('gate'); step('password'); });

    try { state.config = await API.authConfig(); } catch (_) {}
    renderPasswordMode();
    renderSecurityQuestions();
    if (state.config) {
      const cc = state.config.default_country_code;
      if (cc) {
        $('#auth-phone').placeholder = `${cc} 98765 43210`;
        $('#phone-hint').textContent =
          `Include your country code, or we'll assume ${cc}.`;
      }
    }
    setChannel('sms');

    if (API.token) {
      try {
        const r = await API.me();
        await afterSignIn(r.user);
        return;
      } catch (_) {
        API.setToken(null);
      }
    }
    showScreen('gate');
    step('password');
  }

  return { init, signOut, showScreen, renderConsent, get user() { return state.user; },
           set user(u) { state.user = u; } };
})();
