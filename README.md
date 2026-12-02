# PhantomGuard

**Multi-modal social engineering defense platform** — detects AI-generated scams across
**text**, **voice** and **video**, fuses the three into a single **Social Engineering
Probability Score (SEPS)**, and runs as a **24/7 on-device protection agent** that improves
from your own confirmed verdicts.

Users sign in by default with a **mobile number + SMS one-time code** (email remains
available as an alternate), grant **explicit, itemised permission**
before anything is monitored, and get their **own private area** to check messages,
recordings and clips. A built-in local guide answers questions about the website without
requiring an AI provider key.

Everything runs locally. No message, recording or verdict ever leaves the machine.

---

## Quick start

```bash
cd phantomguard
python run.py --setup      # installs dependencies, builds the corpus, trains the text model
python run.py              # starts the dashboard at http://127.0.0.1:8000
```

`--setup` installs the core + detection engines. To also pull the neural models
(torch + transformers, ~2.5 GB):

```bash
python run.py --setup --full
```

Check what your machine can run at any time:

```bash
python run.py --check
```

The system degrades gracefully: without torch/transformers it runs on the trained
statistical model, the manipulation rule engine, the acoustic DSP engine and the video
forensic engine — all of which work with zero downloads.

### Run it 24/7

```bash
python install/install_service.py           # starts at login, restarts on crash
python install/install_service.py --status
python install/install_service.py --uninstall
```

Linux → systemd user unit · macOS → launchd agent · Windows → Task Scheduler task.

### Public launch checklist

Before making a hosted deployment public:

- Connect and verify the custom domain and HTTPS certificate with the hosting provider.
- Publish the included favicon, Privacy Policy, and Terms and Conditions pages.
- Replace the pre-launch operator, jurisdiction, contact, hosting, and retention notices
  in those legal pages with reviewed, deployment-specific information.
- Configure and test the SMS gateway and any other delivery integrations on the backend.

Do not treat the default hosting URL or the legal-page placeholders as a production launch.

---

## Accounts, sign-in and permission

### Sign in with a mobile number and SMS code

No passwords — there is nothing to reuse and nothing to leak. The sign-in screen defaults
to mobile/SMS; users can switch to email if needed:

1. Enter a mobile number (a bare national number uses `PG_DEFAULT_COUNTRY_CODE`, default
   `+91`).
2. PhantomGuard sends a 6-digit code by SMS when an SMS gateway is configured.
3. Enter the code to sign in. Email remains available from the alternate tab.

Both channels use the **same** code rules: the same salted hash, the same expiry, the same
attempt counting and the same constant-time comparison. Only the delivery differs, so
phone sign-in cannot end up with weaker rules than email.

| Property | Implementation |
|---|---|
| Codes at rest | salted SHA-256 hash — a stolen database yields no working code |
| Expiry | 10 minutes, single-use, burned after 5 wrong attempts |
| Comparison | `hmac.compare_digest`, constant-time |
| Rate limits | 45 s resend cooldown, 6/hour per destination, 20/hour per IP |
| Sessions | 256-bit random tokens; only the **hash** is stored, so nothing in the database can be replayed |
| Logged identifiers | masked, so `chowdary…@gmail.com` and `+91…210` never appear in full |

**One phone is one account.** Numbers are stored in E.164, so `9876543210`,
`098765-43210` and `+91 98765 43210` are the same person rather than three accounts
with three separate histories. A bare national number takes
`PG_DEFAULT_COUNTRY_CODE`, which defaults to `+91`.

An account may hold an email, a phone, or both. `POST /api/auth/link` adds the second
one to an account that is already signed in, and it verifies a code sent to the new
identifier first, so nobody can claim a number they do not control.

Existing databases are migrated in place on first start. The `users` table is rebuilt
to allow a phone-only account, every account is carried across unchanged, and the step
is skipped on later starts. Security-question fields are added to existing accounts
without changing their current sign-in method.

### Optional security-question sign-in

After signing in with an OTP, open **Profile → Security-question sign-in** and save a
question and answer. Later, use the same account identifier, question, and answer on the
sign-in screen to start a session without receiving a code. OTP sign-in remains available
if the answer is forgotten, and is required before an account can enroll for the first time.

Security questions are weaker than OTP. Use a unique invented answer or private phrase,
not a fact someone could find online. Answers are normalized, salted, and stored as a
600,000-round PBKDF2-HMAC-SHA256 hash; failed attempts are rate-limited per account/IP.
The answer itself is never returned to the browser or written to logs.

To send real email, copy `.env.example` to `.env` and fill in four values. The file is
read at startup and is gitignored, so credentials stay on the machine and survive closing
the shell:

```ini
PG_SMTP_HOST=smtp.gmail.com
PG_SMTP_PORT=587
PG_SMTP_USER=you@gmail.com
PG_SMTP_PASS=your16charapppassword
```

Gmail is free for 500 messages a day and needs an **app password**, not your account
password, which means 2-step verification must be on. `.env.example` also lists Brevo and
Mailjet as free alternatives. Anything already exported in the shell overrides the file.

Prove delivery works before you rely on it:

```bash
python run.py --test-email you@example.com
```

For the hosted website, the frontend on Vercel calls the separate API service
configured in `frontend/config.js`. Local `.env` values do not reach that service.
Add `PG_SMTP_HOST`, `PG_SMTP_PORT`, `PG_SMTP_USER`, `PG_SMTP_PASS`, and optionally
`PG_SMTP_FROM` in the Render backend service's environment settings, then restart or
redeploy it. Keep credentials out of Vercel frontend settings and source control.
Afterward, the sign-in page should report that email delivery is enabled. Check the
backend service logs for the SMTP response if sending still fails.
Failed or unconfigured email delivery never prints the OTP unless
`PG_DEV_SHOW_CODE=1` is explicitly enabled for local development; Render never echoes it.

### Codes by text message

SMS has no free-forever option the way Gmail does, and Indian bulk routes additionally
needs a gateway configured on the backend. The hosted backend must have the SMS provider
and credentials set as environment variables (for example, on Render); local `.env`
settings do not configure the hosted service. Without a gateway, local development can
print the code to the backend console and show it on localhost when
`PG_DEV_SHOW_CODE=1`. Hosted Render deployments never echo codes, even if that variable
is accidentally enabled. This is not real SMS delivery and must not be used for production
accounts.

For an Indian Fast2SMS account, create a Smart OTP template after adding your DLT
entity, approved sender ID, and OTP content template in Fast2SMS. Then set
`PG_SMS_PROVIDER=fast2sms`, `PG_FAST2SMS_KEY`, and `PG_FAST2SMS_OTP_ID` in the
backend service environment. The API key must have Smart OTP access. For Twilio, set
`PG_SMS_PROVIDER=twilio`,
`PG_TWILIO_SID`, `PG_TWILIO_TOKEN`, and `PG_TWILIO_FROM`. The sign-in screen lists any
missing SMS settings. Restart/redeploy the backend after adding them, then request a code
using a number you control. Never paste gateway credentials into chat or frontend settings.

| Provider | Free allowance | Catch |
|---|---|---|
| none | unlimited | code prints to the console and shows on screen; fine for a demo |
| Twilio | trial credit | a trial account may only text numbers you verified in its console |
| Fast2SMS | pay as you go | India only, 10-digit numbers; needs approved DLT setup and a Smart OTP template |
| `http` | depends | any gateway with a plain HTTP API, via a URL template |

Set `PG_SMS_PROVIDER` plus that provider's credentials in `.env`, then check it:

```bash
python run.py --test-sms "98765 43210"
```

Until a delivery provider is configured, PhantomGuard can run in **dev mode**, printing the
code to the console. For local testing, the code is also shown beneath the destination only
on `localhost` when dev echo is enabled. Hosted environments should keep
`PG_DEV_SHOW_CODE=0`; never expose sign-in codes on a public site.

### Scam alerts

When the 24/7 agent detects a scam the user is told three ways: a live update on the
dashboard, a native desktop notification, and an email so the warning still lands when
they are away from the machine. Alert email reuses the SMTP settings above, so configuring
sign-in codes configures alerts too.

| Variable | Default | Meaning |
|---|---|---|
| `PG_ALERT_LEVEL` | `high` | Minimum risk that alerts: `high`, `medium` or `low` |
| `PG_ALERT_EMAIL` | consent owner | Where alert email goes |
| `PG_ALERT_COOLDOWN` | `300` | Seconds between emails, so a folder of flagged files cannot flood the inbox |
| `PG_NOTIFY` | `1` | `0` silences desktop toasts |

Manual scans never alert, because the user is already looking at the verdict. Fire one
alert through every channel to check it reaches you:

```bash
python run.py --test-alert
```

### Explicit, itemised permission

After signing in, the user sees a permission screen that states — per watcher — what it
**reads**, **why**, and what is **kept**. Nothing is monitored until they tick options and
accept. This is enforced in the API, not just the UI: `POST /api/monitor/config` returns
**403** if you try to enable a watcher the account did not grant.

Permission can be revoked at any time from Settings, which stops every watcher immediately.
Signed-in users can also manage per-guard permissions in **Scan → Monitoring permissions**.
Saving starts only the selected guards; Inbox Guard starts only after its IMAP host, username,
and app password are configured in Settings.

### Your own private area

**My Protection** is the signed-in landing page: drop a message, screenshot, call recording
or video clip into one zone and PhantomGuard routes it to the right layer automatically.
Your checks, your stats and your history live there.

Isolation is enforced in the database, not the interface. Every scan is written with the
`user_id` of whoever ran it, every read is filtered by it, and the live WebSocket filters
events the same way. Requesting another account's scan returns **404**, and device-wide
stats return **403** to anyone but the device owner (the first account created).

Profile lets a signed-in user verify and link a second email or phone sign-in method,
review active sessions, and sign out everywhere. The explicit **Turn on / Turn off**
controls are on Live Monitoring; switches remain available in Profile and Settings. All
controls start or stop the configured, permitted watchers. Live Monitoring shows per-guard
status and timestamped activity; Learning includes recent scan history, with the full
combined timeline in History.

### Sidebar sections

The sidebar groups the existing scan, monitor, history, learning, and account features
without replacing the dashboard shell:

- **AI Detection** routes to message, image, voice, video, document, and URL scanning.
  URL checks use the text/link-forensics endpoint and do not visit the submitted address.
  Document scanning accepts readable TXT, EML, MD, CSV, and HTML files; the first
  50,000 characters are analysed. PDF and Office-document extraction is not provided.
- **Security Monitoring** reuses the permission-gated live monitor and shows watcher
  status, recorded threats, and activity.
- **Intelligence** contains account-backed analytics, scan history, saved-scan reports,
  and general security guidance. The guidance page is not a real-time threat feed.
- **Resources** links to the existing tutorials and quiz in the learning area.
- **Account** links to profile/device sessions, privacy settings, and help.

History and live-monitoring history show only the last 3 days. Older scan records remain
local for confirmed-feedback training but are not returned to the history views. History
keeps its current entries while refreshing, debounces live-event refreshes, and supports
text search, type/risk/source filters, and incremental display of matching rows.
Threat reports are built from a saved account scan and can be printed or saved as PDF from
the browser's print dialog. No simulated statistics or scan results are used.

---

## Local website Q&A guide

The in-app assistant is a **local, retrieval-based help guide** for PhantomGuard's
account, scanning, SEPS, monitoring, History, Learning, and Settings features. Its
FAQ corpus contains **416 question phrasings** built from 52 website topics, with eight
variations per topic. It returns a prepared, topic-specific answer or a fixed response
when the question is outside PhantomGuard.

This is a question-and-answer corpus, **not model fine-tuning**. The guide does not
analyze pasted messages, produce scan scores, use conversation history, or send questions
to an external provider. Use the main protection page to run the real detectors.

The floating **Q&A** button opens the website guide. Provider-key entry is not exposed in
the user Settings page; the website guide does not need a provider key.

---

## What it does

### 1. Text Layer — Intent Manipulation Detector

Two engines, blended:

| Engine | What it is | Needs |
|---|---|---|
| Manipulation rules | 9 psychological technique detectors + URL forensics | nothing |
| Statistical model | TF-IDF (word + char n-grams) → calibrated LinearSVC | scikit-learn |
| BERT | `ealvaradob/bert-finetuned-phishing` | torch + transformers |

The rule engine names *which* technique is being used, which is what makes the verdict
explainable — a probability alone tells a user nothing:

`Urgency / Time Pressure` · `Authority Impersonation` · `Threat / Fear Induction` ·
`Credential Harvesting` · `Deception / False Information` · `Financial Lure` ·
`Secrecy / Isolation` · `Unusual Request / Pretexting` · `Impersonal Greeting`

URL forensics catches IP-literal links, `@`-obfuscation, shorteners, high-abuse TLDs,
Cyrillic/Greek homoglyphs, and brand look-alike hosts (`paypal-secure-verify.tk`).

**Text benchmark** on a stratified random 80/20 holdout of the bundled corpus
(2,175 test messages; 1,703 benign and 472 scam):

```
accuracy   0.9922
precision  0.9830
recall     0.9809
F1         0.9820
ROC-AUC    0.9984
```

This is an offline corpus benchmark, not a guarantee of accuracy on new or live
messages. The corpus contains phishing email, Enron email, and SMS Spam Collection
examples; results can shift with language, region, message channel, and new scam
styles. Feedback samples are now added to training only and cannot leak into this
holdout. The previously stored model metrics used an older split that could leak
repeated feedback, so the dashboard hides those figures until a clean evaluation
is recorded.

### 2. Voice Layer — DeepVoice Analyzer

| Engine | What it is | Needs |
|---|---|---|
| Acoustic forensics | vocoder-artefact DSP, numpy only | nothing |
| Neural | wav2vec2 anti-spoofing classifier | torch + transformers |
| Content | Whisper transcript → run through the text layer | faster-whisper |

The acoustic engine measures spectral flatness in the 4–8 kHz band, pitch jitter,
shimmer, prosodic variation, spectral flux, timbral variation and the silence noise
floor. These are heuristic cues: values vary with the speaker, generator, microphone,
codec, language, and recording conditions.

The content check matters: a perfectly natural human voice reading a scam script is
still an attack, so the transcript can only raise the score, never lower it.

The following are heuristic feature ranges, not measured end-to-end accuracy:

| feature | heuristic reference range | flagged when |
|---|---|---|
| HF spectral flatness | 0.03 – 0.24 | > 0.45 |
| pitch jitter | 4.6% – 8.6% | < 1.5% |
| pitch variation (CV) | 0.21 – 0.45 | < 0.10 |
| spectral flux | 0.23 – 0.50 | < 0.12 |
| centroid std | 88 – 467 Hz | < 50 Hz |
| shimmer | 6.3% – 14.9% | < 3.0% |

There is no labeled real-versus-synthetic audio benchmark in the repository, so
voice accuracy, false-positive rate, and recall are **not measured**. The system
tests use generated waveform fixtures to check scoring direction only. Use
`tools/calibrate_voice.py` with independent, labeled genuine and synthetic recordings
before relying on voice scores in a deployment.

> Bandwidth rules are deliberately weak and gated behind a ≥32 kHz sample rate: genuine
> 16 kHz speech carries ~0.04% of its energy above 7 kHz, so absolute bandwidth checks
> fire on *every* phone call. This avoids treating ordinary phone-call bandwidth as evidence of synthesis.

### 3. Video Layer — FaceForge Shield

| Engine | What it is | Needs |
|---|---|---|
| Forensic | GAN spectral fingerprint, blending-boundary, temporal flicker | opencv |
| Neural | per-frame ViT/EfficientNet deepfake classifier | torch + transformers |

Frames are sampled uniformly, faces detected, and each face compared against the frame
*around* it — a generated face is rendered independently of the camera that captured the
rest, so its sensor noise and detail level do not match its surroundings.

| feature | heuristic genuine range | flagged when |
|---|---|---|
| face spectral anomaly | 0.09 – 0.15 | > 0.38 |
| face/background noise ratio | 0.6 – 1.4× | < 0.32 or > 2.6 |
| face/background sharpness ratio | 0.8 – 1.1× | < 0.25 or > 4.5 |

Face crops smaller than 96 px are reported as **not assessable** rather than clean —
a small face produces an unstable spectrum, and calling that "genuine" would be a lie.

Aggregation uses the **upper quantile** of per-frame scores, not the mean: a deepfake
rarely fails on every frame.

There is no labeled genuine-versus-deepfake media benchmark in the repository, so
video accuracy, false-positive rate, and recall are **not measured**. The automated
video tests use generated feature profiles and synthetic image fixtures to verify
the scoring path, not real-world deepfake detection performance. Validate against
separate, labeled genuine and manipulated clips using `tools/calibrate_video.py`.

### 4. SEPS Fusion Engine

```
SEPS = w₁·T + w₂·V + w₃·Vi + b
```

Three things make this more than a weighted average:

1. **Graceful degradation** — missing modalities are renormalised over what is present,
   so a text-only scan is not artificially diluted.
2. **Corroboration boost** — two independent channels agreeing is a targeted attack,
   not two coincidences, so agreement escalates the score. A single screaming channel
   against clearly calm others is damped slightly, because lone-modality false positives
   are the main source of user annoyance.
3. **Learned weights** — refit by logistic regression on your confirmed incidents,
   blended toward the prior so a handful of samples cannot swing the engine.

| SEPS | Level | Meaning |
|---|---|---|
| ≥ 70 | **HIGH RISK** | Do not respond. Verify out-of-band. |
| 40–69 | **SUSPICIOUS** | Unverified — confirm through a second channel. |
| < 40 | **LOW RISK** | No strong manipulation signals. |

### 5. 24/7 Protection Agent

Each watcher is **individually opt-in** and off by default.

| Watcher | What it does |
|---|---|
| **Clipboard Guard** | Scans text the moment you copy it — catches a scam SMS at the exact moment you copy it to ask someone about it. |
| **Folder Guard** | Watches folders for new files. Audio → voice layer, video/images → deepfake layer, documents → text layer. |
| **Inbox Guard** | Polls an IMAP mailbox and scans new mail as it arrives. |

Detections stream to the dashboard over WebSocket, raise a native desktop
notification (notify-send / osascript / Windows toast) and send an alert email, so a
detection still reaches the user when they are away from the machine. See
**Scam alerts** above for the thresholds.

### 6. Continuous Learning

Runs on a schedule inside the agent (default: every 24 h). Three jobs:

1. **`retrain_text()`** — folds your confirmed messages into the base corpus with
   oversampling, refits, and **promotes the new model only if it does not regress** on a
   held-out split. Feedback can never silently make detection worse.
2. **`refit_fusion_weights()`** — fits w₁/w₂/w₃/b so the channel that actually predicts
   scams *on this device* gains influence.
3. **`calibrate_thresholds()`** — moves the high/medium cut-offs to the operating point
   that maximises F1, weighted toward recall (a missed scam costs more than an extra
   warning).

---

## Training data

Built by `backend/data/prepare_dataset.py` from real-world corpora:

| Source | Samples | Label |
|---|---|---|
| Real phishing email corpus (mbox) | 1,720 | scam |
| Enron legitimate business email | 4,016 | benign |
| SMS Spam Collection | 642 / 4,497 | scam / benign |
| **Total after de-duplication** | **10,875** | 2,362 scam · 8,513 benign |

Plus your own confirmed verdicts, folded in by every learning cycle.

To retrain from scratch:

```bash
cd backend
python data/prepare_dataset.py
python train_text.py
```

---

## Project layout

```
phantomguard/
├─ run.py                      launcher: serve / setup / check / agent-only
├─ backend/
│  ├─ app.py                   FastAPI application (auth, consent, scanning)
│  ├─ auth/
│  │  ├─ service.py            accounts, one-time codes, sessions, consent
│  │  ├─ mailer.py             SMTP OTP delivery, local-only dev echo
│  │  └─ sms.py                SMS delivery, local-only dev echo
│  ├─ assistant/
│  │  ├─ vault.py              encrypted API keys and IMAP password
│  │  ├─ providers.py          OpenAI / Anthropic / Gemini / Groq / OpenRouter / Ollama
│  │  └─ agent.py              grounding, system prompt, SSE chat
│  ├─ train_text.py            text-model trainer
│  ├─ modules/
│  │  ├─ text_module.py        Layer 1 — rules + statistical + BERT
│  │  ├─ voice_module.py       Layer 2 — acoustic DSP + wav2vec2 + transcript
│  │  ├─ video_module.py       Layer 3 — frame forensics + neural classifier
│  │  └─ fusion.py             SEPS fusion engine
│  ├─ monitor/
│  │  ├─ agent.py              protection agent (watcher supervisor)
│  │  ├─ watchers.py           clipboard / folder / IMAP watchers
│  │  ├─ scanner.py            unified scan entry point
│  │  ├─ bus.py                live event pub/sub
│  │  └─ notify.py             desktop + email scam alerts
│  ├─ learning/
│  │  ├─ store.py              SQLite: scans, feedback, events, runs
│  │  └─ trainer.py            continuous-learning loop
│  ├─ tools/
│  │  ├─ calibrate_voice.py    measure genuine ranges, retune thresholds
│  │  └─ calibrate_video.py    same, for the video layer
│  ├─ data/                    corpora + prepare_dataset.py
│  └─ models/                  trained weights + metrics
├─ frontend/                   Three.js dashboard (vendored, works offline)
├─ install/install_service.py  autostart for Linux / macOS / Windows
├─ tests/test_system.py        end-to-end verification
└─ storage/phantomguard.db     local SQLite — everything the system knows
```

---

## API

All endpoints below except `/api/auth/*`, `/api/public/engines` and `/api/health`
require `Authorization: Bearer <token>`.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/auth/config` | delivery mode, code length, TTL |
| POST | `/api/auth/request-code` | `{"email"}` → sends a one-time code |
| POST | `/api/auth/verify` | `{"email","code"}` → `{token, user}` |
| GET | `/api/auth/me` | current account + active sessions |
| POST | `/api/auth/logout` \| `/logout-all` | end this session / all sessions |
| GET | `/api/consent/terms` | the itemised permission text |
| GET | `/api/keys` | stored providers — never the secrets |
| POST | `/api/keys` | verify a key, then store it encrypted |
| POST | `/api/keys/test` | test a typed or stored key |
| PATCH/DELETE | `/api/keys/{id}` | change the model / remove the key |
| GET | `/api/assistant/status` | local guide availability and FAQ suggestions |
| POST | `/api/assistant/chat` | local FAQ answer as SSE `delta` events, followed by `done` |
| POST | `/api/consent` | grant permission and start the granted watchers |
| DELETE | `/api/consent` | revoke and stop everything |
| POST | `/api/scan/text` | `{"text": "..."}` → full text analysis |
| POST | `/api/scan/voice` | multipart `file`, `transcribe` |
| POST | `/api/scan/video` | multipart `file` |
| POST | `/api/scan/multi` | `text` + `audio` + `video` → full SEPS |
| GET | `/api/history` | scans from the last 3 days (`limit`, `level`, `source`) |
| GET | `/api/scan/{id}` | one scan in full |
| POST | `/api/feedback` | `{"scan_id","verdict":"scam"\|"safe"}` |
| GET | `/api/stats` | scan counts, daily series, top indicators, feedback agreement |
| GET | `/api/status` | engine availability, fusion weights, agent state |
| GET/POST | `/api/monitor/config` | watcher configuration |
| POST | `/api/monitor/start` \| `/stop` | agent control |
| WS | `/api/live` | live event stream |
| POST | `/api/learn/run` | force a learning cycle |
| GET | `/api/learn/runs` | training history |

Interactive docs at `http://127.0.0.1:8000/docs` while the server runs.

---

## Verification

```bash
python tests/test_system.py
python -m unittest discover -s tests -p "test_website_faq.py"
```

The system checks cover detection, fusion, learning, the agent, authentication,
per-account isolation, and key encryption. The separate FAQ test verifies corpus size,
local retrieval, scope refusal, and the assistant SSE endpoint. The end-to-end checks
verify that the detectors separate:

| Input | Expected | Score |
|---|---|---|
| Phishing email | high | 100.0 |
| Prize / lottery scam SMS | high | 93.1 |
| CEO fraud / BEC message | high | 70.0 |
| Legitimate colleague email | low | 0.1 |
| Legitimate SMS | low | 0.1 |
| Synthesised speech | high | 90.0 |
| Natural speech profile | lower | 66.0 → below synthetic |
| Natural image statistics (1/f) | low | 0.0 |
| Manipulated feature profile | high | 74.0 |

Measured against real media through the running server:

| Input | SEPS |
|---|---|
| Real phishing email | **99.6** high |
| Prize scam SMS | **92.9** high |
| Legitimate colleague email | **0.0** low |
| Genuine speech recording (16 kHz) | **0.0** low |
| Genuine photograph | **0.0** low |
| Synthesised speech | **90.0** high |
| Blended-face video | **60.0** suspicious |
| Multi-modal incident (all three layers) | **84.6** high |

> The video fixtures use 1/f pink noise, not drawings. Flat vector art has no
> photographic statistics, so the forensic engine is *correct* to flag it — testing
> against a cartoon face would be testing the fixture, not the detector. The
> whole-pipeline video validation path is `tools/calibrate_video.py` pointed at your
> own genuine and deepfake folders.

---

## Privacy

- Every scan runs **in-process on this device**. There is no telemetry and no upload.
- Accounts are local to this machine. Email is used only to deliver a sign-in code.
- The website Q&A guide uses a built-in local FAQ. It does not send questions or scan
  content to a third-party AI provider and does not require an API key.
- Provider-key entry is not exposed in the user Settings page.
- Watchers are permission-gated per account and enforced server-side.
- Everything the system knows lives in one SQLite file: `storage/phantomguard.db`.
  Delete it and the system forgets everything.
- Watchers are off until you switch them on, individually.
- IMAP credentials are stored only in that local database — use an app-specific password.
- Model weights download from HuggingFace on first use if torch/transformers are
  installed; that is the only outbound request the system makes, and it is optional.

---

## Known limits

Worth stating plainly, because a security tool that overstates itself is worse than none:

- The neural engines were **not trained by this project** — they are published
  checkpoints. ASVspoof and FaceForensics++ are gated, large and need a GPU; the
  hooks and training scaffolding are here, the weights are not.
- The acoustic and forensic engines are calibrated against a **small genuine sample**.
  Re-run `tools/calibrate_voice.py` / `calibrate_video.py` on your own material before
  trusting the thresholds in a new environment.
- Temporal-flicker thresholds in the video layer are the least validated of the rules —
  they need real deepfake footage to tune properly.
- A high SEPS is evidence, not proof. The recommendation always tells the user to
  verify out-of-band, because that is the only thing that actually defeats a good
  impersonation.
