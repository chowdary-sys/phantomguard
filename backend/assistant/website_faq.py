"""Local, website-only help for the PhantomGuard dashboard."""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class Topic:
    feature: str
    task: str
    capability: str
    question: str
    keywords: tuple[str, ...]
    answer: str


@dataclass(frozen=True)
class FAQEntry:
    topic: str
    question: str
    answer: str
    terms: frozenset[str]


TOPICS = (
    Topic("account sign-in", "sign in to my account", "sign in with an email or mobile number",
          "How do I sign in to PhantomGuard?", ("sign in", "login", "account", "email", "mobile", "otp"),
          "Use the email address or mobile number linked to your account, then follow the sign-in method shown. If you previously saved a security question, you can use that option instead of a one-time code."),
    Topic("one-time sign-in codes", "receive a one-time sign-in code", "send a sign-in code by email or SMS",
          "How do one-time sign-in codes work?", ("otp", "code", "sms", "email", "delivery", "resend"),
          "PhantomGuard sends a one-time code to the email address or mobile number you entered when delivery is configured. Check the destination and spam folder, wait for the resend timer, and try again. SMS or email delivery must be configured by the site operator."),
    Topic("security-question sign-in", "sign in with my saved security question", "sign in without a one-time code using a saved security question",
          "Can I sign in with a security question?", ("security question", "answer", "login", "sign in", "otp"),
          "Yes. A security question can be used after it has already been enrolled for your account. Choose the security-question option on the sign-in page and enter the saved answer; one-time-code sign-in remains available."),
    Topic("enrolling a security question", "set up a security question for my account", "save a security question in my profile",
          "How do I set up a security question?", ("security question", "profile", "enroll", "setup", "answer"),
          "Sign in first, open Profile, and use the security-question sign-in section to save a question and answer. Choose an invented answer that is difficult to find online; the answer is stored as a protected hash."),
    Topic("linking an email or phone", "link a second email address or phone number", "link an email address or mobile number to my account",
          "How do I link another sign-in method?", ("link", "email", "phone", "mobile", "account", "verify"),
          "Open Profile and use the account-linking controls to add an email address or mobile number. PhantomGuard verifies the new address with a code before linking it to your signed-in account."),
    Topic("profile and account details", "view my profile and account details", "show my account details and profile options",
          "Where can I find my profile?", ("profile", "account", "details", "sessions", "security"),
          "Open Profile from the navigation. It contains your account details, sign-in options, security-question controls, active sessions, and your monitoring switch."),
    Topic("signing out everywhere", "sign out of all active sessions", "end all active sessions for my account",
          "How do I sign out of every session?", ("sign out", "logout", "session", "profile", "account"),
          "Open Profile and use the sign-out-everywhere control to end your other active sessions. A normal sign-out ends only the current session."),
    Topic("updating a security question", "change my saved security question or answer", "update the security question in my profile",
          "How can I change my security question?", ("security question", "change", "update", "profile", "answer"),
          "After signing in, open Profile and update the security-question section. You must be signed in to change the saved question or answer."),
    Topic("turning on monitoring", "turn on 24/7 monitoring", "monitor the sources I have configured and permitted",
          "When should I turn on 24/7 monitoring?", ("monitor", "monitoring", "watcher", "24/7", "start", "enable", "activate", "on", "settings", "profile"),
          "Use the monitoring switch in Profile or Settings. Monitoring starts only for sources you have configured and explicitly permitted; check the status shown beside the switch."),
    Topic("turning off monitoring", "turn off 24/7 monitoring", "stop the active PhantomGuard watchers",
          "Can I turn monitoring off?", ("monitor", "monitoring", "watcher", "24/7", "stop", "off", "settings", "profile"),
          "Switch 24/7 monitoring off from Profile or Settings. PhantomGuard stops the active watchers for your account; manual scans remain available."),
    Topic("monitoring watchers", "see what the 24/7 watchers monitor", "monitor configured clipboard, folder, or inbox sources",
          "What does 24/7 monitoring watch?", ("monitor", "monitoring", "watcher", "clipboard", "folder", "inbox", "source"),
          "The available watchers cover configured sources such as clipboard content, selected folders, and inbox mail. They are permission-gated; review the source list and permissions before enabling them."),
    Topic("monitoring permission", "review or grant monitoring permission", "start monitoring only after I give permission",
          "Why does monitoring ask for permission?", ("monitor", "monitoring", "permission", "consent", "watcher", "privacy"),
          "Monitoring can access configured sources, so PhantomGuard requires explicit permission before starting those watchers. You can review or revoke monitoring permission from the monitoring controls."),
    Topic("monitoring status", "check whether my watchers are running", "show the current monitoring status",
          "How can I check monitoring status?", ("monitor", "monitoring", "status", "watcher", "running", "error"),
          "Open the Live Monitoring section or the monitoring card in Profile or Settings. The page shows whether monitoring is on, which permitted watchers are active, and any watcher error reported by the backend."),
    Topic("monitoring events in history", "see monitoring events and their times", "show timestamped monitoring activity in history",
          "Where can I see monitoring activity?", ("monitor", "monitoring", "history", "activity", "timestamp", "time"),
          "Open History to see scan activity and monitoring events together with their timestamps. Use the available filters to narrow the timeline."),
    Topic("scan history", "view my previous scans", "show the history of my scans",
          "Where can I find my scan history?", ("scan", "history", "previous", "past", "checks", "timeline"),
          "Open History from the navigation to see your previous checks. Select a scan entry to open its full report."),
    Topic("history filters", "filter my scan and monitoring history", "show only selected activity types in history",
          "How do I filter the history?", ("history", "filter", "scan", "monitoring", "activity", "level"),
          "Open History and use the filters at the top of the timeline. You can narrow the displayed activity using the options available on that page."),
    Topic("text-message scanning", "scan a text message or email", "analyze suspicious text for social-engineering signs",
          "How do I scan text?", ("scan", "text", "message", "email", "sms", "paste"),
          "On the main protection page, paste the message into the text box and choose Check it. The detector analyzes the text and any links it finds, then saves the result in your history."),
    Topic("file scanning", "scan an uploaded file", "analyze a supported file from the protection page",
          "How do I scan a file?", ("scan", "file", "upload", "drop", "browse", "document"),
          "On the main protection page, drop a supported file into the upload area or click it to browse. PhantomGuard routes supported image, audio, video, or text files to the relevant detector."),
    Topic("voice and audio scanning", "scan a voice recording or audio file", "analyze audio for synthetic-speech signs",
          "How do I scan a voice recording?", ("scan", "voice", "audio", "recording", "speech", "transcribe"),
          "Upload a supported audio recording from the main protection page. The voice detector checks acoustic signs and can transcribe speech so its wording can also be checked by the text detector."),
    Topic("video scanning", "scan a video clip", "analyze a video for manipulation or deepfake signs",
          "How do I scan a video?", ("scan", "video", "clip", "deepfake", "face", "upload"),
          "Upload a supported video clip from the main protection page. The video detector checks frames for manipulation signals; results are estimates, not proof of authenticity."),
    Topic("multimodal scanning", "scan text, audio, and video together", "combine text, voice, and video checks into one result",
          "Can I run a multimodal scan?", ("scan", "multimodal", "multi", "text", "audio", "voice", "video", "combine"),
          "Yes. The multimodal scan combines the available text, voice, and video analysis into one report. You can also drop a supported file or paste text on the main protection page for automatic routing."),
    Topic("the SEPS score", "understand a SEPS score", "explain the Social Engineering Probability Score",
          "What does SEPS mean?", ("seps", "score", "social engineering", "probability", "meaning"),
          "SEPS means Social Engineering Probability Score. It is PhantomGuard's 0-100 estimate based on the detector results; it is a risk signal, not certainty or a guarantee."),
    Topic("SEPS risk bands", "understand the SEPS risk bands", "show how low, suspicious, and high scores are grouped",
          "How are SEPS scores grouped?", ("seps", "score", "band", "low", "suspicious", "high", "threshold"),
          "PhantomGuard labels scores below 40 low risk, 40-69 suspicious, and 70 or higher high risk. Always read the indicators and recommendation too; a score is not a definitive verdict."),
    Topic("scan indicators", "understand the indicators in a scan report", "explain the evidence listed by a detector",
          "What do the scan indicators mean?", ("indicator", "evidence", "report", "detector", "result", "sign"),
          "Indicators describe signals a detector found, such as pressure language, a suspicious link, or media artifacts. Open the full report to see each indicator's details and the layer that produced it."),
    Topic("false positives", "review a result that seems incorrectly suspicious", "submit feedback when a safe item is flagged",
          "What should I do about a false positive?", ("false positive", "wrong", "safe", "flagged", "feedback", "suspicious"),
          "Open the scan report and use its feedback control to mark a result you believe is wrong. Verify the item through a trusted channel first; feedback is queued for review and does not instantly change a detector."),
    Topic("false negatives", "review a suspicious item that looked safe", "report a scan that may have missed a threat",
          "What if a scam looked safe?", ("false negative", "missed", "scam", "safe", "wrong", "feedback"),
          "Do not rely on a low score alone. Verify urgent requests independently, and submit feedback from the scan report if you believe the detector missed a threat."),
    Topic("checking links", "check a suspicious link in a message", "look for suspicious URLs in scanned text",
          "Can PhantomGuard check links?", ("link", "url", "website", "domain", "shortener", "scan", "text"),
          "Yes. When you scan text, PhantomGuard checks links for signals such as look-alike domains, shorteners, IP-based links, and unusual characters. Do not open a suspicious link just to test it."),
    Topic("supported uploads", "see which files I can upload", "accept supported image, audio, video, and text files",
          "Which file types can I scan?", ("file", "type", "format", "upload", "image", "audio", "video", "text"),
          "The upload control accepts common image, video, and audio files, plus text, email, message, Markdown, HTML, and CSV files. The backend may apply additional format or size limits."),
    Topic("scan privacy", "understand how scan data is handled", "process scans locally on this device",
          "Are my scans sent to an external AI?", ("privacy", "local", "device", "external", "upload", "data", "scan"),
          "Scanning and the website Q&A guide run on the PhantomGuard backend for this installation. The local guide does not send questions to an external AI provider. Email or SMS services may be contacted only for configured sign-in delivery."),
    Topic("full scan reports", "open the full details for a scan", "show the complete report for a scan in history",
          "How do I open a full scan report?", ("scan", "report", "details", "history", "result", "open"),
          "Open History or the recent-checks list and select the scan you want to inspect. The full report includes its verdict, SEPS, detector results, indicators, and recommendation when available."),
    Topic("scan feedback", "submit feedback on a scan result", "confirm whether a scanned item was safe or a scam",
          "How do I give feedback on a scan?", ("feedback", "scan", "verdict", "confirm", "safe", "scam"),
          "Open the scan report and choose the feedback option that matches what you confirmed. Feedback is associated with your account and may be used in a later local learning cycle."),
    Topic("the Learning section", "find the Learning section", "open the lessons about spotting social engineering",
          "What is the Learning section?", ("learning", "learn", "lesson", "education", "training"),
          "Open Learning from the navigation for short lessons about scams, verification, and media manipulation. The page also includes an interactive knowledge check."),
    Topic("detector learning", "understand how confirmed feedback affects learning", "queue scan feedback for a later learning cycle",
          "Does feedback retrain the detector immediately?", ("learning", "feedback", "train", "model", "detector", "cycle"),
          "No. Feedback is recorded and may be included in a later local learning cycle; it does not immediately retrain or change a scan result. The Learning page and training history show the available learning information."),
    Topic("the Learning quiz", "take the Learning quiz", "answer the knowledge-check questions",
          "How do I use the Learning quiz?", ("learning", "quiz", "question", "answer", "retry"),
          "Open Learning and choose an answer in the quiz. The page explains the result and lets you retry the questions."),
    Topic("dashboard statistics", "understand the dashboard statistics", "see my scan totals and recent activity",
          "What do the dashboard numbers show?", ("dashboard", "statistics", "stats", "checks", "threats", "clean", "account"),
          "The main protection page summarizes your checks, threats found, items that looked clean, and feedback queued for learning. Your History page contains the individual scan and monitoring events."),
    Topic("detector availability", "check whether the detection engines are available", "show the status of text, voice, and video engines",
          "How do I check detector availability?", ("engine", "detector", "availability", "status", "text", "voice", "video"),
          "Open the dashboard status area or Settings to see whether the backend and detection engines are available. Some optional neural models may be unavailable until their dependencies or model files are installed."),
    Topic("using the website guide", "ask the built-in website guide a question", "answer questions about PhantomGuard's website and features",
          "How do I use the PhantomGuard guide?", ("assistant", "guide", "help", "question", "local", "website"),
          "Open the assistant using the AI button and ask a question about PhantomGuard's pages, account, scans, monitoring, history, Learning, or settings. Choose a suggested question to get started."),
    Topic("assistant scope", "ask questions about PhantomGuard features", "answer PhantomGuard website questions only",
          "What can the website assistant answer?", ("assistant", "guide", "scope", "website", "feature", "help"),
          "The assistant is a local help guide for PhantomGuard's website and features. It can explain account access, scanning, SEPS, monitoring, History, Learning, and Settings; it is not a general-purpose chatbot."),
    Topic("assistant without an API key", "use the website assistant without an API key", "answer website questions with the built-in local guide",
          "Do I need an API key for the website guide?", ("assistant", "api", "key", "local", "provider", "guide"),
          "No. The website assistant uses a built-in local FAQ guide and does not require an API key or external AI provider."),
    Topic("optional provider keys", "manage optional provider keys in Settings", "store or test an external AI provider key",
          "Where are optional provider keys managed?", ("provider", "api", "key", "settings", "external", "encrypted"),
          "Settings contains the optional provider-key controls. Those keys are not needed by, and are not used by, the local website Q&A guide."),
    Topic("email delivery settings", "configure email sign-in delivery", "send sign-in codes through configured SMTP settings",
          "How do I configure email delivery?", ("email", "smtp", "gmail", "sign-in", "code", "settings"),
          "Email delivery is configured by the site operator in the backend environment, not by an end user in the assistant. For Gmail, the operator needs the SMTP host, port, account, and an App Password, then must restart the backend."),
    Topic("SMS delivery settings", "configure SMS sign-in delivery", "send sign-in codes through a configured SMS gateway",
          "How do I configure SMS delivery?", ("sms", "gateway", "fast2sms", "sign-in", "code", "settings"),
          "SMS delivery is configured by the site operator in the backend environment. Set the supported SMS provider and its required credentials and template, then restart the backend; never paste provider secrets into chat."),
    Topic("monitoring source setup", "choose the sources used by monitoring", "configure clipboard, folder, or inbox watchers",
          "How do I choose monitoring sources?", ("monitor", "watcher", "clipboard", "folder", "inbox", "source", "configure"),
          "Open Live Monitoring or Settings to review the available watcher configuration. Select only sources you intend to monitor, grant the requested permission, and then turn monitoring on."),
    Topic("monitoring from Settings", "control monitoring from Settings", "turn monitoring on or off from Settings",
          "Can I control monitoring from Settings?", ("monitor", "monitoring", "settings", "switch", "on", "off"),
          "Yes. Settings includes a 24/7 monitoring switch and status text. Profile has a matching control, and both use the same account-level monitoring state."),
    Topic("manual and continuous scanning", "compare manual scans with 24/7 monitoring", "run a manual scan while monitoring is off",
          "Can I scan without turning on monitoring?", ("manual", "scan", "monitor", "monitoring", "off", "continuous"),
          "Yes. Manual scans are available from the main protection page even when 24/7 monitoring is off. Monitoring is a separate, optional feature that watches only permitted sources."),
    Topic("responding to a suspicious message", "verify a suspicious message safely", "explain safe next steps for a suspicious message",
          "What should I do with a suspicious message?", ("suspicious", "message", "verify", "safe", "scam", "link"),
          "Do not use links or phone numbers supplied in the message. Contact the person or organization through a contact method you already trust, and use the scan report as a signal rather than proof."),
    Topic("starting the local website", "start the local PhantomGuard website", "open the dashboard while the backend is running",
          "How do I open the PhantomGuard website locally?", ("start", "run", "local", "website", "backend", "dashboard"),
          "Start the PhantomGuard backend using the project's run instructions, then open the local dashboard URL shown by the server, usually http://127.0.0.1:8000. Keep the backend running while you use the site."),
    Topic("unavailable detection engines", "troubleshoot an unavailable detection engine", "understand why a detector is not ready",
          "What if a detection engine is unavailable?", ("engine", "detector", "unavailable", "error", "model", "install"),
          "Check the engine status in the dashboard and the backend startup log for the reported dependency or model issue. The text detector has a lightweight fallback; optional neural voice or video components may need their documented packages or model files."),
    Topic("active account sessions", "review my active account sessions", "see the sessions linked to my account",
          "Where can I review active sessions?", ("session", "active", "profile", "account", "security", "device"),
          "Open Profile and review the active-sessions section. If a session is unfamiliar, use the sign-out-everywhere control and sign in again."),
    Topic("finding website sections", "find the different PhantomGuard sections", "navigate to Profile, Live Monitoring, History, Learning, or Settings",
          "Where are the website sections?", ("navigation", "section", "profile", "monitoring", "history", "learning", "settings"),
          "Use the navigation menu to open the main protection page, Profile, Live Monitoring, History, Analytics, Learning, and Settings. On smaller screens, use the bottom navigation for the primary sections."),
    Topic("the website assistant and scanning", "use the scanner instead of asking the assistant to analyze a message", "scan a suspicious message with the real detectors",
          "Does the assistant scan messages for me?", ("assistant", "scan", "message", "detector", "analyze", "check"),
          "The website assistant answers PhantomGuard help questions; it does not analyze message content or produce a SEPS score. Use the Check something area or upload control to run the real detectors."),
    Topic("SEPS limitations", "understand the limits of a SEPS score", "explain why a detector score is not a guarantee",
          "Is a SEPS score a guarantee?", ("seps", "score", "guarantee", "certainty", "limitation", "accuracy"),
          "No. SEPS is an estimate based on available detector signals, not proof that something is safe or malicious. Verify urgent requests independently and review the report indicators."),
)


_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOP_WORDS = frozenset({
    "a", "an", "and", "are", "about", "can", "could", "do", "does", "for",
    "from", "help", "how", "i", "in", "is", "it", "me", "my", "of", "please",
    "should", "show", "see", "tell", "that", "the", "this", "to", "t", "what", "where", "with",
    "work", "works", "you", "your", "phantomguard", "website",
})
_SYNONYMS = {
    "login": "signin", "signin": "signin", "signing": "signin", "sign": "signin",
    "log": "signin",
    "logout": "signout", "logging": "login",
    "enabled": "enable", "activate": "enable", "activated": "enable",
    "scanning": "scan", "scanned": "scan", "scans": "scan",
    "monitoring": "monitor", "watchers": "watcher", "watching": "watcher",
    "messages": "message", "emails": "email", "phones": "phone", "codes": "code",
    "videos": "video", "files": "file", "settings": "setting", "questions": "question",
    "models": "model", "engines": "engine", "detectors": "detector", "sessions": "session",
}


def _terms(value: str) -> frozenset[str]:
    return frozenset(
        _SYNONYMS.get(token, token)
        for token in _TOKEN_RE.findall(value.lower())
        if token not in _STOP_WORDS
    )


def _normalise(value: str) -> str:
    return " ".join(sorted(_terms(value)))


def _build_corpus() -> tuple[FAQEntry, ...]:
    entries: list[FAQEntry] = []
    for topic in TOPICS:
        phrases = (
            topic.question,
            f"How do I {topic.task}?",
            f"Where can I {topic.task}?",
            f"Can PhantomGuard {topic.capability}?",
            f"How does {topic.feature} work?",
            f"What should I know about {topic.feature}?",
            f"Help me with {topic.feature}.",
            f"Where do I find {topic.feature}?",
        )
        terms = _terms(" ".join((topic.feature, topic.task, topic.capability,
                                 topic.question, *topic.keywords)))
        entries.extend(FAQEntry(topic.feature, phrase, topic.answer, terms)
                       for phrase in phrases)
    return tuple(entries)


CORPUS = _build_corpus()
FAQ_COUNT = len(CORPUS)
SUGGESTIONS = (
    "How do I turn on 24/7 monitoring?",
    "Where can I find my scan history?",
    "What does my SEPS score mean?",
    "How do I scan a voice recording?",
    "Do I need an API key for the website assistant?",
)
OUT_OF_SCOPE = (
    "I can help with PhantomGuard's website, account, scans, monitoring, history, "
    "Learning, and settings. I can't answer general questions; ask me about one of "
    "those features."
)

_EXACT = {_normalise(entry.question): entry for entry in CORPUS}
_TOPIC_ENTRIES = {entry.topic: entry for entry in CORPUS}
_TOPIC_FREQUENCY = Counter(
    term for terms in {entry.terms for entry in CORPUS} for term in terms
)
_IDF = {
    term: math.log((len(TOPICS) + 1) / (count + 1)) + 1
    for term, count in _TOPIC_FREQUENCY.items()
}
_SINGLE_TERM_TOPICS = {
    "assistant": "assistant scope",
    "history": "scan history",
    "learning": "the Learning section",
    "monitor": "monitoring status",
    "otp": "one-time sign-in codes",
    "privacy": "scan privacy",
    "profile": "profile and account details",
    "signin": "account sign-in",
    "seps": "the SEPS score",
    "setting": "finding website sections",
    "video": "video scanning",
    "voice": "voice and audio scanning",
    "audio": "voice and audio scanning",
}


def find_entry(question: str) -> FAQEntry | None:
    """Return a confident local FAQ match, or None for an unsupported question."""
    exact = _EXACT.get(_normalise(question))
    if exact:
        return exact

    query_terms = _terms(question)
    if not query_terms:
        return None
    if query_terms == frozenset({"security", "question"}):
        return _TOPIC_ENTRIES["enrolling a security question"]
    if "monitor" in query_terms and "history" in query_terms:
        return _TOPIC_ENTRIES["monitoring events in history"]
    if len(query_terms) == 1:
        topic = _SINGLE_TERM_TOPICS.get(next(iter(query_terms)))
        if topic:
            return _TOPIC_ENTRIES[topic]
    query_weight = sum(_IDF.get(term, 1.0) for term in query_terms)
    best_by_topic: dict[str, tuple[float, FAQEntry]] = {}
    for entry in CORPUS:
        overlap = query_terms & entry.terms
        if not overlap:
            continue
        overlap_weight = sum(_IDF.get(term, 1.0) for term in overlap)
        topic_weight = sum(_IDF.get(term, 1.0) for term in entry.terms)
        coverage = overlap_weight / query_weight
        precision = overlap_weight / topic_weight
        score = 0.78 * coverage + 0.22 * precision
        current = best_by_topic.get(entry.topic)
        if current is None or score > current[0]:
            best_by_topic[entry.topic] = (score, entry)
    scored = list(best_by_topic.values())
    if not scored:
        return None

    scored.sort(key=lambda result: result[0], reverse=True)
    best_score, best = scored[0]
    if best_score < 0.48:
        return None
    if len(query_terms) == 1 and _TOPIC_FREQUENCY.get(next(iter(query_terms)), 0) > 1:
        return None
    if len(scored) > 1 and best_score - scored[1][0] < 0.045:
        return None
    return best


def answer(question: str) -> str:
    entry = find_entry(question)
    return entry.answer if entry else OUT_OF_SCOPE


def answer_chunks(text: str) -> tuple[str, ...]:
    """Split a local answer into SSE-friendly chunks without losing whitespace."""
    return tuple(re.findall(r"\S+\s*", text))
