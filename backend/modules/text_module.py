"""
PhantomGuard - Layer 1: Text Detection (Intent Manipulation Detector).

Two engines run on every message and are blended into one Text Risk Score:

  A. Statistical model  - the calibrated TF-IDF classifier trained by
     train_text.py on real phishing email + Enron + SMS-spam data, optionally
     blended with a fine-tuned phishing BERT when transformers is installed.
  B. Manipulation engine - an explainable rule bank that names *which*
     psychological technique is being used (urgency, authority impersonation,
     threat, credential harvesting, deception) plus URL/structural forensics.

Engine B is what makes the verdict explainable, which is the whole point of the
Explainable-AI box in the architecture: a probability alone tells a user
nothing, "this message uses time pressure + authority impersonation and asks
you to enter credentials on a look-alike domain" tells them everything.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(HERE, "models", "text_model.joblib")

# Optional fine-tuned BERT. Set PG_TEXT_BERT="" to disable entirely.
BERT_MODEL = os.environ.get("PG_TEXT_BERT", "ealvaradob/bert-finetuned-phishing")


# --------------------------------------------------------------------------
# Manipulation technique rule bank
# --------------------------------------------------------------------------
@dataclass
class Technique:
    key: str
    name: str
    weight: float           # how much a hit contributes to the rule score
    patterns: list[str]
    description: str
    cap: int = 3            # max number of hits that still add score


TECHNIQUES: list[Technique] = [
    Technique(
        key="urgency",
        name="Urgency / Time Pressure",
        weight=13.0,
        description="Forces a fast decision so the target has no time to verify.",
        patterns=[
            r"\b(urgent|urgently|immediate(?:ly)?|right away|asap|as soon as possible)\b",
            r"\b(within|in)\s+(?:the\s+next\s+)?\d+\s*(?:minutes?|hours?|hrs?|days?)\b",
            r"\b(expires?|expiring|expired)\s+(?:today|tomorrow|soon|shortly|in\b)",
            r"\b(act|respond|reply|confirm|verify|update)\s+(?:now|immediately|today|at once)\b",
            r"\b(last|final)\s+(?:chance|warning|notice|reminder|opportunity)\b",
            r"\b(time[- ]sensitive|deadline|hurry|don'?t delay|do not delay)\b",
            r"\b(limited time|offer ends|while supplies last|only \d+ left)\b",
        ],
    ),
    Technique(
        key="authority",
        name="Authority Impersonation",
        weight=14.0,
        description="Claims to be a bank, IT admin, executive or government body.",
        patterns=[
            r"\b(?:your\s+)?(?:it|system|network|security)\s+(?:admin(?:istrator)?|department|team|desk)\b",
            r"\b(help ?desk|support team|technical support|customer (?:service|support|care))\b",
            r"\b(?:this is|i am|i'?m)\s+(?:the\s+)?(?:ceo|cfo|cto|coo|director|manager|president|chairman)\b",
            r"\b(?:on behalf of|from)\s+(?:the\s+)?(?:ceo|cfo|management|board|head office)\b",
            r"\b(microsoft|apple|google|amazon|paypal|netflix|fedex|dhl|ups|irs|hmrc|income tax)\b.{0,40}\b(?:team|support|security|account|service|department)\b",
            r"\b(bank|banking)\s+(?:security|fraud|verification)\s+(?:team|department|unit)\b",
            r"\b(police|law enforcement|federal|cyber ?crime|court|legal department)\b",
        ],
    ),
    Technique(
        key="threat",
        name="Threat / Fear Induction",
        weight=15.0,
        description="Threatens loss, punishment or exposure to induce panic.",
        patterns=[
            r"\b(?:account|access|service|card|policy)\s+(?:will be|has been|is)\s+(?:suspend|block|lock|close|terminat|deactivat|restrict|disabl)\w*",
            r"\b(suspend(?:ed|ing)?|blocked|locked|terminated|deactivated|permanently closed)\b.{0,40}\b(?:account|access|card)\b",
            r"\b(unauthorized|unusual|suspicious)\s+(?:login|sign[- ]?in|access|activity|transaction|attempt)\b",
            r"\b(legal action|lawsuit|prosecut\w+|arrest|warrant|fine|penalty|court case)\b",
            r"\b(?:you (?:will|may) )?(?:lose|forfeit)\s+(?:access|your\s+\w+|all\s+\w+)\b",
            r"\b(failure to (?:comply|respond|act|verify)|if you (?:do not|don'?t|fail to))\b",
            r"\b(virus|malware|trojan|infected|compromised|hacked|breach(?:ed)?)\b",
        ],
    ),
    Technique(
        key="credential",
        name="Credential Harvesting",
        weight=18.0,
        description="Asks for passwords, OTPs, card or identity data — the payload.",
        patterns=[
            r"\b(?:verify|confirm|update|validate|re-?enter|provide|submit)\s+(?:your\s+)?(?:account|identity|password|login|credentials|details|information|card|payment)\b",
            r"\b(password|passcode|pin\b|otp\b|one[- ]time (?:password|code|pin)|security code|cvv|cvc)\b",
            r"\b(?:card|credit card|debit card|account)\s+(?:number|details|information)\b",
            r"\b(social security|ssn|aadhaar|aadhar|pan (?:card|number)|passport (?:number|details))\b",
            r"\b(?:click|tap|follow|open)\s+(?:the\s+|this\s+|below\s+)?(?:link|button|url|here)\b.{0,60}\b(?:verify|confirm|login|sign ?in|update|secure|restore|unlock)\b",
            r"\b(?:log ?in|sign ?in)\s+(?:to\s+)?(?:your\s+account\s+)?(?:here|below|via (?:this|the) link|using the link)\b",
            r"\b(?:reset|change)\s+your\s+password\s+(?:here|now|immediately|using)\b",
        ],
    ),
    Technique(
        key="deception",
        name="Deception / False Information",
        weight=12.0,
        description="Fake prizes, refunds, deliveries or invoices that never existed.",
        patterns=[
            r"\b(?:you(?:'ve| have)?\s+)?(?:won|win|winner|selected|chosen)\b.{0,50}\b(?:prize|lottery|award|gift|reward|jackpot|cash)\b",
            r"\b(congratulations|congrats)\b.{0,60}\b(?:won|winner|selected|qualified|eligible)\b",
            r"\b(refund|rebate|cashback|compensation|settlement)\b.{0,40}\b(?:pending|waiting|approved|claim|process)\b",
            r"\b(?:package|parcel|shipment|delivery|order)\b.{0,40}\b(?:held|pending|failed|could not|unable to|customs|address)\b",
            r"\b(?:unpaid|outstanding|overdue)\s+(?:invoice|bill|fee|charge|payment|tax)\b",
            r"\b(free|no cost|zero cost|100% free)\b.{0,30}\b(?:gift|trial|iphone|voucher|coupon|reward)\b",
            r"\b(inheritance|beneficiary|next of kin|unclaimed funds|dormant account)\b",
        ],
    ),
    Technique(
        key="financial",
        name="Financial Lure / Payment Request",
        weight=14.0,
        description="Pushes a transfer, crypto payment or gift-card purchase.",
        patterns=[
            r"\b(wire transfer|bank transfer|money transfer|western union|moneygram)\b",
            r"\b(bitcoin|btc|ethereum|eth|usdt|crypto(?:currency)?\s+(?:wallet|payment|address))\b",
            r"\b(gift ?card|itunes card|google play card|steam card|amazon card)s?\b",
            r"\b(?:send|transfer|pay|deposit|remit)\s+(?:me\s+|us\s+)?(?:\$|usd|eur|gbp|inr|rs\.?|₹|£|€)\s*[\d,]+",
            r"\b(?:processing|clearance|handling|release|delivery|customs)\s+fee\b",
            r"\b(investment opportunity|guaranteed returns?|double your money|high returns?|risk[- ]free profit)\b",
        ],
    ),
    Technique(
        key="secrecy",
        name="Secrecy / Isolation",
        weight=13.0,
        description="Tells the target not to tell anyone — cuts off verification.",
        patterns=[
            r"\b(?:do not|don'?t|never)\s+(?:tell|inform|share|discuss|mention|disclose)\b.{0,40}\b(?:anyone|anybody|colleagues?|family|bank|police|staff)\b",
            r"\b(?:keep|treat)\s+(?:this|it)\s+(?:strictly\s+)?(?:confidential|private|between us|secret)\b",
            r"\b(?:this is a\s+)?(?:confidential|discreet|private)\s+(?:matter|transaction|request|assignment)\b",
            r"\b(?:i'?m|i am)\s+(?:in|going into)\s+(?:a\s+)?(?:meeting|conference)\b.{0,50}\b(?:can'?t|cannot|unable to)\s+(?:talk|call|speak)\b",
            r"\b(?:only|just)\s+(?:email|text|message|whatsapp)\s+me\b",
        ],
    ),
    Technique(
        key="pretext",
        name="Unusual Request / Pretexting",
        weight=10.0,
        description="An out-of-band favour that bypasses the normal process.",
        patterns=[
            r"\b(?:are you )?(?:available|at your desk|free)\s*\?",
            r"\b(?:i need|need)\s+(?:a\s+)?(?:quick\s+)?(?:favou?r|help|assistance)\b",
            r"\b(?:handle|process|complete)\s+this\s+(?:for me|quickly|discreetly|right away)\b",
            r"\b(?:change|update)\s+(?:the\s+)?(?:bank|payment|account|payroll|direct deposit)\s+(?:details|information|account)\b",
            r"\b(?:new|updated|different)\s+(?:bank|account|payment)\s+details\b",
        ],
    ),
    Technique(
        key="generic",
        name="Impersonal / Mass-Mailed Greeting",
        weight=6.0,
        cap=1,
        description="No real name — the message went to thousands of people.",
        patterns=[
            r"^\s*dear\s+(?:customer|user|client|member|sir(?:/|\s+or\s+)?madam|account holder|valued customer|email user)\b",
            r"\bdear\s+(?:customer|user|client|member|account holder|valued customer|email user)\b",
            r"\battention\s*:?\s*(?:customer|user|account holder|all users)\b",
        ],
    ),
]

# --------------------------------------------------------------------------
# URL / structural forensics
# --------------------------------------------------------------------------
URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.I)
IP_URL_RE = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}", re.I)
AT_IN_URL_RE = re.compile(r"https?://[^\s/]*@", re.I)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly", "t.ly",
    "bit.do", "soo.gd", "s2r.co", "clicky.me", "qr.ae", "adf.ly", "short.io",
}
RISKY_TLDS = {
    "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "buzz", "click",
    "link", "work", "country", "kim", "loan", "review", "date", "racing",
    "win", "bid", "stream", "download", "cam", "rest", "monster", "quest",
}
# Brands most often impersonated - a look-alike host containing these but not
# owning the registrable domain is a strong signal.
BRANDS = {
    "paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook",
    "instagram", "whatsapp", "linkedin", "dhl", "fedex", "ups", "usps",
    "chase", "wellsfargo", "hsbc", "barclays", "citibank", "santander",
    "sbi", "icici", "hdfc", "axisbank", "paytm", "phonepe", "coinbase",
    "binance", "metamask", "outlook", "office365", "dropbox", "docusign",
}
HOMOGLYPHS = re.compile(r"[а-яёα-ωΑ-Ωа-я]")  # Cyrillic/Greek in a Latin host


def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def analyze_urls(text: str) -> tuple[list[dict], float]:
    """Return (findings, score_contribution)."""
    findings: list[dict] = []
    score = 0.0
    urls = URL_RE.findall(text or "")
    if not urls:
        return findings, 0.0

    seen_hosts = set()
    for url in urls[:25]:
        raw = url if url.lower().startswith("http") else "http://" + url
        host = re.sub(r"^https?://", "", raw, flags=re.I).split("/")[0].split(":")[0]
        host = host.split("@")[-1].lower()
        reg = _registrable(host)
        if reg in seen_hosts:
            continue
        seen_hosts.add(reg)

        if IP_URL_RE.match(raw):
            findings.append({"type": "ip_url", "value": host,
                             "detail": "Link points at a raw IP address instead of a domain name"})
            score += 20
        if AT_IN_URL_RE.match(raw):
            findings.append({"type": "at_obfuscation", "value": url[:70],
                             "detail": "Link uses an '@' to hide the real destination host"})
            score += 22
        if reg in SHORTENERS:
            findings.append({"type": "shortener", "value": reg,
                             "detail": "URL shortener conceals the real destination"})
            score += 12
        tld = reg.rsplit(".", 1)[-1]
        if tld in RISKY_TLDS:
            findings.append({"type": "risky_tld", "value": reg,
                             "detail": f"Domain uses the high-abuse .{tld} top-level domain"})
            score += 12
        if HOMOGLYPHS.search(host):
            findings.append({"type": "homoglyph", "value": host,
                             "detail": "Hostname mixes non-Latin look-alike characters"})
            score += 25
        for brand in BRANDS:
            if brand in host and not reg.startswith(brand + "."):
                findings.append({"type": "brand_lookalike", "value": host,
                                 "detail": f"Host imitates '{brand}' but the real domain is {reg}"})
                score += 24
                break
        if host.count("-") >= 3 or host.count(".") >= 4:
            findings.append({"type": "complex_host", "value": host,
                             "detail": "Unusually long/hyphenated host typical of throwaway phishing domains"})
            score += 8

    if len(seen_hosts) > 6:
        findings.append({"type": "many_links", "value": str(len(seen_hosts)),
                         "detail": "Message contains an unusually high number of distinct links"})
        score += 6

    return findings, min(score, 55.0)


# --------------------------------------------------------------------------
# Engines
# --------------------------------------------------------------------------
class _StatModel:
    """Lazily loaded TF-IDF + calibrated LinearSVC pipeline."""

    def __init__(self, path: str = MODEL_PATH):
        self.path = path
        self._pipe = None
        self._tried = False
        self.metrics: dict[str, Any] = {}

    @property
    def available(self) -> bool:
        self._load()
        return self._pipe is not None

    def _load(self) -> None:
        if self._tried:
            return
        self._tried = True
        try:
            import joblib
            if os.path.exists(self.path):
                self._pipe = joblib.load(self.path)
            metrics_path = os.path.join(os.path.dirname(self.path), "text_metrics.json")
            if os.path.exists(metrics_path):
                import json
                with open(metrics_path, encoding="utf-8") as fh:
                    self.metrics = json.load(fh)
        except Exception as exc:  # pragma: no cover
            print(f"[text] statistical model unavailable: {exc}")
            self._pipe = None

    def predict(self, text: str) -> float | None:
        self._load()
        if self._pipe is None:
            return None
        try:
            return float(self._pipe.predict_proba([text])[:, 1][0])
        except Exception:
            return None

    def reload(self) -> None:
        self._tried = False
        self._pipe = None
        self._load()


class _BertModel:
    """Optional fine-tuned phishing BERT. Silently disabled when transformers
    is not installed or the weights cannot be fetched."""

    def __init__(self, name: str = BERT_MODEL):
        self.name = name
        self._pipe = None
        self._tried = False
        self.error: str | None = None

    @property
    def available(self) -> bool:
        self._load()
        return self._pipe is not None

    def _load(self) -> None:
        if self._tried:
            return
        self._tried = True
        if not self.name:
            self.error = "disabled"
            return
        try:
            from transformers import pipeline  # type: ignore
            self._pipe = pipeline(
                "text-classification", model=self.name, truncation=True, max_length=512
            )
            print(f"[text] BERT engine loaded: {self.name}")
        except Exception as exc:
            self.error = str(exc).split("\n")[0][:160]
            self._pipe = None

    def predict(self, text: str) -> float | None:
        self._load()
        if self._pipe is None:
            return None
        try:
            out = self._pipe(text[:4000])[0]
            label = str(out["label"]).lower()
            score = float(out["score"])
            positive = label in {"phishing", "spam", "scam", "label_1", "malicious", "1"}
            return score if positive else 1.0 - score
        except Exception:
            return None


# --------------------------------------------------------------------------
# Detector
# --------------------------------------------------------------------------
@dataclass
class TextResult:
    risk_score: float
    label: str
    indicators: list[dict] = field(default_factory=list)
    url_findings: list[dict] = field(default_factory=list)
    engines: dict[str, Any] = field(default_factory=dict)
    explanation: str = ""
    highlights: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "risk_score": round(self.risk_score, 1),
            "label": self.label,
            "indicators": self.indicators,
            "url_findings": self.url_findings,
            "engines": self.engines,
            "explanation": self.explanation,
            "highlights": self.highlights,
        }


class TextDetector:
    MODALITY = "text"

    def __init__(self):
        self.stat = _StatModel()
        self.bert = _BertModel()
        self._compiled = [
            (t, [re.compile(p, re.I | re.M) for p in t.patterns]) for t in TECHNIQUES
        ]

    # -- rule engine ------------------------------------------------------
    def run_rules(self, text: str) -> tuple[list[dict], list[dict], float]:
        indicators: list[dict] = []
        highlights: list[dict] = []
        raw_score = 0.0

        for tech, regexes in self._compiled:
            hits: list[str] = []
            for rx in regexes:
                for m in rx.finditer(text):
                    frag = m.group(0).strip()
                    if len(frag) > 120:
                        frag = frag[:117] + "..."
                    if frag.lower() not in {h.lower() for h in hits}:
                        hits.append(frag)
                        highlights.append(
                            {"start": m.start(), "end": m.end(),
                             "technique": tech.key, "text": frag}
                        )
                    if len(hits) >= tech.cap:
                        break
                if len(hits) >= tech.cap:
                    break
            if hits:
                # diminishing returns: 1st hit full weight, later hits half
                contribution = tech.weight * (1 + 0.5 * (len(hits) - 1))
                raw_score += contribution
                indicators.append(
                    {
                        "key": tech.key,
                        "name": tech.name,
                        "description": tech.description,
                        "severity": "high" if tech.weight >= 14 else
                                    "medium" if tech.weight >= 10 else "low",
                        "evidence": hits,
                        "hits": len(hits),
                    }
                )

        url_findings, url_score = analyze_urls(text)
        raw_score += url_score

        # A single technique in isolation is weak evidence; combinations are
        # what real social engineering looks like, so reward stacking.
        if len(indicators) >= 3:
            raw_score *= 1.12
        if len(indicators) >= 5:
            raw_score *= 1.08

        rule_score = min(raw_score, 100.0)
        return indicators, url_findings, rule_score, highlights  # type: ignore[return-value]

    # -- public -----------------------------------------------------------
    def analyze(self, text: str) -> TextResult:
        text = (text or "").strip()
        if not text:
            return TextResult(0.0, "UNKNOWN", explanation="No text supplied.")

        indicators, url_findings, rule_score, highlights = self.run_rules(text)  # type: ignore[misc]

        stat_p = self.stat.predict(text)
        bert_p = self.bert.predict(text)

        engines: dict[str, Any] = {
            "rules": {"available": True, "score": round(rule_score, 1),
                      "techniques_found": len(indicators)},
            "statistical": {"available": stat_p is not None,
                            "score": round(stat_p * 100, 1) if stat_p is not None else None,
                            "metrics": self.stat.metrics or None},
            "bert": {"available": bert_p is not None,
                     "model": self.bert.name if self.bert.name else None,
                     "score": round(bert_p * 100, 1) if bert_p is not None else None,
                     "note": self.bert.error if bert_p is None else None},
        }

        # Blend whatever engines are present. Weights favour the learned models
        # for the verdict and keep the rules meaningful for explainability.
        parts: list[tuple[float, float]] = [(rule_score, 0.35)]
        if stat_p is not None:
            parts.append((stat_p * 100, 0.40 if bert_p is not None else 0.65))
        if bert_p is not None:
            parts.append((bert_p * 100, 0.45 if stat_p is not None else 0.65))

        total_w = sum(w for _, w in parts)
        score = sum(s * w for s, w in parts) / total_w

        # Hard floor: credential harvesting + (threat or urgency) is the
        # classic phishing skeleton and must never score low.
        keys = {i["key"] for i in indicators}
        if "credential" in keys and keys & {"threat", "urgency"}:
            score = max(score, 72.0)
        if "secrecy" in keys and keys & {"financial", "authority"}:
            score = max(score, 70.0)

        score = max(0.0, min(100.0, score))
        return TextResult(
            risk_score=score,
            label=risk_label(score),
            indicators=indicators,
            url_findings=url_findings,
            engines=engines,
            explanation=build_explanation(score, indicators, url_findings),
            highlights=sorted(highlights, key=lambda h: h["start"])[:60],
        )

    def status(self) -> dict:
        return {
            "rules": {"loaded": True, "techniques": len(TECHNIQUES)},
            "statistical": {"loaded": self.stat.available, "metrics": self.stat.metrics},
            "bert": {"loaded": self.bert.available, "model": self.bert.name,
                     "note": self.bert.error},
        }


def risk_label(score: float) -> str:
    if score >= 70:
        return "HIGH RISK"
    if score >= 40:
        return "SUSPICIOUS"
    return "LOW RISK"


def build_explanation(score: float, indicators: list[dict], urls: list[dict]) -> str:
    if not indicators and not urls:
        if score < 40:
            return ("No manipulation techniques were detected and the language model "
                    "sees nothing characteristic of a scam.")
        return ("The language model flags this message even though no explicit "
                "manipulation pattern matched — treat unfamiliar senders with care.")
    names = [i["name"] for i in indicators[:4]]
    bits = []
    if names:
        bits.append("uses " + ", ".join(names[:-1]) + (" and " + names[-1] if len(names) > 1 else names[0]) if len(names) > 1 else f"uses {names[0]}")
    if urls:
        bits.append(f"contains {len(urls)} suspicious link indicator" + ("s" if len(urls) != 1 else ""))
    body = "; it ".join(bits)
    if score >= 70:
        return f"This message {body}. That combination is the standard structure of a social-engineering attack — do not respond or click anything."
    if score >= 40:
        return f"This message {body}. Verify the sender through a channel you already trust before acting."
    return f"This message {body}, but overall the signals are weak."


_detector: TextDetector | None = None


def get_detector() -> TextDetector:
    global _detector
    if _detector is None:
        _detector = TextDetector()
    return _detector
