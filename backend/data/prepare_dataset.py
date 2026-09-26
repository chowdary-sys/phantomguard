"""
PhantomGuard - Dataset preparation for the Text Detection Layer.

Builds a unified real-world scam corpus from:
  * emails-phishing.mbox  - real phishing / social-engineering emails  (label 1)
  * emails-enron.mbox     - real legitimate business emails            (label 0)
  * sms.tsv               - SMS Spam Collection, scam SMS + normal SMS (1 / 0)

Output: backend/data/scam_corpus.csv  with columns [text, label, source]
"""
from __future__ import annotations

import csv
import html
import os
import re
import sys
from email import message_from_string
from email.header import decode_header, make_header

RAW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "raw")
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scam_corpus.csv")

MAX_CHARS = 4000
MIN_CHARS = 25

_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"[ \t\r\f\v]+")
_NL_RE = re.compile(r"\n{3,}")
_B64_RE = re.compile(r"^[A-Za-z0-9+/=]{60,}$", re.M)


def clean_text(raw: str) -> str:
    """Strip HTML, entities, base64 blobs and collapse whitespace."""
    if not raw:
        return ""
    txt = _TAG_RE.sub(" ", raw)
    txt = html.unescape(txt)
    txt = _B64_RE.sub(" ", txt)
    txt = _WS_RE.sub(" ", txt)
    txt = _NL_RE.sub("\n\n", txt)
    return txt.strip()


def decode_subject(value: str) -> str:
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return value or ""


def body_of(msg) -> str:
    """Extract the best-effort plain text body of an email.message.Message."""
    parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            if ctype in ("text/plain", "text/html"):
                try:
                    payload = part.get_payload(decode=True)
                    if payload is None:
                        continue
                    charset = part.get_content_charset() or "utf-8"
                    parts.append(payload.decode(charset, errors="replace"))
                except Exception:
                    continue
    else:
        try:
            payload = msg.get_payload(decode=True)
            if payload is not None:
                charset = msg.get_content_charset() or "utf-8"
                parts.append(payload.decode(charset, errors="replace"))
            else:
                parts.append(str(msg.get_payload()))
        except Exception:
            pass
    return "\n".join(parts)


def iter_mbox(path: str):
    """Yield raw message strings from an mbox file without loading it all at once."""
    if not os.path.exists(path):
        return
    buf: list[str] = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("From ") and buf:
                yield "".join(buf)
                buf = [line]
            else:
                buf.append(line)
    if buf:
        yield "".join(buf)


def parse_mbox(path: str, label: int, source: str, limit: int | None = None):
    rows = []
    for i, raw in enumerate(iter_mbox(path)):
        if limit and len(rows) >= limit:
            break
        try:
            msg = message_from_string(raw)
        except Exception:
            continue
        subject = decode_subject(msg.get("Subject", ""))
        body = body_of(msg)
        text = clean_text(f"Subject: {subject}\n\n{body}")[:MAX_CHARS]
        if len(text) < MIN_CHARS:
            continue
        rows.append((text, label, source))
    return rows


def parse_sms(path: str):
    rows = []
    if not os.path.exists(path):
        return rows
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t", 1)
            if len(parts) != 2:
                continue
            tag, text = parts
            text = clean_text(text)
            if len(text) < 8:
                continue
            rows.append((text, 1 if tag.strip().lower() == "spam" else 0, "sms"))
    return rows


def main() -> int:
    phish = parse_mbox(os.path.join(RAW, "emails-phishing.mbox"), 1, "email_phishing")
    legit = parse_mbox(os.path.join(RAW, "emails-enron.mbox"), 0, "email_legitimate")
    sms = parse_sms(os.path.join(RAW, "sms.tsv"))

    rows = phish + legit + sms
    if not rows:
        print("No data found in", RAW, file=sys.stderr)
        return 1

    # de-duplicate on the first 300 characters
    seen, unique = set(), []
    for text, label, source in rows:
        key = text[:300].lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append((text, label, source))

    with open(OUT, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["text", "label", "source"])
        writer.writerows(unique)

    pos = sum(1 for r in unique if r[1] == 1)
    print(f"phishing emails   : {len(phish)}")
    print(f"legitimate emails : {len(legit)}")
    print(f"sms messages      : {len(sms)}")
    print(f"after de-dup      : {len(unique)}  (scam={pos}, benign={len(unique)-pos})")
    print(f"written           : {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
