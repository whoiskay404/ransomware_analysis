"""Ransom-note detection and extraction.

Handles three real-world placements of a ransom note:
  1. standalone note files dropped next to encrypted files (.txt/.hta/.html/.rtf)
  2. note templates embedded inside the encryptor binary (ASCII)
  3. note templates stored UTF-16LE (resources / .NET / Windows tooling)

and pulls out everything an incident responder needs from them: Tor addresses,
negotiation URLs, contact e-mails, Tox/Session IDs, wallet addresses, demanded
amounts, victim IDs and the note language.
"""

from __future__ import annotations

import re

NOTE_TEXT_LIMIT = 64 * 1024
NOTE_EXTENSIONS = {".txt", ".hta", ".html", ".htm", ".rtf", ".bat", ".cmd",
                   ".vbs", ".ps1", ".md", ".log", ""}

# filename patterns that commonly belong to ransom notes
NOTE_NAME_RE = re.compile(
    r"(?i)(read_?me|readme|restore|decrypt|recover|recovery|ransom|"
    r"encrypt(?:ed|ing|ion)?|files?[-_ ]?(encrypted|restored)|how[-_ ]to|"
    r"!!|!.*!)"
)

# (regex, weight, label) - scored against whitespace-normalised note text
NOTE_KEYWORDS = [
    (r"your files have been encrypted", 12, "banner: 'your files have been encrypted'"),
    (r"all your files have been encrypted", 12, "banner: 'all your files have been encrypted'"),
    (r"files? (have|has) been encrypted", 8, "phrase: 'files have been encrypted'"),
    (r"files? are encrypted", 8, "phrase: 'files are encrypted'"),
    (r"your files (are|is) now encrypted", 8, "phrase: 'your files are now encrypted'"),
    (r"decrypt(ion)? (of|for) your files", 6, "phrase about decrypting files"),
    (r"how to (recover|decrypt|restore)", 6, "instructional heading"),
    (r"restore your files", 5, "phrase: 'restore your files'"),
    (r"recover your files", 5, "phrase: 'recover your files'"),
    (r"unlock your files", 5, "phrase: 'unlock your files'"),
    (r"personal id", 6, "victim identifier field 'Personal ID'"),
    (r"victim id", 6, "victim identifier field 'Victim ID'"),
    (r"\bid\b\s*[:=]\s*\w{8,}", 3, "ID field"),
    (r"\bbtc\b|\bbitcoin\b", 5, "Bitcoin payment wording"),
    (r"\bxmr\b|monero", 5, "Monero payment wording"),
    (r"\bwallet\b", 4, "wallet reference"),
    (r"\.onion\b", 7, "Tor .onion address"),
    (r"tor browser|tor project|install tor", 6, "Tor instructions"),
    (r"\bransom\b", 5, "word 'ransom'"),
    (r"ransomware", 6, "word 'ransomware'"),
    (r"\bpayment\b", 4, "payment wording"),
    (r"decryptor|decryption tool", 5, "decryptor wording"),
    (r"double extortion|exfiltrat", 6, "data-theft extortion wording"),
    (r"we (have )?(downloaded|exfiltrated|stolen)", 6, "claim of data theft"),
    (r"leak(ed|age)? (site|page|list)", 5, "leak-site wording"),
    (r"name[- ]and[- ]shame", 5, "name-and-shame wording"),
    (r"do not (rename|modify|touch|move)", 5, "instruction: do not modify files"),
    (r"contact (us|me)", 3, "contact instruction"),
    (r"negotiat", 4, "negotiation wording"),
    (r"deadline|time limit|hours (left|remaining)", 4, "deadline wording"),
    (r"price will (double|increase)", 5, "price-increase threat"),
    (r"aes[- ]?256|rsa[- ]?2048|rsa[- ]?4096|chacha20|salsa20", 5, "cipher named in note"),
    (r"military[- ]grade", 4, "'military grade' marketing"),
    # multilingual banners (UTF-8 and UTF-16 sources both normalise here)
    (r"ваши файлы зашифрованы", 12, "Russian banner"),
    (r"ваши файлы", 8, "Russian: 'your files'"),
    (r"ihre dateien wurden", 12, "German banner"),
    (r"verschlüsselt", 7, "German: 'encrypted'"),
    (r"vos fichiers ont été", 12, "French banner"),
    (r"vos fichiers", 8, "French: 'your files'"),
    (r"tus archivos han sido", 12, "Spanish banner"),
    (r"tus archivos", 8, "Spanish: 'your files'"),
    (r"seus arquivos foram", 12, "Portuguese banner"),
    (r"dosyalarınız? .*şifrelendi", 12, "Turkish banner"),
    (r"ваші файли зашифровані", 12, "Ukrainian banner"),
    (r"文件.*已.*加密|您的文件", 10, "Chinese banner"),
    (r"ファイル.*暗号化|復元する方法", 10, "Japanese banner"),
    (r"당신의 파일.*암호화", 10, "Korean banner"),
    (r"ملفاتك .*مشفرة", 10, "Arabic banner"),
    (r"doswiadczenie|twoje pliki zostały zaszyfrowane", 12, "Polish banner"),
    (r"pliki zostały zaszyfrowane", 12, "Polish banner"),
    (r"soubory byly zašifrovány", 12, "Czech banner"),
    (r"ваших файлов", 8, "Russian genitive 'your files'"),
]

NOTE_THRESHOLD_NOTE = 8       # >= this score = definitely a ransom note
NOTE_THRESHOLD_SUSPECT = 6    # >= this score = worth a look

# --------------------------------------------------------------------------- #
# Contact / payment indicator patterns
# --------------------------------------------------------------------------- #
RE_ONION = re.compile(rb"\b([a-z2-7]{16}|[a-z2-7]{56})\.onion\b", re.I)
RE_TOX = re.compile(rb"\b[ABCDEFGHJKLMNPQRSTUVWXYZ2-7]{76}\b")
RE_SESSION = re.compile(rb"\b05[0-9a-f]{64}\b", re.I)
RE_XMR = re.compile(rb"\b4[0-9A-Za-z]{94}\b")
RE_VICTIM_ID = re.compile(
    rb"(?i)\b(personal\s?id|victim\s?id|your\s?id|your\s?id\s*number|case\s?id|"
    rb"company\s?id|affiliate\s?id|id\s*number)\b\s*[:#]?\s*([A-Za-z0-9+/=_\-]{6,80})")
RE_AMOUNT = re.compile(
    r"(?i)(?:([$€£]\s*)?(\d[\d.,]{0,18})\s*(btc|bitcoin|xmr|monero|eth|usd|eur|gbp|dollars?|euro)?)"
    r"|((btc|bitcoin|xmr|monero|usd|eur)\s*[:=]?\s*\$?\s*(\d[\d.,]{0,18}))".encode("utf-8"))
RE_AMOUNT_CONTEXT = re.compile(
    rb"(?i)(price|cost|amount|fee|payment|demand|worth|pay|decrypt(?:ion)?\s*(?:cost|price))")

LANG_MARKERS = [
    ("russian", re.compile(r"[\u0400-\u04FF]")),
    ("ukrainian", re.compile(r"[\u0400-\u04FF]")),
    ("chinese", re.compile(r"[\u4E00-\u9FFF]")),
    ("japanese", re.compile(r"[\u3040-\u30FF\u3040-\u30FF]")),
    ("korean", re.compile(r"[\uAC00-\uD7AF]")),
    ("arabic", re.compile(r"[\u0600-\u06FF]")),
    ("hebrew", re.compile(r"[\u0590-\u05FF]")),
    ("greek", re.compile(r"[\u0370-\u03FF]")),
    ("turkish", re.compile(r"dosyalar|ifrelendi", re.I)),
    ("german", re.compile(r"verschlüsselt|Ihre Dateien|Zahlung", re.I)),
    ("french", re.compile(r"vos fichiers|fichiers ont été|paiement", re.I)),
    ("spanish", re.compile(r"tus archivos|archivos han sido|pago", re.I)),
    ("portuguese", re.compile(r"seus arquivos|arquivos foram", re.I)),
    ("polish", re.compile(r"zostały zaszyfrowane|twoje pliki", re.I)),
    ("english", re.compile(r"\byour files\b|\bencrypted\b|\bpayment\b", re.I)),
]

_KEYWORD_RX = [(re.compile(p, re.I), w, label) for p, w, label in NOTE_KEYWORDS]


def normalise_text(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def decode_text(data: bytes):
    """Return (text, encoding) choosing the most plausible decoding."""
    if not data:
        return "", None
    if data[:2] in (b"\xff\xfe", b"\xfe\xff") or data[:4] in (
            b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff"):
        try:
            return data.decode("utf-16"), "utf-16-bom"
        except Exception:
            pass
    # UTF-16 without BOM: lots of NULs in an otherwise text file
    sample = data[:4096]
    nuls = sample.count(0)
    if sample and nuls / len(sample) > 0.2 and nuls > 16:
        try:
            t = sample[1:].decode("utf-16le") if sample[0] == 0 else sample.decode("utf-16le")
            if sum(1 for c in t if c.isprintable() or c in "\r\n\t") / max(1, len(t)) > 0.85:
                return data.decode("utf-16le", "replace"), "utf-16le"
        except Exception:
            pass
    for enc in ("utf-8-sig", "utf-8"):
        try:
            return data.decode(enc), enc
        except Exception:
            continue
    return data.decode("latin-1", "replace"), "latin-1"


def detect_languages(text: str, limit: int = 4):
    langs = []
    for name, rx in LANG_MARKERS:
        if rx.search(text):
            if name in ("russian", "ukrainian") and "russian" in langs:
                # shared alphabet: only call it Ukrainian on distinct words
                if name == "ukrainian" and not re.search(
                        r"[\u0490\u045E\u0456\u0454]", text):
                    continue
            if name not in langs:
                langs.append(name)
    return langs[:limit]


def score_note_text(text: str, path: str = ""):
    """Score free text as a ransom note. Returns (score, reasons, matched)."""
    if not text:
        return 0, [], []
    norm = normalise_text(text)
    score = 0
    reasons = []
    matched = []
    for rx, weight, label in _KEYWORD_RX:
        m = rx.search(norm)
        if m:
            score += weight
            reasons.append(label)
            matched.append(m.group(0)[:80])
    if path:
        name = path.replace("\\", "/").rsplit("/", 1)[-1]
        if NOTE_NAME_RE.search(name):
            score += 4
            reasons.append("filename '%s' matches common note naming" % name)
    return score, reasons, matched


def is_ransom_note_file(path: str, data: bytes):
    """Classify a standalone file as a ransom note (or not)."""
    text, encoding = decode_text(data)
    score, reasons, matched = score_note_text(text, path)
    sample = data[:8192]
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    textlike = bool(sample) and printable / len(sample) > 0.85
    if not textlike:
        # binary carriers (PE, images) are handled by extract_embedded_notes;
        # a note banner inside a binary is not a standalone note file
        return {"is_note": False, "suspect": False, "score": score,
                "reasons": reasons, "encoding": encoding, "languages": []}
    is_note = score >= NOTE_THRESHOLD_NOTE
    suspect = NOTE_THRESHOLD_SUSPECT <= score < NOTE_THRESHOLD_NOTE
    return {
        "is_note": is_note,
        "suspect": suspect,
        "score": score,
        "reasons": reasons,
        "matched_keywords": matched[:8],
        "encoding": encoding,
        "languages": detect_languages(text),
        "length": len(text),
        "text": text if is_note else None,
    }


# --------------------------------------------------------------------------- #
# Contact extraction
# --------------------------------------------------------------------------- #

def _uniq(items, cap=60):
    out = []
    seen = set()
    for it in items:
        key = it if isinstance(it, str) else repr(it)
        if key in seen:
            continue
        seen.add(key)
        out.append(it)
        if len(out) >= cap:
            break
    return out


def extract_contacts(text: str, raw: bytes = b""):
    """Pull negotiation/payment indicators out of a note (or a binary)."""
    blob = (text or "").encode("utf-8", "ignore")
    hay = [blob, raw[:4 << 20]] if raw else [blob]

    urls, onions, emails = [], [], []
    btc, xmr, tox, session = [], [], [], []
    victim_ids, amounts = [], []

    core = None
    try:
        from .core import load_core
        core = load_core()
    except Exception:
        core = None

    for h in hay:
        for m in RE_ONION.finditer(h):
            onions.append(m.group(1).decode("ascii", "lower") + ".onion")
        for m in RE_XMR.finditer(h):
            xmr.append(m.group(0).decode("ascii"))
        for m in RE_TOX.finditer(h):
            val = m.group(0).decode("ascii")
            start = max(0, m.start() - 40)
            ctx = h[start:m.start()].lower()
            tox.append(val if b"tox" in ctx else {"value": val, "unconfirmed": True})
        for m in RE_SESSION.finditer(h):
            val = m.group(0).decode("ascii")
            start = max(0, m.start() - 40)
            ctx = h[start:m.start()].lower()
            if b"session" in ctx:
                session.append(val)
        for m in RE_VICTIM_ID.finditer(h):
            label = m.group(1).decode("utf-8", "replace")
            value = m.group(2).decode("utf-8", "replace")
            victim_ids.append({"label": label, "value": value})
        if core is not None:
            for m in core.RE_URL.finditer(h):
                urls.append(m.group(0).decode("utf-8", "replace"))
            for m in core.RE_EMAIL.finditer(h):
                emails.append(m.group(0).decode("utf-8", "replace"))
            for m in core.RE_BTC.finditer(h):
                btc.append(m.group(0).decode("ascii"))

    # demanded amounts: only keep figures that sit next to payment wording
    for h in hay[:2]:
        for m in RE_AMOUNT.finditer(h):
            ctx = h[max(0, m.start() - 60):m.end() + 60]
            if not RE_AMOUNT_CONTEXT.search(ctx):
                continue
            frag = m.group(0).decode("utf-8", "replace").strip()
            if len(frag) < 3:
                continue
            # only keep the figure when the amount itself carries a currency
            # token - a bare number near payment wording is almost always noise
            if not re.search(r"(?i)(btc|bitcoin|xmr|monero|eth|usd|eur|gbp|"
                             r"dollars?|euro|[$\u20ac\u00a3])", frag):
                continue
            amounts.append(frag)

    # de-duplicate (the same value is found in both text and raw passes)
    victim_ids = _uniq(victim_ids, 10)
    amounts = _uniq(amounts, 10)

    # de-duplicate tox entries (dicts vs strings)
    tox_clean = []
    seen = set()
    for t in tox:
        key = t["value"] if isinstance(t, dict) else t
        if key in seen:
            continue
        seen.add(key)
        tox_clean.append(t)

    return {
        "urls": _uniq(urls),
        "onion": _uniq(onions),
        "emails": _uniq(emails),
        "btc": _uniq(btc, 20),
        "xmr": _uniq(xmr, 10),
        "tox": tox_clean[:10],
        "session": _uniq(session, 10),
        "victim_ids": victim_ids[:10],
        "amounts": _uniq(amounts, 10),
    }


def analyze_note_text(text: str, path: str = "", raw: bytes = b""):
    """Full analysis of one note: score, languages, contacts, preview."""
    score, reasons, matched = score_note_text(text, path)
    contacts = extract_contacts(text, raw)
    return {
        "score": score,
        "reasons": reasons,
        "matched_keywords": matched,
        "languages": detect_languages(text),
        "contacts": contacts,
        "length": len(text),
        "preview": normalise_text(text)[:1200],
        "text": text,
    }


# --------------------------------------------------------------------------- #
# Notes embedded inside binaries
# --------------------------------------------------------------------------- #

# printable runs including newlines: a note template is usually stored whole
RE_ASCII_BLOCK = re.compile(rb"[\x09\x0a\x0d\x20-\x7e]{200,}")
RE_WIDE_BLOCK = re.compile(rb"(?:[\x09\x0a\x0d\x20-\x7e]\x00){200,}")


def extract_embedded_notes(data: bytes, max_notes: int = 6,
                           min_score: int = 12, max_block: int = 20000):
    """Find note templates embedded in a binary (ASCII + UTF-16LE)."""
    out = []
    seen = set()
    for rx, encoding in ((RE_ASCII_BLOCK, "ascii"), (RE_WIDE_BLOCK, "utf-16le")):
        for m in rx.finditer(data):
            block = m.group(0)[:max_block]
            if encoding == "utf-16le":
                try:
                    text = block.decode("utf-16le")
                except Exception:
                    continue
            else:
                text = block.decode("latin-1", "replace")
            score, reasons, matched = score_note_text(text)
            if score < min_score:
                continue
            key = re.sub(r"\s+", "", text.lower())[:200]
            if key in seen:
                continue
            seen.add(key)
            out.append({
                "offset": m.start(),
                "encoding": encoding,
                "score": score,
                "reasons": reasons,
                "matched_keywords": matched[:8],
                "languages": detect_languages(text),
                "contacts": extract_contacts(text),
                "length": len(text),
                "preview": normalise_text(text)[:1200],
                "text": text,
            })
            if len(out) >= max_notes:
                break
    out.sort(key=lambda n: -n["score"])
    return out
