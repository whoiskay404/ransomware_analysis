"""Encrypted-file detection and extension-pattern analysis.

Two questions this module answers for a real incident:

  1. per file  - is this file encrypted (fully / header-only / untouched)?
  2. per case  - what extension pattern did the ransomware stamp on victims,
                 and which family does that pattern point at?
"""

from __future__ import annotations

import os
import re

from . import families

# --------------------------------------------------------------------------- #
# Extension -> expected magic (bytes prefix) / text expectation
# --------------------------------------------------------------------------- #
PK = b"PK\x03\x04"
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MZ = b"MZ"

MAGIC_BY_EXT = {
    ".pdf": (b"%PDF-",),
    ".doc": (OLE,), ".xls": (OLE,), ".ppt": (OLE,), ".msg": (OLE,),
    ".msi": (OLE,), ".one": (OLE,), ".pub": (OLE,), ".vsd": (OLE,),
    ".docx": (PK,), ".xlsx": (PK,), ".pptx": (PK,), ".odt": (PK,),
    ".ods": (PK,), ".odp": (PK,), ".jar": (PK,), ".apk": (PK,),
    ".epub": (PK,), ".vsdx": (PK,), ".xpi": (PK,), ".crx": (PK,),
    ".zip": (PK,), ".ipa": (PK,),
    ".png": (b"\x89PNG\r\n\x1a\n",),
    ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",),
    ".gif": (b"GIF8",),
    ".bmp": (b"BM",),
    ".ico": (b"\x00\x00\x01\x00",),
    ".tif": (b"II*\x00", b"MM\x00*"), ".tiff": (b"II*\x00", b"MM\x00*"),
    ".psd": (b"8BPS",),
    ".mp3": (b"ID3",),
    ".wav": (b"RIFF",), ".avi": (b"RIFF",), ".webp": (b"RIFF",),
    ".rar": (b"Rar!",),
    ".7z": (b"7z\xbc\xaf\x27\x1c",),
    ".gz": (b"\x1f\x8b",), ".tgz": (b"\x1f\x8b",),
    ".bz2": (b"BZh",),
    ".xz": (b"\xfd7zXZ\x00",),
    ".exe": (MZ,), ".dll": (MZ,), ".sys": (MZ,), ".scr": (MZ,),
    ".dat_lnk": (b"LNK\x00",),
    ".sqlite": (b"SQLite format 3\x00",), ".db": (b"SQLite format 3\x00",),
    ".mdb": (b"\x00\x01\x00\x00Standard Jet DB",),
    ".tar": (),  # checked structurally below
    ".rtf": (b"{\\rtf",),
    ".cab": (b"MSCF",),
    ".flac": (b"fLaC",),
    ".ogg": (b"OggS",),
    ".mkv": (b"\x1a\x45\xdf\xa3",),
    ".wasm": (b"\x00asm",),
    ".lnk": (b"L\x00\x00\x00\x01\x14\x02\x00",),
    ".py": None, ".js": None, ".c": None, ".cpp": None, ".h": None,
    ".java": None, ".cs": None, ".go": None, ".rb": None, ".php": None,
    ".sh": None, ".bat": None, ".cmd": None, ".ps1": None, ".vbs": None,
    ".txt": None, ".csv": None, ".log": None, ".md": None, ".ini": None,
    ".cfg": None, ".conf": None, ".xml": None, ".json": None, ".yaml": None,
    ".yml": None, ".html": None, ".htm": None, ".css": None, ".sql": None,
}

TEXT_EXTS = {k for k, v in MAGIC_BY_EXT.items() if v is None} | {
    ".txt", ".csv", ".log", ".md", ".html", ".htm", ".xml", ".json",
    ".ini", ".cfg", ".conf", ".yaml", ".yml", ".sql", ".js", ".py", ".c",
}

# extensions that are NOT ransomware markers even when we cannot verify them
KNOWN_EXTS = set(MAGIC_BY_EXT) | {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".pdf", ".mp4", ".m4a", ".mov",
    ".mkv", ".webm", ".wav", ".mp3", ".flac", ".zip", ".rar", ".7z", ".gz",
    ".iso", ".img", ".vhd", ".vhdx", ".eml", ".pst", ".ost", ".sqlite",
    ".reg", ".lnk", ".url", ".desktop", ". bak", ".bak", ".tmp", ".swp",
    ".part", ".crdownload", ".partial", ".woff", ".woff2", ".ttf", ".otf",
    ".eot", ".svg", ".webp", ".tiff", ".ico", ".cur", ".ani", ".avi",
    ".wmv", ".flv", ".m4v", ".ogg", ".opus", ".aac", ".wma", ".mid",
    ".psd", ".ai", ".eps", ".indd", ".sketch", ".fig", ".dwg", ".dxf",
    ".step", ".stl", ".obj", ".fbx", ".max", ".blend", ".skp",
    ".exe", ".dll", ".sys", ".msi", ".scr", ".com", ".pif", ".cpl",
    ".doc", ".xls", ".ppt", ".docx", ".xlsx", ".pptx", ".odt", ".ods",
    ".odp", ".rtf", ".pages", ".numbers", ".key", ".pub", ".vsd",
    ".one", ".epub", ".mobi", ".azw3", ".chm", ".hlp", ".pak",
    ".c", ".cpp", ".h", ".hpp", ".cs", ".java", ".class", ".py", ".pyc",
    ".rb", ".go", ".rs", ".php", ".asp", ".aspx", ".jsp", ".sh", ".bash",
    ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vba", ".js", ".ts",
    ".jsx", ".tsx", ".json", ".xml", ".yml", ".yaml", ".toml", ".ini",
    ".cfg", ".conf", ".config", ".properties", ".env", ".gitignore",
    ".sql", ".db", ".mdb", ".accdb", ".sqlite", ".sqlite3", ".frm", ".myd",
    ".html", ".htm", ".css", ".scss", ".less", ".md", ".rst", ".txt",
    ".log", ".csv", ".tsv", ".dat", ".bin", ".iso", ".img", ".dmg",
    ".cab", ".msu", ".appx", ".appxbundle", ".xap", ".jar", ".war", ".ear",
    ".apk", ".ipa", ".deb", ".rpm", ".pkg", ".tar", ".tgz", ".bz2", ".xz",
    ".lz", ".lz4", ".zst", ".wim", ".esd", ".swf", ".pak", ".dat",
    ".ttf", ".otf", ".woff", ".woff2", ".eot", ".fon", ".fnt",
    ".mp3", ".wav", ".m4a", ".aac", ".flac", ".ogg", ".opus", ".wma",
    ".mp4", ".m4v", ".mov", ".avi", ".wmv", ".flv", ".mkv", ".webm",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".svg", ".tiff",
    ".ico", ".psd", ".ai", ".eps", ".pdf", ".djvu",
    ".reg", ".lnk", ".url", ".desktop", ".website", ".appref-ms",
}

# --------------------------------------------------------------------------- #
# Entropy-profile interpretation (profile string comes from the core engine)
# --------------------------------------------------------------------------- #
RAMP = " .:-=+*#%@"


def _bucket_entropy(ch: str) -> float:
    idx = RAMP.find(ch)
    if idx < 0:
        return 0.0
    return idx / float(len(RAMP) - 1) * 8.0


def partial_encryption(profile: str, size: int):
    """Detect header-only / tail / intermittent encryption in an entropy ramp."""
    if not profile or size < 16 * 1024 or len(profile) < 8:
        return None
    buckets = [_bucket_entropy(c) for c in profile]
    head = buckets[:max(1, len(buckets) // 8)]          # first ~12%
    tail = buckets[len(buckets) // 2:]
    head_avg = sum(head) / len(head)
    tail_avg = sum(tail) / max(1, len(tail))

    if head_avg >= 6.5 and tail_avg <= 4.5:
        return {
            "type": "header_only",
            "confidence": "medium",
            "detail": "first ~12%% of the file is high entropy (%.1f) while the "
                      "tail is low (%.1f) - typical of header-only encryption "
                      "(rest of file left in place)" % (head_avg, tail_avg),
        }
    if head_avg <= 4.5 and tail_avg >= 6.5:
        return {
            "type": "tail_encrypted",
            "confidence": "medium",
            "detail": "file starts readable (%.1f) but ends high entropy (%.1f) "
                      "- tail of the file appears encrypted" % (head_avg, tail_avg),
        }
    hi = sum(1 for b in buckets if b >= 6.8)
    lo = sum(1 for b in buckets if b <= 4.5)
    if hi >= 2 and lo >= 2 and hi + lo >= len(buckets) * 0.7:
        return {
            "type": "intermittent_blocks",
            "confidence": "low",
            "detail": "entropy alternates between high and low across the file "
                      "- possible block-wise / selective encryption",
        }
    return None


# --------------------------------------------------------------------------- #
# Per-file encryption verdict
# --------------------------------------------------------------------------- #

def verdict_from_score(score: int) -> str:
    if score >= 10:
        return "encrypted"
    if score >= 6:
        return "likely_encrypted"
    if score >= 3:
        return "suspect"
    if score <= 0:
        return "no_indicators"
    return "weak_indicators"


def _looks_textlike(data: bytes) -> bool:
    sample = data[:8192]
    if not sample:
        return False
    printable = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return printable / len(sample) > 0.85


def _expected_magic(ext: str):
    return MAGIC_BY_EXT.get(ext)


def analyze_encryption(path: str, data: bytes, filetype: dict, ent: dict,
                       pe: dict = None, is_note: bool = False,
                       sibling_common_ext: str = None,
                       sibling_count: int = 0) -> dict:
    """Decide whether a data file has been encrypted by ransomware."""
    filename = os.path.basename(path or "")
    ext = os.path.splitext(filename)[1].lower()
    # handle double extensions: report.pdf.lockbit  -> base '.pdf', suffix '.lockbit'
    base, suffix = ext, ""
    stem_base = os.path.splitext(os.path.splitext(filename)[0])[1].lower()
    if stem_base and ext and ext not in KNOWN_EXTS:
        base, suffix = stem_base, ext

    signals = []
    score = 0

    def add(pts, label):
        nonlocal score
        score += pts
        signals.append({"weight": pts, "signal": label})

    if is_note:
        return {"verdict": "ransom_note", "score": score,
                "signals": [{"weight": 0, "signal": "file is a ransom note"}],
                "extension": ext, "base_extension": base,
                "family_hint": None, "partial": None}

    overall = (ent or {}).get("overall", 0.0)
    profile = (ent or {}).get("profile", "")

    # 1. known ransomware extension
    hint = families.ext_hint(ext) or families.ext_hint(suffix)
    if hint:
        add(8, "extension '%s' is associated with %s" % (ext, hint))
    elif suffix:
        add(6, "unknown extension '%s' appended after '%s' - classic ransomware "
               "rename pattern" % (suffix, base))
        hint = families.ext_hint(suffix)

    # 2. identifier / victim markers in the filename
    if re.search(r"\[[^\[\]]{4,}\]", filename) or re.search(r"\{[^{}]{4,}\}", filename):
        add(4, "filename carries a bracketed identifier (victim/id marker)")
    if re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", filename):
        add(4, "filename embeds an e-mail address (victim identifier pattern)")

    # 3. magic vs extension
    magic_ok = None
    expect = _expected_magic(base) if base else None
    if expect:
        magic_ok = any(data.startswith(m) for m in expect) if expect else None
        # offset-based variants
        if magic_ok is False and base in (".mp4", ".m4v", ".mov", ".m4a"):
            magic_ok = data[4:8] == b"ftyp"
    if magic_ok is False:
        add(6 if overall >= 6.8 else 4,
            "content does not match the '%s' format it claims to be "
            "(entropy %.2f)" % (base, overall))
    elif magic_ok is True and not suffix:
        if score > 0:
            delta = min(score, 6)
            score -= delta
            signals.append({"weight": -delta,
                            "signal": "content still matches its extension magic "
                                      "(downgraded)"})
        else:
            signals.append({"weight": 0,
                            "signal": "content matches its extension magic"})

    # 4. unrecognised, uniformly high-entropy blob
    head = data[:4]
    known_container = head[:2] in (b"PK", b"\x1f\x8b") or head[:4] in (
        b"7z\xbc\xaf", b"\xfd7zXZ\x00") or head[:3] == b"Rar"
    if magic_ok is False and overall >= 7.5 and not known_container:
        add(5, "whole-file entropy %.2f with no recognised container - "
               "ciphertext-like" % overall)
    elif magic_ok is None and ext in TEXT_EXTS:
        if _looks_textlike(data):
            if score:
                delta = min(score, 4)
                score -= delta
                signals.append({"weight": -delta,
                                "signal": "plain-text content matches text "
                                          "extension (downgraded)"})
        elif overall >= 6.8:
            add(5, "'%s' extension but content is binary with entropy %.2f" %
                (ext, overall))

    # 5. partial-encryption profile
    partial = partial_encryption(profile, len(data))
    if partial:
        add(5 if partial["type"] != "intermittent_blocks" else 3,
            "entropy profile suggests %s encryption" %
            partial["type"].replace("_", " "))

    # 6. sibling consensus (case-level): same final extension on many files
    if sibling_common_ext and ext == sibling_common_ext and sibling_count >= 2:
        add(3, "extension '%s' shared by %d files in this case"
            % (ext, sibling_count))

    if score >= 0 and magic_ok is True and score < 3:
        verdict = "original"
    else:
        verdict = verdict_from_score(score)

    signals.sort(key=lambda s: -abs(s["weight"]))
    return {
        "verdict": verdict,
        "score": score,
        "signals": signals,
        "extension": ext,
        "base_extension": base,
        "family_hint": hint,
        "partial": partial,
        "entropy": overall,
    }


# --------------------------------------------------------------------------- #
# Case-level extension pattern
# --------------------------------------------------------------------------- #

def derive_extension_pattern(names) -> dict | None:
    """Work out the rename pattern from a list of victim filenames."""
    if not names or len(names) < 2:
        return None

    # pattern A: shared appended extension after a real extension
    appended = {}
    for name in names:
        base, ext = os.path.splitext(name)
        if not ext:
            continue
        inner = os.path.splitext(base)[1]
        if inner and ext.lower() not in KNOWN_EXTS:
            appended.setdefault(ext.lower(), []).append(name)
    best = None
    for ext, hits in appended.items():
        if len(hits) < 2:
            continue
        if best is None or len(hits) > len(best[1]):
            best = (ext, hits)
    if best:
        ext, hits = best
        bases = {os.path.splitext(os.path.splitext(h)[0])[1].lower() for h in hits}
        if len(bases) == 1:
            pattern = "*%s%s" % (sorted(bases)[0], ext)
        else:
            pattern = "*.<orig-ext>%s" % ext
        return {
            "type": "appended_extension",
            "extension": ext,
            "pattern": pattern,
            "count": len(hits),
            "family_hint": families.ext_hint(ext),
            "examples": sorted(hits)[:5],
        }

    # pattern B: bracketed victim id at the end of the name
    bracketed = [n for n in names if re.search(r"\[[^\[\]]{4,}\]|\{[^{}]{4,}\}$", n)]
    if len(bracketed) >= 2:
        sample = re.search(r"(\[[^\[\]]{4,}\]|\{[^{}]{4,}\})", bracketed[0])
        return {
            "type": "identifier_suffix",
            "extension": os.path.splitext(bracketed[0])[1].lower(),
            "pattern": "*.ext%s" % (sample.group(1) if sample else "[<id>]"),
            "count": len(bracketed),
            "family_hint": None,
            "examples": sorted(bracketed)[:5],
        }

    # pattern C: victim e-mail inside the filename
    mailed = [n for n in names
              if re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", n)]
    if len(mailed) >= 2:
        return {
            "type": "email_identifier",
            "extension": os.path.splitext(mailed[0])[1].lower(),
            "pattern": "*.<victim@email>.<orig-ext>",
            "count": len(mailed),
            "family_hint": None,
            "examples": sorted(mailed)[:5],
        }

    # pattern D: single unknown extension shared by many files (no double ext)
    counts = {}
    for name in names:
        ext = os.path.splitext(name)[1].lower()
        if ext and ext not in KNOWN_EXTS:
            counts[ext] = counts.get(ext, 0) + 1
    if counts:
        ext, n = max(counts.items(), key=lambda kv: kv[1])
        if n >= 3:
            return {
                "type": "unknown_extension",
                "extension": ext,
                "pattern": "*%s" % ext,
                "count": n,
                "family_hint": families.ext_hint(ext),
                "examples": sorted(x for x in names
                                   if x.lower().endswith(ext))[:5],
            }
    return None
