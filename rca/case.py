"""Case orchestration: turn a set of targets into one ransomware incident case.

Pipeline:
  phase 1  per-file analysis (core triage + note/encryption/crypto/keyword pass)
  phase 2  case-level synthesis (extension pattern, family attribution,
           IoC merge, ATT&CK mapping, recommendations)

Nothing here executes the analysed files; reads only.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
from datetime import datetime, timezone

from . import attack, crypto, encrypted, families, notes
from .core import load_core

ATTR_RAW_BUDGET = 64 << 20       # raw bytes retained for case-level attribution
ATTR_LIGHT_CAP = 4 << 20         # per-file cap for string-blob attribution
NOTE_CONTENT_LIMIT = 4 << 20     # content-based note scan below this size
BIG_FILE_ATTR = 8 << 20          # above this, attribute from strings not raw bytes

# --------------------------------------------------------------------------- #
# ATT&CK evidence: one compiled regex, one pass over the file
# --------------------------------------------------------------------------- #
KEYWORD_HITS = {
    "shadow_copy": [
        "vssadmin delete shadows", "delete shadows", "wmic shadowcopy delete",
        "wbadmin delete catalog", "wbadmin delete systemstatebackup",
        "recoveryenabled no", "bootstatuspolicy ignoreallfailures",
        "bcdedit /set", "vssadmin resize shadowstorage",
    ],
    "defender_disable": [
        "set-mppreference", "disablerealtimemonitoring",
        "disablebehaviormonitoring", "disableintrusionpreventionsystem",
        "sc stop windefend", "sc stop mpssvc", "net stop windefend",
        "net stop mpssvc", "uninstall-mpdefinitionupdate", "add-mppreference",
        "secedit /export", "disablewindowsdefender",
    ],
    "powershell": ["powershell.exe", "powershell -", "pwsh.exe", "-enc ",
                   "nop -w hidden", "-noninteractive"],
    "cmd": ["cmd.exe /c", "cmd /c", "cmd.exe /k"],
    "wmi": ["wmic ", "get-wmiobject", "win32_process", "win32_shadowcopy",
            "get-ciminstance"],
    "services": ["sc.exe create", "sc create ", "sc.exe start",
                 "new-service", "sc.exe config", "schtasks /create"],
    "service_stop": ["net stop", "sc stop", "taskkill /f", "taskkill /t",
                     "schtasks /end"],
    "credential_dump": ["mimikatz", "sekurlsa", "procdump", "nanodump",
                        "lsass dump", "schtasks /create /tn", "comsvcs.dll"],
    "lsass": ["lsass.exe", "lsass"],
    "credential_files": ["unattend.xml", "secretsdump", "id_rsa", ".kdbx",
                         "pwdump", "credential manager"],
    "registry_mod": ["reg add", "reg delete", "reg.exe add", "reg.exe delete",
                     "currentversion\\run"],
    "data_destruction": ["cipher /w", "rd /s /q", "format c:", "sdelete",
                         "clear-eventlog", "wevtutil cl"],
    "archive_tools": ["7z a ", "makecab", "rar a ", "tar -c", "tar czf",
                      "winrar"],
    "exfiltration": ["mega.nz", "transfer.sh", "anonfiles", "curl -f ",
                     "curl -F ", "gofile.io", "dropbox.com/s/"],
    "remote_access": ["anydesk", "teamviewer", "screenconnect",
                      "connectwise control", "splashtop", "rustdesk"],
    "tool_transfer": ["certutil -urlcache", "certutil.exe -urlcache",
                      "bitsadmin /transfer", "curl http", "wget http",
                      "invoke-webrequest", "downloadstring"],
    "remote_services": ["mstsc", "winrm", "qwinsta", "3389",
                        "enable-psremoting"],
    "share_enumeration": ["net view", "net use", "net share", "\\\\",
                          "net view \\\\"],
    "network_config": ["ipconfig /all", "arp -a", "ifconfig -a",
                       "getmac /v", "nltest /dclist"],
    "pass_the_hash": ["sekurlsa::", "hashcat", "crackmapexec", "netexec"],
    "uac_bypass": ["fodhelper", "eventvwr.exe", "sdclt.exe", "cmstp"],
    "brute_force": ["hydra ", "medusa -h", "ncrack"],
}

_KEY_RX_CACHE = {}


def _key_regex(keys):
    """Alternation over `keys` only. A single finditer pass consumes matched
    regions, so overlapping needles across categories need follow-up passes
    over whatever is still missing."""
    frozen = tuple(sorted(keys))
    if frozen not in _KEY_RX_CACHE:
        parts = []
        for key in KEYWORD_HITS:          # keep table order for determinism
            if key not in keys or not KEYWORD_HITS[key]:
                continue
            alt = b"|".join(re.escape(n.encode("utf-8"))
                            for n in KEYWORD_HITS[key])
            parts.append(b"(?P<%s>%s)" % (key.encode("ascii"), alt))
        _KEY_RX_CACHE[frozen] = re.compile(b"|".join(parts), re.I) if parts else None
    return _KEY_RX_CACHE[frozen]


def scan_keywords(data: bytes, wide_strings=()) -> set:
    hits = set()
    remaining = {k for k, v in KEYWORD_HITS.items() if v}
    if wide_strings:
        wide_blob = b"\n".join(s.encode("utf-8", "ignore")
                               for _, s in wide_strings)
    else:
        wide_blob = b""
    for _ in range(4):
        if not remaining:
            break
        rx = _key_regex(remaining)
        if rx is None:
            break
        for blob in (data, wide_blob):
            if not blob:
                continue
            try:
                for m in rx.finditer(blob):
                    if m.lastgroup:
                        hits.add(m.lastgroup)
                        remaining.discard(m.lastgroup)
            except Exception:
                pass
            if not remaining:
                break
    return hits


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def build_core_args(args) -> argparse.Namespace:
    """Namespace with exactly the fields static_triage.triage_file touches."""
    # bundled ransomware rules always run, before any user-supplied rules
    rules = []
    try:
        from .core import rules_path
        rp = rules_path()
        if rp:
            rules.append(str(rp))
    except Exception:
        pass
    rules.extend(getattr(args, "rules", None) or [])
    return argparse.Namespace(
        max_size=args.max_size,
        min_str=args.min_str,
        cjk=args.cjk,
        strings_out=getattr(args, "strings_out", None),
        out=args.out,
        rules=rules,
        yara_timeout=args.yara_timeout,
        max_print=args.max_print,
        verbose=False,
        quiet=False,
        no_color=getattr(args, "no_color", False),
    )


def _read(path: str, limit: int):
    """Read up to `limit` bytes; returns (data, complete)."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return b"", False
    try:
        with open(path, "rb") as fh:
            if size <= limit:
                return fh.read(), True
            return fh.read(limit), False
    except OSError:
        return b"", False


def _attr_priority(entry) -> int:
    if entry.get("is_note"):
        return 4
    if entry.get("yara_hits"):
        return 3
    if (entry.get("core", {}).get("pe") or {}).get("is_pe"):
        return 2
    enc = entry.get("encryption") or {}
    if enc.get("verdict") in ("encrypted", "likely_encrypted", "suspect"):
        return 1
    return 0


def _export_note(args, path: str, text: str):
    """Copy an extracted ransom note into <out>/notes/ as evidence."""
    if not getattr(args, "out", None):
        return
    try:
        ndir = os.path.join(args.out, "notes")
        os.makedirs(ndir, exist_ok=True)
        digest = hashlib.sha1(os.path.abspath(path).encode("utf-8", "replace")).hexdigest()[:8]
        base = os.path.splitext(os.path.basename(path))[0] or "note"
        dest = os.path.join(ndir, "%s-%s.txt" % (base, digest))
        with open(dest, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(text)
    except OSError:
        pass


# --------------------------------------------------------------------------- #
# Phase 1 - per-file analysis
# --------------------------------------------------------------------------- #

def analyze_file(path: str, args, core, core_args) -> dict:
    entry = {"path": os.path.abspath(path)}
    try:
        res = core.triage_file(path, core_args)
    except Exception as exc:
        entry["status"] = "error"
        entry["error"] = "%s: %s" % (type(exc).__name__, exc)
        return entry
    entry["core"] = res
    if res.get("error"):
        entry["status"] = "error"
        entry["error"] = res["error"]
        return entry
    if res.get("skipped"):
        entry["status"] = "skipped"
        entry["error"] = res.get("reason", "skipped")
        return entry
    entry["status"] = "ok"

    size = res.get("size", 0)
    data, complete = _read(path, args.max_read)
    entry["data_complete"] = complete

    # strings (full re-extraction when the whole file was read)
    if complete and data:
        try:
            ascii_s, wide_s = core.extract_strings(data, args.min_str,
                                                   cjk=args.cjk)
        except Exception:
            ascii_s, wide_s = [], []
    else:
        st = res.get("strings") or {}
        ascii_s = [(i["offset"], i["value"]) for i in st.get("ascii_sample", [])]
        wide_s = [(i["offset"], i["value"]) for i in st.get("wide_sample", [])]

    entry["yara_hits"] = list(dict.fromkeys(res.get("_yara_hits") or []))

    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()

    # ---- ransom note ------------------------------------------------------ #
    likely_name = bool(notes.NOTE_NAME_RE.search(name)) or \
        name.lower() in {n.lower() for n in families.NOTE_FILENAMES}
    entry["is_note"] = False
    if complete and data and size <= NOTE_CONTENT_LIMIT and \
            (likely_name or ext in notes.NOTE_EXTENSIONS):
        try:
            nd = notes.is_ransom_note_file(path, data)
        except Exception:
            nd = {"is_note": False}
        if nd.get("is_note") and nd.get("text"):
            text = nd.pop("text")
            full = notes.analyze_note_text(text, path, raw=data)
            full["languages"] = nd.get("languages", [])
            full["encoding"] = nd.get("encoding")
            entry["is_note"] = True
            entry["note"] = full
            _export_note(args, path, text)
            entry["note"].pop("text", None)
        elif nd.get("suspect"):
            nd.pop("text", None)
            entry["note"] = nd

    # embedded note templates inside binaries
    if complete and data and not entry["is_note"] and \
            ((res.get("pe") or {}).get("is_pe") or size <= 16 << 20):
        try:
            embedded = notes.extract_embedded_notes(data, max_notes=3)
        except Exception:
            embedded = []
        if embedded:
            entry["embedded_notes"] = [
                {k: v for k, v in n.items() if k != "text"} for n in embedded]

    # ---- encryption verdict ---------------------------------------------- #
    if not entry["is_note"] and data:
        try:
            entry["encryption"] = encrypted.analyze_encryption(
                path, data, res.get("filetype") or {},
                res.get("entropy") or {}, pe=res.get("pe"))
        except Exception as exc:
            entry["encryption"] = {"verdict": "error",
                                   "error": str(exc), "score": 0, "signals": []}
    elif entry["is_note"]:
        entry["encryption"] = {"verdict": "ransom_note", "score": 0,
                               "signals": []}

    # ---- crypto artifacts -------------------------------------------------- #
    if complete and data and ((res.get("pe") or {}).get("is_pe")
                              or size <= 16 << 20):
        try:
            entry["crypto"] = crypto.analyze_crypto(
                data, imports=(res.get("pe") or {}).get("imports"))
        except Exception as exc:
            entry["crypto"] = {"verdict": "error", "error": str(exc),
                               "cipher_hints": [], "key_material": []}

    # ---- ATT&CK keyword pass ---------------------------------------------- #
    # ciphertext victims contain random bytes - scanning them only produces
    # false needles (a stray 0x5c5c is not UNC share enumeration)
    ent = res.get("entropy") or {}
    is_pe = bool((res.get("pe") or {}).get("is_pe"))
    ciphertext_like = (not is_pe and not entry["is_note"]
                       and ent.get("overall", 0) >= 7.5)
    if ciphertext_like:
        hits = set()
    else:
        hits = scan_keywords(data if complete else b"", wide_s)
    pk = res.get("packing") or {}
    if is_pe and (pk.get("score") or 0) >= 4:
        hits.add("packed")
    entry["attack_hits"] = sorted(hits)

    # ---- material retained for case-level attribution ---------------------- #
    prio = _attr_priority(entry)
    entry["_prio"] = prio
    if prio and complete and data and (entry["is_note"]
                                       or (res.get("pe") or {}).get("is_pe")
                                       or size <= BIG_FILE_ATTR):
        entry["_attr_raw"] = data
    elif prio:
        light = b"\n".join(s.encode("utf-8", "ignore")
                           for _, s in (ascii_s + wide_s))
        entry["_attr_raw"] = light[:ATTR_LIGHT_CAP]

    return entry


# --------------------------------------------------------------------------- #
# Phase 2 - case synthesis
# --------------------------------------------------------------------------- #

def _merge_iocs(entries) -> dict:
    merged = {
        "urls": [], "domains": [], "ipv4": [], "ipv6": [], "emails": [],
        "registry_keys": [], "windows_paths": [], "unix_paths": [],
        "bitcoin_addresses": [], "onion": [], "xmr": [], "tox": [],
        "session": [], "victim_ids": [], "amounts": [],
    }
    seen = {k: set() for k in merged}

    def push(key, value):
        if not value:
            return
        v = value if isinstance(value, str) else str(value)
        norm = v.lower() if key in ("urls", "emails", "domains") else v
        if key == "domains" and (len(v) < 5 or any(c.isupper() for c in v)):
            return    # random byte runs from raw scans rarely make real names
        if norm in seen[key]:
            return
        seen[key].add(norm)
        if len(merged[key]) < 200:
            merged[key].append(v)

    for e in entries:
        ind = (e.get("core") or {}).get("indicators") or {}
        for key in ("urls", "domains", "ipv4", "ipv6", "emails",
                    "registry_keys", "windows_paths", "unix_paths",
                    "bitcoin_addresses"):
            for item in ind.get(key) or []:
                push(key, item.get("value"))
        for note in _iter_notes(e):
            c = note.get("contacts") or {}
            for key in ("urls", "onion", "emails", "btc", "xmr", "session"):
                for v in c.get(key) or []:
                    push("bitcoin_addresses" if key == "btc" else key,
                         v if isinstance(v, str) else v.get("value"))
            for v in c.get("tox") or []:
                push("tox", v if isinstance(v, str) else v.get("value"))
            for v in c.get("victim_ids") or []:
                push("victim_ids", "%s=%s" % (v.get("label"), v.get("value")))
            for v in c.get("amounts") or []:
                push("amounts", v)
    return merged


def _iter_notes(entry):
    if entry.get("note"):
        yield entry["note"]
    for n in entry.get("embedded_notes") or []:
        yield n


def _synth_family(entries):
    """Attribution over all retained material, with case-level hints."""
    chunks = []
    budget = ATTR_RAW_BUDGET
    ranked = sorted((e for e in entries if e.get("_attr_raw")),
                    key=lambda e: -e["_prio"])
    for e in ranked:
        blob = e["_attr_raw"]
        if len(blob) > budget:
            blob = blob[:budget]
        if budget <= 0:
            break
        chunks.append(blob)
        budget -= len(blob)
    combined = b"\n".join(chunks)

    yara_hits = []
    exts = set()
    note_names = set()
    for e in entries:
        for r in e.get("yara_hits") or []:
            if r not in yara_hits:
                yara_hits.append(r)
        enc = e.get("encryption") or {}
        for cand in (enc.get("extension"), enc.get("base_extension")):
            if cand and enc.get("verdict") in ("encrypted", "likely_encrypted",
                                               "suspect"):
                exts.add(cand)
        if e.get("is_note"):
            note_names.add(os.path.basename(e["path"]))

    return families.attribute(combined, yara_hits=yara_hits,
                              extension_hints=sorted(exts),
                              note_name_hints=sorted(note_names))


def _recommendations(case) -> list:
    recs = []
    fam = case.get("family") or {}
    enc = case.get("encryption") or {}
    iocs = case.get("iocs") or {}
    hits = set(case.get("attack_hits") or [])

    if fam.get("family"):
        recs.append("Attributed to %s (%s confidence): %s"
                    % (fam["family"], fam["confidence"],
                       fam.get("group") or "group not confirmed"))
        if fam.get("decryptor_hint"):
            recs.append("Decryptor guidance: %s" % fam["decryptor_hint"])
    else:
        recs.append("Family not confidently identified from static evidence - "
                    "cross-check SHA-256/imphash against VirusTotal, "
                    "ransomware-teardown blogs and the NoMoreRansom decryptor "
                    "database manually")

    if enc.get("pattern"):
        recs.append("Victim files renamed as '%s' (%d observed) - enumerate the "
                    "estate for this pattern to scope the blast radius"
                    % (enc["pattern"].get("pattern"), enc["pattern"].get("count", 0)))
    if enc.get("encrypted"):
        recs.append("%d file(s) assessed as encrypted - restore from offline "
                    "backups; do not power down affected hosts until volatile "
                    "artifacts (memory, network connections) are captured"
                    % enc["encrypted"])

    if "shadow_copy" in hits:
        recs.append("Shadow-copy deletion commands observed - local rollback "
                    "is unavailable; recovery must come from offline/immutable "
                    "backups")
    if "defender_disable" in hits:
        recs.append("Defender/AV tampering observed - review central EDR "
                    "telemetry for the disable window and re-enable protections")
    if "credential_dump" in hits or "lsass" in hits:
        recs.append("Credential-access indicators present - assume domain "
                    "credential compromise and rotate privileged credentials")
    if "exfiltration" in hits or "remote_access" in hits:
        recs.append("Exfiltration/remote-access tooling observed - treat this "
                    "as a double-extortion incident; check leak-site mentions "
                    "and proxy logs")

    if case.get("notes"):
        paths = ", ".join(n["path"] for n in case["notes"][:5])
        recs.append("Preserve ransom note(s) as evidence: %s" % paths)
    if iocs.get("onion") or iocs.get("urls") or iocs.get("bitcoin_addresses"):
        recs.append("Negotiation/payment indicators extracted (see IoCs) - "
                    "record them for law-enforcement reporting and block "
                    "known-bad infrastructure at the proxy")
    recs.append("Report hashes and wallet addresses to law enforcement / "
                "industry ISACs; never pay if an internal policy forbids it")
    return recs


def synthesize(entries, args) -> dict:
    ok = [e for e in entries if e.get("status") == "ok"]

    # extension pattern from encrypted-suspect victims
    victim_names = [os.path.basename(e["path"]) for e in ok
                    if (e.get("encryption") or {}).get("verdict")
                    in ("encrypted", "likely_encrypted", "suspect")]
    pattern = encrypted.derive_extension_pattern(victim_names)

    # sibling consensus: strengthen matching verdicts with case evidence
    if pattern and pattern.get("extension"):
        pext = pattern["extension"]
        for e in ok:
            enc = e.get("encryption") or {}
            if enc.get("verdict") in ("ransom_note", "error"):
                continue
            if enc.get("extension") == pext or enc.get("base_extension") == pext:
                enc["score"] = enc.get("score", 0) + 3
                enc.setdefault("signals", []).insert(0, {
                    "weight": 3,
                    "signal": "matches case extension pattern '%s' (%d victims)"
                              % (pattern.get("pattern"), pattern.get("count", 0)),
                })
                enc["verdict"] = encrypted.verdict_from_score(enc["score"])

    family = _synth_family(ok)

    # ATT&CK mapping
    case_hits = {}
    for e in ok:
        for k in e.get("attack_hits") or []:
            case_hits[k] = True
    if any((e.get("encryption") or {}).get("verdict") in
           ("encrypted", "likely_encrypted") for e in ok) or pattern:
        case_hits["encrypted_files"] = True
    techniques = attack.map_techniques(case_hits, family)

    # notes roll-up
    note_entries = []
    for e in ok:
        for n in _iter_notes(e):
            if not (n.get("score") or 0) >= notes.NOTE_THRESHOLD_SUSPECT:
                continue
            note_entries.append({
                "path": e["path"],
                "kind": "standalone" if n is e.get("note") else "embedded",
                "score": n.get("score"),
                "reasons": n.get("reasons") or [],
                "languages": n.get("languages") or [],
                "contacts": n.get("contacts") or {},
                "preview": (n.get("preview") or n.get("text") or "")[:600],
            })
    note_entries.sort(key=lambda n: -n.get("score", 0))

    # crypto roll-up (from PE / encryptor candidates)
    crypto_verdicts = []
    for e in ok:
        c = e.get("crypto")
        if c and c.get("verdict") and c["verdict"] != "no crypto artifacts visible (packed, non-PE, or custom scheme)":
            crypto_verdicts.append({
                "path": e["path"],
                "verdict": c.get("verdict"),
                "cipher_hints": (c.get("cipher_hints") or [])[:8],
                "key_sizes": c.get("key_sizes") or [],
                "key_material_count": len(c.get("key_material") or []),
            })

    verdict_counts = {}
    for e in ok:
        v = (e.get("encryption") or {}).get("verdict", "not_assessed")
        verdict_counts[v] = verdict_counts.get(v, 0) + 1

    case = {
        "tool": "ransomware_case_analysis",
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "targets": len(entries),
        "analyzed": len(ok),
        "errors": sum(1 for e in entries if e.get("status") == "error"),
        "skipped": sum(1 for e in entries if e.get("status") == "skipped"),
        "family": family,
        "encryption": {
            "verdicts": verdict_counts,
            "encrypted": sum(verdict_counts.get(k, 0) for k in
                             ("encrypted", "likely_encrypted")),
            "pattern": pattern,
        },
        "notes": note_entries,
        "crypto": crypto_verdicts,
        "attack_hits": sorted(case_hits),
        "attack_techniques": techniques,
        "iocs": _merge_iocs(ok),
        "files": entries,
    }
    case["recommendations"] = _recommendations(case)
    return case


def analyze_case(targets, args) -> dict:
    core = load_core()
    core_args = build_core_args(args)
    entries = []
    for path in targets:
        entries.append(analyze_file(path, args, core, core_args))
    case = synthesize(entries, args)
    return case


def strip_private(obj):
    """Drop internal keys (bytes holders) so the case is JSON-safe."""
    if isinstance(obj, dict):
        return {k: strip_private(v) for k, v in obj.items()
                if not k.startswith("_") and not isinstance(v, bytes)}
    if isinstance(obj, list):
        return [strip_private(v) for v in obj if not isinstance(v, bytes)]
    return obj
