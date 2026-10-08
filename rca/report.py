"""Human-readable case report (console) plus plain-text IoC export.

Reuses the core engine's Style/hr/section/kv helpers so colours and layout
stay consistent with the underlying tool.
"""

from __future__ import annotations

from .core import load_core
from . import attack


def _core():
    return load_core()


def _lim(items, n):
    items = list(items)
    if n is None:
        return items, 0
    return items[:n], max(0, len(items) - n)


def _join(values, n=10):
    shown, rest = _lim(values, n)
    text = ", ".join(str(v) for v in shown)
    if rest:
        text += " ... (+%d more)" % rest
    return text


# --------------------------------------------------------------------------- #
# Section renderers
# --------------------------------------------------------------------------- #

def _section_family(case, args):
    core = _core()
    fam = case.get("family") or {}
    print(core.section("FAMILY ATTRIBUTION"))
    if fam.get("family"):
        print(core.kv("family", fam["family"], core.C.MAGENTA))
        print(core.kv("group", fam.get("group") or "(unconfirmed)"))
        print(core.kv("confidence", fam["confidence"],
                      core.C.RED if fam["confidence"] == "high"
                      else core.C.YELLOW if fam["confidence"] == "medium"
                      else core.C.GREEN))
        print(core.kv("family score", fam.get("score", 0)))
    else:
        print(core.kv("family", "not identified", core.C.YELLOW))
    print(core.kv("ransomware?", "%s confidence" % fam.get("ransomware_confidence", "none"),
                  core.C.RED if fam.get("ransomware_confidence") == "high"
                  else core.C.YELLOW))
    if fam.get("yara_family_rules"):
        print(core.kv("yara family rules", ", ".join(fam["yara_family_rules"]),
                      core.C.MAGENTA))
    for ev in (fam.get("evidence") or [])[:args.max_print]:
        off = " @%s" % hex(ev["offset"]) if ev.get("offset") is not None else ""
        print("   + [%s] %s%s" % (ev.get("type"), ev.get("signal"), off))
    if fam.get("alternatives"):
        print(core.kv("alternatives",
                      ", ".join("%s (%d)" % (a["family"], a["score"])
                                for a in fam["alternatives"])))
    if fam.get("decryptor_hint"):
        print(core.kv("decryptor", fam["decryptor_hint"], core.C.CYAN))
    beh = case.get("attack_hits") or []
    if beh:
        print(core.kv("behavior signals", "%d category(s)" % len(beh)))


def _section_notes(case, args):
    core = _core()
    print(core.section("RANSOM NOTES"))
    if not case.get("notes"):
        print("   " + core.Style.paint("no standalone or embedded note recovered", core.C.GREY))
        return
    for i, note in enumerate(case["notes"], 1):
        print("  %d) %s  (%s, score %d%s)" % (
            i, note["path"], note["kind"], note.get("score", 0),
            ", %s" % "/".join(note["languages"]) if note.get("languages") else ""))
        c = note.get("contacts") or {}
        vids = ["%s=%s" % (v.get("label"), v.get("value"))
                if isinstance(v, dict) else str(v)
                for v in c.get("victim_ids") or []]
        contact_rows = [
            ("onion", c.get("onion")), ("tor/url", c.get("urls")),
            ("e-mail", c.get("emails")), ("BTC", c.get("btc")),
            ("XMR", c.get("xmr")), ("Tox", c.get("tox")),
            ("Session", c.get("session")), ("victim id", vids),
            ("demand", c.get("amounts")),
        ]
        for label, vals in contact_rows:
            if vals:
                print("     %-10s: %s" % (label, _join(vals, 6)))
        for reason in (note.get("reasons") or [])[:4]:
            print("     %s" % core.Style.paint("+ %s" % reason, core.C.GREY))
        preview = (note.get("preview") or "").strip()
        if preview and not args.quiet:
            print("     preview: %s" % core.trunc(preview, 400))


def _section_encryption(case, args):
    core = _core()
    enc = case.get("encryption") or {}
    print(core.section("ENCRYPTION ARTIFACTS"))
    verdicts = enc.get("verdicts") or {}
    if not verdicts:
        print("   " + core.Style.paint("no data files assessed", core.C.GREY))
    for v in sorted(verdicts, key=lambda k: -verdicts[k]):
        colour = {"encrypted": core.C.RED, "likely_encrypted": core.C.RED,
                  "suspect": core.C.YELLOW, "original": core.C.GREEN,
                  "ransom_note": core.C.CYAN}.get(v, core.C.GREY)
        print(core.kv(v, verdicts[v], colour))
    pat = enc.get("pattern")
    if pat:
        print(core.kv("pattern", pat.get("pattern"), core.C.MAGENTA))
        print(core.kv("pattern type", "%s  (%d victims)"
                      % (pat.get("type"), pat.get("count", 0))))
        if pat.get("family_hint"):
            print(core.kv("pattern hint", pat.get("family_hint"), core.C.CYAN))
    else:
        print(core.kv("pattern", "(no shared rename pattern detected)", core.C.GREY))

    rows = []
    for f in case.get("files") or []:
        e = f.get("encryption") or {}
        if e.get("verdict") in ("encrypted", "likely_encrypted", "suspect"):
            rows.append((f, e))
    shown, rest = _lim(rows, args.max_print)
    if shown:
        print("  " + core.Style.paint("victims:", core.C.BOLD))
    for f, e in shown:
        top = next((s["signal"] for s in e.get("signals") or [] if s["weight"] > 0),
                   "")
        print("   [%s] %s" % (e["verdict"], f["path"]))
        if top:
            print("        %s" % core.Style.paint(top, core.C.GREY))
    if rest:
        print("   ... (+%d more)" % rest)


def _section_crypto(case, args):
    core = _core()
    if not case.get("crypto"):
        return
    print(core.section("ENCRYPTION TECHNIQUE (CRYPTO ARTIFACTS)"))
    for item in case["crypto"][:args.max_print]:
        print("  %s" % item["path"])
        print(core.kv("   verdict", item["verdict"], core.C.CYAN))
        for h in item.get("cipher_hints") or []:
            print("     + %s (%s): %s" % (h["cipher"], h["confidence"],
                                          "; ".join(h["evidence"][:3])))
        if item.get("key_sizes"):
            print(core.kv("   key sizes", ", ".join("%d-bit" % k
                                                    for k in item["key_sizes"])))
        if item.get("key_material_count"):
            print(core.kv("   key blobs", item["key_material_count"], core.C.YELLOW))


def _section_attack(case, args):
    core = _core()
    hits = case.get("attack_hits") or []
    techs = case.get("attack_techniques") or []
    if not hits and not techs:
        return
    print(core.section("DESTRUCTIVE BEHAVIOR / MITRE ATT&CK"))
    for key in hits:
        label = attack.EVIDENCE_LABELS.get(key, key)
        print("   %s %s" % (core.Style.paint("+", core.C.YELLOW), label))
    if techs:
        print("  " + core.Style.paint("techniques:", core.C.BOLD))
        for t in techs[:max(args.max_print, 15)]:
            print("   %s  [%s] %s - %s" % (t["technique"], t["tactic"],
                                           t["name"], t["evidence"]))


def _section_files(case, args):
    core = _core()
    print(core.section("FILE TRIAGE"))
    shown, rest = _lim(case.get("files") or [], args.max_print)
    for f in shown:
        if f.get("status") != "ok":
            colour = core.C.RED if f.get("status") == "error" else core.C.YELLOW
            print("   [%s] %s  %s" % (f.get("status"), f["path"],
                                      core.Style.paint(f.get("error") or "", colour)))
            continue
        res = f.get("core") or {}
        ft = res.get("filetype") or {}
        ent = res.get("entropy") or {}
        pk = res.get("packing") or {}
        bits = []
        bits.append(core.human_size(res.get("size", 0)))
        bits.append(ft.get("magic_description") or "unknown")
        bits.append("ent=%.2f" % ent.get("overall", 0))
        if pk.get("score", 0) >= 4:
            bits.append("packed(%d)" % pk["score"])
        if f.get("is_note"):
            bits.append("RANSOM NOTE")
        elif f.get("encryption", {}).get("verdict") in ("encrypted", "likely_encrypted"):
            bits.append("ENCRYPTED")
        yara = [h for h in f.get("yara_hits") or []]
        tag = "yara=%s" % ",".join(yara[:3]) if yara else ""
        print("   %s  %s" % (core.Style.paint("[ok]", core.C.GREEN), f["path"]))
        print("        %s %s" % (" | ".join(bits), tag))
        if f.get("is_note") and args.verbose:
            for reason in (f.get("note", {}).get("reasons") or [])[:5]:
                print("        + %s" % reason)
    if rest:
        print("   ... (+%d more files)" % rest)


def _section_iocs(case, args):
    core = _core()
    iocs = case.get("iocs") or {}
    print(core.section("INDICATORS"))
    order = [
        ("onion", "tor .onion"), ("urls", "URLs"), ("emails", "e-mails"),
        ("domains", "domains"), ("ipv4", "IPv4"), ("ipv6", "IPv6"),
        ("bitcoin_addresses", "BTC wallets"), ("xmr", "XMR wallets"),
        ("tox", "Tox IDs"), ("session", "Session IDs"),
        ("victim_ids", "victim IDs"), ("amounts", "demands"),
        ("registry_keys", "registry keys"), ("windows_paths", "Windows paths"),
    ]
    any_out = False
    for key, label in order:
        vals = iocs.get(key) or []
        if not vals:
            continue
        any_out = True
        print(core.kv(label, _join(vals, args.max_print), core.C.YELLOW))
    hashes = [(f["path"], (f.get("core") or {}).get("hashes", {}).get("sha256"))
              for f in case.get("files") or []
              if f.get("status") == "ok"
              and (f.get("core") or {}).get("hashes", {}).get("sha256")]
    if hashes:
        print("  " + core.Style.paint("hashes (manual TI lookup):", core.C.BOLD))
        for path, sha in hashes[:args.max_print]:
            print("   %s  %s" % (sha, path))
        if len(hashes) > args.max_print:
            print("   ... (+%d more)" % (len(hashes) - args.max_print))
    if not any_out and not hashes:
        print("   " + core.Style.paint("no network/payment indicators recovered", core.C.GREY))


def _section_embedded(case, args):
    core = _core()
    rows = []
    for f in case.get("files") or []:
        emb = (f.get("core") or {}).get("embedded") or []
        if emb:
            rows.append((f, emb))
    if not rows:
        return
    print(core.section("EMBEDDED FILES"))
    for f, emb in rows[:args.max_print]:
        parts = ["%s@%s (%s)" % (e.get("type"), hex(e.get("offset", 0)),
                                 core.human_size(e.get("size", 0))) for e in emb[:6]]
        print("   %s: %s" % (f["path"], ", ".join(parts)))
        if len(emb) > 6:
            print("        ... (+%d more)" % (len(emb) - 6))


def _section_recommendations(case, args):
    core = _core()
    print(core.section("RECOMMENDATIONS"))
    for i, rec in enumerate(case.get("recommendations") or [], 1):
        print("   %d. %s" % (i, rec))


# --------------------------------------------------------------------------- #
# Entry points
# --------------------------------------------------------------------------- #

def print_case(case, args):
    core = _core()
    if args.quiet:
        fam = case.get("family") or {}
        enc = case.get("encryption") or {}
        print("family=%s confidence=%s victims=%d notes=%d pattern=%s" % (
            fam.get("family") or "unknown", fam.get("confidence"),
            enc.get("encrypted", 0), len(case.get("notes") or []),
            (enc.get("pattern") or {}).get("pattern", "-")))
        return

    print("\n" + core.hr("="))
    print(core.Style.paint(
        "  RANSOMWARE CASE ANALYSIS  %s  |  v%s"
        % (case.get("generated_utc", ""), case.get("version", "")),
        core.C.BOLD, core.C.MAGENTA))
    print(core.hr("="))
    multi = case.get("targets", 0) > 1
    print(core.kv("targets", "%d analyzed (%d errors, %d skipped)"
                  % (case.get("analyzed", 0), case.get("errors", 0),
                     case.get("skipped", 0)), core.C.BOLD))
    if multi:
        enc = case.get("encryption") or {}
        print(core.kv("case type", "multi-file incident case", core.C.BOLD))
        print(core.kv("encrypted files", enc.get("encrypted", 0), core.C.RED))

    _section_family(case, args)
    _section_notes(case, args)
    _section_encryption(case, args)
    _section_crypto(case, args)
    _section_attack(case, args)
    _section_files(case, args)
    _section_iocs(case, args)
    _section_embedded(case, args)
    _section_recommendations(case, args)
    print("\n" + core.hr("="))


# --------------------------------------------------------------------------- #
# IoC export (plain text, for out/iocs.txt)
# --------------------------------------------------------------------------- #

def render_iocs_text(case) -> str:
    lines = ["# ransomware_case_analysis IoCs  %s" % case.get("generated_utc", ""),
             "# paste hashes/indicators into your TI platform manually",
             ""]
    lines.append("## SHA-256")
    for f in case.get("files") or []:
        h = (f.get("core") or {}).get("hashes") or {}
        if h.get("sha256"):
            lines.append("%s  %s" % (h["sha256"], f["path"]))
    lines.append("")
    iocs = case.get("iocs") or {}
    sections = [
        ("onion", "## Tor"), ("urls", "## URLs"), ("emails", "## E-mails"),
        ("domains", "## Domains"), ("ipv4", "## IPv4"),
        ("bitcoin_addresses", "## BTC wallets"), ("xmr", "## XMR wallets"),
        ("tox", "## Tox IDs"), ("session", "## Session IDs"),
        ("victim_ids", "## Victim IDs"), ("amounts", "## Demands"),
        ("registry_keys", "## Registry keys"),
    ]
    for key, header in sections:
        vals = iocs.get(key) or []
        if not vals:
            continue
        lines.append(header)
        lines.extend(str(v) for v in vals)
        lines.append("")
    if case.get("family"):
        fam = case["family"]
        lines.append("## Attribution")
        lines.append("family: %s (%s confidence, score %s)"
                     % (fam.get("family"), fam.get("confidence"), fam.get("score")))
        for ev in (fam.get("evidence") or [])[:10]:
            lines.append("  + %s" % ev.get("signal"))
        lines.append("")
    return "\n".join(lines) + "\n"
