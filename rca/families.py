"""Ransomware family attribution.

Scores a sample against known family signatures (strings / regex markers),
bundled YARA hits, encrypted-file extension hints and ransom-note filenames.
Works with or without a YARA engine: the string signals are the fallback and
also provide the evidence offsets the YARA layer cannot.
"""

from __future__ import annotations

import re

# --------------------------------------------------------------------------- #
# Signal tuple format:
#   (pattern, weight, label)                    case-insensitive substring
#   (pattern, weight, label, "b")               word-boundary constrained
#   (pattern, weight, label, "r")               regular expression on bytes
# Patterns are matched against the raw file AND its UTF-16LE view, so both
# ASCII and .NET/resource-stored strings are caught.
# --------------------------------------------------------------------------- #

FAMILIES = [
    {
        "name": "LockBit",
        "group": "LockBit (RaaS)",
        "signals": [
            ("lockbit", 8, "string 'lockbit'", "b"),
            ("lockbit 2.0", 6, "builder string 'LockBit 2.0'"),
            ("lockbit 3.0", 6, "builder string 'LockBit 3.0'"),
            ("lockbitsupp", 6, "group support handle 'LockBitSupp'"),
            ("restore-my-files.txt", 5, "note filename 'Restore-My-Files.txt'"),
            (".lockbit", 6, "appended extension '.lockbit'"),
        ],
        "extensions": [".lockbit", ".lockbit3.0"],
        "note_names": ["restore-my-files.txt"],
        "decryptor_hint": "LockBit 3.0 keys were leaked in 2024 - community decryptors exist; check No More Ransom",
    },
    {
        "name": "BlackCat/ALPHV",
        "group": "ALPHV (RaaS)",
        "signals": [
            ("alphv", 8, "string 'ALPHV'"),
            ("blackcat ransomware", 9, "string 'BlackCat ransomware'"),
            ("blackcat", 5, "string 'BlackCat'", "b"),
            (".alphv", 6, "appended extension '.alphv'"),
            ("blackcat2", 7, "variant marker 'BlackCat2'"),
        ],
        "extensions": [".alphv", ".alphv_new"],
        "note_names": [],
        "decryptor_hint": "Check No More Ransom; some ALPHV rebrand events published tooling - verify the exact family first",
    },
    {
        "name": "Conti",
        "group": "Conti (RaaS, defunct)",
        "signals": [
            ("conti ransomware", 9, "string 'Conti ransomware'"),
            ("conti", 5, "word 'Conti'", "b"),
            (".contip", 6, "appended extension '.contip'"),
            ("conti_help", 6, "builder string 'conti_help'"),
        ],
        "extensions": [".contip"],
        "note_names": ["readme_for_decrypt.txt"],
        "decryptor_hint": "Conti source/chat leak (2022) produced decryptors for several builds - check No More Ransom",
    },
    {
        "name": "REvil/Sodinokibi",
        "group": "REvil (RaaS, defunct)",
        "signals": [
            ("sodinokibi", 9, "string 'Sodinokibi'"),
            ("revil", 7, "word 'REvil'", "b"),
            (r"recover-[0-9a-f]{6,}-files", 6, "note filename pattern RECOVER-<id>-FILES.txt", "r"),
            ("revil_4", 6, "builder string 'revil_4'"),
        ],
        "extensions": [],
        "note_names": [],
        "decryptor_hint": "US Government released REvil keys (2022); check No More Ransom",
    },
    {
        "name": "Ryuk",
        "group": "Ryuk / Wizard Spider",
        "signals": [
            ("ryuk", 7, "word 'Ryuk'", "b"),
            ("ryukreadme", 7, "note filename 'RyukReadme'"),
            ("encrypted by ryuk", 9, "note banner 'encrypted by Ryuk'"),
        ],
        "extensions": [".ryk"],
        "note_names": ["ryukreadme.txt"],
        "decryptor_hint": "Check No More Ransom for Ryuk decryptors",
    },
    {
        "name": "Maze/Egregor",
        "group": "Maze / Egregor (defunct)",
        "signals": [
            ("egregor", 9, "string 'Egregor'"),
            ("maze ransomware", 9, "string 'Maze ransomware'"),
            ("maze", 4, "word 'Maze'", "b"),
        ],
        "extensions": [".maze"],
        "note_names": ["how_to_back_files.txt"],
        "decryptor_hint": "Defunct group; check No More Ransom",
    },
    {
        "name": "Clop",
        "group": "Clop (FIN12 / Clop)",
        "signals": [
            ("cl0p", 8, "string 'CL0P'"),
            ("clop", 7, "word 'Clop'", "b"),
            (r"!+restore-files!+", 6, "note filename !!!RESTORE-FILES!!!", "r"),
            ("clop ransomware", 9, "string 'Clop ransomware'"),
        ],
        "extensions": [".clop", ".cl0p"],
        "note_names": ["!!!restore-files!!!.txt"],
        "decryptor_hint": "Clop used zero-day mass-exploitation; some victim keys surfaced via leaks - check No More Ransom",
    },
    {
        "name": "BlackBasta",
        "group": "BlackBasta",
        "signals": [
            ("blackbasta", 9, "string 'BlackBasta'"),
            (".basta", 5, "appended extension '.basta'"),
            ("basta", 4, "word 'Basta'", "b"),
        ],
        "extensions": [".basta"],
        "note_names": [],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Akira",
        "group": "Akira",
        "signals": [
            ("akira ransomware", 9, "string 'Akira ransomware'"),
            ("akira", 5, "word 'Akira'", "b"),
            (".akira", 6, "appended extension '.akira'"),
        ],
        "extensions": [".akira"],
        "note_names": ["akira_readme.txt"],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Play",
        "group": "Play (RaaS)",
        "signals": [
            ("play ransomware", 9, "string 'Play ransomware'"),
            ("how to restore files.txt", 6, "note filename 'How To Restore Files.txt'"),
            (".play", 3, "appended extension '.play'"),
        ],
        "extensions": [".play"],
        "note_names": ["how to restore files.txt"],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Babuk",
        "group": "Babuk / Babyuk",
        "signals": [
            ("babuk", 8, "string 'Babuk'"),
            ("babyuk", 8, "string 'Babyuk'"),
            (".babyuk", 6, "appended extension '.babyuk'"),
            ("babyuk ransomware", 9, "string 'Babyuk ransomware'"),
        ],
        "extensions": [".babyuk", ".babyuk_esxi", ".babyuk3"],
        "note_names": [],
        "decryptor_hint": "Babuk source was leaked (2021) - community decryptors exist for several variants",
    },
    {
        "name": "Hive",
        "group": "Hive (RaaS, seized)",
        "signals": [
            ("hive ransomware", 9, "string 'Hive ransomware'"),
            ("hiveleak", 7, "leak-site string 'HiveLeak'"),
            (".hive", 4, "appended extension '.hive'"),
        ],
        "extensions": [".hive"],
        "note_names": ["hive_readme.txt"],
        "decryptor_hint": "Hive keys were released by the FBI (2023) - free decryptors exist",
    },
    {
        "name": "RansomHub",
        "group": "RansomHub (RaaS)",
        "signals": [
            ("ransomhub", 9, "string 'RansomHub'"),
            ("ransom hub", 6, "string 'Ransom Hub'"),
        ],
        "extensions": [".ransomhub"],
        "note_names": [],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Medusa",
        "group": "Medusa (RaaS)",
        "signals": [
            ("medusa ransomware", 9, "string 'Medusa ransomware'"),
            (".medusa", 5, "appended extension '.medusa'"),
            ("medusaworm", 8, "string 'MedusaWorm'"),
        ],
        "extensions": [".medusa"],
        "note_names": [],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "MedusaLocker",
        "group": "MedusaLocker",
        "signals": [
            ("medusalocker", 9, "string 'MedusaLocker'"),
            ("medusa locker", 7, "string 'Medusa Locker'"),
        ],
        "extensions": [".medusalocker"],
        "note_names": ["how_to_back_files.txt"],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Hunters International",
        "group": "Hunters International",
        "signals": [
            ("hunters international", 9, "string 'Hunters International'"),
            ("hunters_international", 9, "string 'Hunters_International'"),
        ],
        "extensions": [".hunters"],
        "note_names": [],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Phobos",
        "group": "Phobos (RaaS)",
        "signals": [
            ("phobos ransomware", 9, "string 'Phobos ransomware'"),
            ("phobos", 6, "word 'Phobos'", "b"),
            (".phobos", 6, "appended extension '.phobos'"),
        ],
        "extensions": [".phobos", ".eking"],
        "note_names": ["info.hta"],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Makop",
        "group": "Makop ransomware",
        "signals": [
            ("makop", 7, "string 'MAKOP'", "b"),
            ("makop ransomware", 9, "string 'Makop ransomware'"),
        ],
        "extensions": [".makop"],
        "note_names": ["*-read-for-decrypt.txt"],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Mallox",
        "group": "Mallox (RaaS)",
        "signals": [
            ("mallox", 8, "string 'Mallox'"),
            ("mallox ransomware", 9, "string 'Mallox ransomware'"),
            (".mallox", 6, "appended extension '.mallox'"),
        ],
        "extensions": [".mallox", ".malox"],
        "note_names": [],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "STOP/Djvu",
        "group": "STOP / Djvu (RaaS)",
        "signals": [
            ("djvu", 7, "string 'Djvu'", "b"),
            ("_readme.txt", 6, "note filename '_readme.txt'"),
            ("your personal id", 5, "note field 'Your personal ID'"),
            ("shadow explorer", 5, "note text mentions ShadowExplorer"),
            ("offline key", 4, "note text 'offline key'"),
            ("stop ransomware", 8, "string 'STOP ransomware'"),
        ],
        "extensions": [".djvu", ".pumas", ".moba", ".gujd", ".coe", ".mbp",
                       ".nyr", ".hrm", ".kaji", ".nppp"],
        "note_names": ["_readme.txt"],
        "decryptor_hint": "STOP/Djvu: file-based (offline) keys have known decryptors - check No More Ransom / Emsisoft",
    },
    {
        "name": "Rhysida",
        "group": "Rhysida",
        "signals": [
            ("rhysida", 9, "string 'Rhysida'"),
            ("rhysida ransomware", 9, "string 'Rhysida ransomware'"),
        ],
        "extensions": [".rhysida"],
        "note_names": ["critical_breach.txt"],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "BlackSuit",
        "group": "BlackSuit",
        "signals": [
            ("blacksuit", 9, "string 'BlackSuit'"),
            ("black suit ransomware", 9, "string 'BlackSuit ransomware'"),
        ],
        "extensions": [".suit", ".blacksuit"],
        "note_names": [],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Royal",
        "group": "Royal (RaaS)",
        "signals": [
            ("royal ransomware", 9, "string 'Royal ransomware'"),
            (".royal", 4, "appended extension '.royal'"),
            ("royal_black", 7, "note marker 'royal_black'"),
        ],
        "extensions": [".royal"],
        "note_names": [],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Qilin/Agenda",
        "group": "Qilin / Agenda (RaaS)",
        "signals": [
            ("qilin ransomware", 9, "string 'Qilin ransomware'"),
            ("agenda ransomware", 9, "string 'Agenda ransomware'"),
            ("qilin", 6, "word 'Qilin'", "b"),
            (".qilin", 6, "appended extension '.qilin'"),
        ],
        "extensions": [".qilin", ".agenda"],
        "note_names": [],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "WannaCry",
        "group": "WannaCry / EternalBlue worm",
        "signals": [
            ("wannacry", 9, "string 'WannaCry'"),
            ("wncry", 9, "string 'WNCry'"),
            (".wncry", 8, "appended extension '.wncry'"),
            ("ms17-010", 6, "exploit reference 'MS17-010'"),
            ("wcry", 5, "string 'wcry'"),
        ],
        "extensions": [".wncry", ".wcry"],
        "note_names": ["!please_read_me!.txt", "taskdl", "ms.wnry"],
        "decryptor_hint": "WannaCry: 'wannacry' community decryptors exist; MS17-010 patching required",
    },
    {
        "name": "Petya/NotPetya",
        "group": "Petya / NotPetya (wiper)",
        "signals": [
            ("notpetya", 9, "string 'NotPetya'"),
            ("petya", 7, "word 'Petya'", "b"),
            ("perfc.dat", 6, "dropper marker 'perfc.dat'"),
            (".petya", 6, "appended extension '.petya'"),
        ],
        "extensions": [".petya"],
        "note_names": ["your files are encrypted.txt"],
        "decryptor_hint": "NotPetya is destructive (data unrecoverable) - verify rather than hope",
    },
    {
        "name": "Vice Society",
        "group": "Vice Society",
        "signals": [
            ("vice society", 9, "string 'Vice Society'"),
            ("vicesociety", 8, "string 'ViceSociety'"),
        ],
        "extensions": [".vicesociety"],
        "note_names": [],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Ragnar Locker",
        "group": "Ragnar Locker",
        "signals": [
            ("ragnarlocker", 9, "string 'RagnarLocker'"),
            ("ragnar locker", 9, "string 'Ragnar Locker'"),
        ],
        "extensions": [".ragnar"],
        "note_names": [],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Mount Locker",
        "group": "Mount Locker / Astro Locker",
        "signals": [
            ("mountlocker", 9, "string 'MountLocker'"),
            ("astro locker", 8, "string 'Astro Locker'"),
            ("mount locker", 8, "string 'Mount Locker'"),
        ],
        "extensions": [".mount", ".astro"],
        "note_names": ["how_to_back_files.txt"],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "Nefilim",
        "group": "Nefilim",
        "signals": [
            ("nefilim", 8, "string 'Nefilim'"),
        ],
        "extensions": [".nefilim"],
        "note_names": ["nefilim.txt"],
        "decryptor_hint": "Defunct; check No More Ransom",
    },
    {
        "name": "HelloKitty",
        "group": "HelloKitty",
        "signals": [
            ("hellokitty", 8, "string 'HelloKitty'"),
            ("hello kitty", 7, "string 'Hello Kitty'"),
        ],
        "extensions": [".hellokitty"],
        "note_names": [],
        "decryptor_hint": "Check No More Ransom",
    },
    {
        "name": "SunCrypt",
        "group": "SunCrypt (defunct)",
        "signals": [
            ("suncrypt", 8, "string 'SunCrypt'"),
        ],
        "extensions": [".suncrypt"],
        "note_names": [],
        "decryptor_hint": "Defunct; check No More Ransom",
    },
    {
        "name": "Avaddon",
        "group": "Avaddon (defunct)",
        "signals": [
            ("avaddon", 8, "string 'Avaddon'"),
        ],
        "extensions": [".avdn"],
        "note_names": ["read-me.txt"],
        "decryptor_hint": "Keys were released by law enforcement (2021) - check No More Ransom",
    },
    {
        "name": "WhisperGate",
        "group": "WhisperGate (wiper, not ransomware)",
        "signals": [
            ("whispergate", 9, "string 'WhisperGate'"),
            ("your hard drive has been corrupted", 9, "wiper note text"),
        ],
        "extensions": [],
        "note_names": [],
        "decryptor_hint": "Destructive wiper masquerading as ransomware - recovery is from backup only",
    },
    {
        "name": "HermeticWiper",
        "group": "HermeticWiper (wiper)",
        "signals": [
            ("hermeticwiper", 9, "string 'HermeticWiper'"),
            ("hermetic", 5, "string 'Hermetic'", "b"),
        ],
        "extensions": [],
        "note_names": [],
        "decryptor_hint": "Destructive wiper - recovery is from backup only",
    },
    {
        "name": "CaddyWiper",
        "group": "CaddyWiper (wiper)",
        "signals": [
            ("caddywiper", 9, "string 'CaddyWiper'"),
        ],
        "extensions": [],
        "note_names": [],
        "decryptor_hint": "Destructive wiper - recovery is from backup only",
    },
]

# Extensions commonly appended by ransomware, mapped to a family hint.
# Used by case analysis when individual file content carries no strings at all
# (encrypted files contain nothing but ciphertext).
EXTENSION_HINTS = {}
for _fam in FAMILIES:
    for _ext in _fam.get("extensions") or []:
        if _ext.startswith(".") and _ext not in EXTENSION_HINTS:
            EXTENSION_HINTS[_ext] = _fam["name"]

# Generic markers that say "ransomware" without naming a family.
BEHAVIOR_SIGNALS = [
    ("your files have been encrypted", 10, "note banner 'your files have been encrypted'"),
    ("all your files have been encrypted", 10, "note banner 'all your files have been encrypted'"),
    ("files have been encrypted", 7, "phrase 'files have been encrypted'"),
    ("your files are encrypted", 7, "phrase 'your files are encrypted'"),
    ("decrypt your files", 5, "phrase 'decrypt your files'"),
    ("restore your files", 4, "phrase 'restore your files'"),
    ("unlock your files", 4, "phrase 'unlock your files'"),
    ("your documents photos databases", 7, "note text enumerating stolen data"),
    ("вaши файлы зашифрованы", 8, "Russian note banner 'ваши файлы зашифрованы'"),
    ("ваши файлы зашифрованы", 8, "Russian note banner"),
    ("ihre dateien wurden", 8, "German note banner 'ihre dateien wurden ...'"),
    ("vus fichiers ont été", 8, "French note banner"),
    ("tus archivos han sido", 8, "Spanish note banner"),
    ("vos fichiers ont été", 8, "French note banner"),
    ("您的文件已被加密", 8, "Chinese note banner"),
    ("ファイルが暗号化", 8, "Japanese note banner"),
    ("dosyalariniz sifrelendi", 8, "Turkish note banner"),
    ("do not rename", 4, "note instruction 'do not rename'"),
    ("do not modify", 3, "note instruction 'do not modify'"),
    ("will be published", 4, "extortion text 'will be published'"),
    ("double extortion", 6, "double-extortion wording"),
    ("buy decryption", 5, "payment text 'buy decryption'"),
    ("decryption costs", 5, "payment text 'decryption costs'"),
    ("ransomware", 6, "word 'ransomware'"),
    ("ransom note", 5, "phrase 'ransom note'"),
    ("encrypted with aes", 7, "phrase 'encrypted with AES'"),
    ("encrypted with rsa", 7, "phrase 'encrypted with RSA'"),
    ("military grade encryption", 6, "marketing phrase in note"),
    ("your network has been breached", 7, "breach notification in note"),
    ("leaked files", 4, "extortion text 'leaked files'"),
    ("name-and-shame", 5, "name-and-shame site wording"),
]

# Files a ransomware binary usually touches / creates - matched as signals too.
NOTE_FILENAMES = [
    "readme_for_decrypt.txt", "restore-my-files.txt", "!please_read_me!.txt",
    "_readme.txt", "how_to_back_files.txt", "how to restore files.txt",
    "restore-files.txt", "!!!restore-files!!!.txt", "decrypt-files.txt",
    "recover-files.txt", "how_to_recover_files.txt", "your_files_are_encrypted.txt",
    "critical_breach.txt", "akira_readme.txt", "files-encrypted.txt",
]

_COMPILED_FAMILY = None
_COMPILED_BEHAVIOR = None


def _compile():
    global _COMPILED_FAMILY, _COMPILED_BEHAVIOR
    if _COMPILED_FAMILY is not None:
        return
    _COMPILED_FAMILY = []
    for fam in FAMILIES:
        sigs = []
        for sig in fam["signals"]:
            pattern, weight, label = sig[0], sig[1], sig[2]
            mode = sig[3] if len(sig) > 3 else ""
            if mode == "r":
                rx = re.compile(pattern.encode("utf-8"), re.I)
            elif mode == "b":
                rx = re.compile(rb"(?<![0-9A-Za-z])" + re.escape(pattern.encode("utf-8"))
                                + rb"(?![0-9A-Za-z])", re.I)
            else:
                rx = re.compile(re.escape(pattern.encode("utf-8")), re.I)
            wide = re.compile(re.escape(pattern.encode("utf-16le")), re.I) \
                if pattern.isascii() else rx
            sigs.append({"rx": rx, "wide": wide, "weight": weight, "label": label})
        _COMPILED_FAMILY.append((fam, sigs))
    _COMPILED_BEHAVIOR = []
    for pattern, weight, label in BEHAVIOR_SIGNALS:
        try:
            rx = re.compile(re.escape(pattern.encode("utf-8")), re.I)
        except UnicodeEncodeError:
            rx = None
        wide = re.compile(re.escape(pattern.encode("utf-16le")), re.I)
        _COMPILED_BEHAVIOR.append((rx, wide, weight, label))


def _first_hit(data, sig):
    for rx in (sig["rx"], sig["wide"]):
        try:
            m = rx.search(data)
        except Exception:
            m = None
        if m:
            return m.start()
    return None


def attribute(data: bytes, yara_hits=(), extension_hints=(), note_name_hints=(),
              max_evidence: int = 40) -> dict:
    """Attribute a sample to a ransomware family.

    yara_hits: rule names that matched (from any ruleset).
    extension_hints: extension strings observed on sibling files in the case.
    note_name_hints: ransom-note filenames observed in the case.
    """
    _compile()
    lower_exts = [e.lower() for e in extension_hints or ()]
    lower_notes = [n.lower() for n in note_name_hints or ()]
    hits = list(dict.fromkeys(yara_hits or ()))

    # rule name -> family via the bundled ruleset naming convention
    yara_family_rules = {}
    for rule in hits:
        if rule.startswith("ransom_") and "_behavior" not in rule:
            yara_family_rules.setdefault(rule, True)

    scored = []
    evidence = []
    for fam, sigs in _COMPILED_FAMILY:
        score = 0
        fam_ev = []
        for sig in sigs:
            off = _first_hit(data, sig)
            if off is None:
                continue
            score += sig["weight"]
            if len(fam_ev) < 6:
                fam_ev.append({"type": "string", "signal": sig["label"], "offset": off})
        for ext in fam.get("extensions") or []:
            if ext.lower() in lower_exts:
                score += 6
                fam_ev.append({"type": "extension", "signal": "sibling files carry %s" % ext,
                               "offset": None})
                break
        for nn in fam.get("note_names") or []:
            if nn.lower() in lower_notes:
                score += 5
                fam_ev.append({"type": "note_name", "signal": "note filename '%s'" % nn,
                               "offset": None})
                break
        if score:
            scored.append((score, fam, fam_ev))

    # bundled YARA family rules add weight when their family is known
    fam_by_name = {f["name"]: f for f, _ in _COMPILED_FAMILY}
    rule_to_family = {
        "ransom_lockbit": "LockBit", "ransom_blackcat": "BlackCat/ALPHV",
        "ransom_conti": "Conti", "ransom_revil": "REvil/Sodinokibi",
        "ransom_ryuk": "Ryuk", "ransom_maze": "Maze/Egregor",
        "ransom_clop": "Clop", "ransom_blackbasta": "BlackBasta",
        "ransom_akira": "Akira", "ransom_play": "Play",
        "ransom_babuk": "Babuk", "ransom_hive": "Hive",
        "ransom_ransomhub": "RansomHub", "ransom_medusa": "Medusa",
        "ransom_hunters": "Hunters International", "ransom_phobos": "Phobos",
        "ransom_makop": "Makop", "ransom_mallox": "Mallox",
        "ransom_djvu": "STOP/Djvu", "ransom_rhysida": "Rhysida",
        "ransom_blacksuit": "BlackSuit", "ransom_royal": "Royal",
        "ransom_qilin": "Qilin/Agenda", "ransom_wannacry": "WannaCry",
        "ransom_petya": "Petya/NotPetya", "ransom_vicesociety": "Vice Society",
        "ransom_ragnar": "Ragnar Locker", "ransom_mountlocker": "Mount Locker",
        "ransom_nefilim": "Nefilim", "ransom_hellokitty": "HelloKitty",
        "ransom_suncrypt": "SunCrypt", "ransom_avaddon": "Avaddon",
        "ransom_whispergate": "WhisperGate", "ransom_hermeticwiper": "HermeticWiper",
        "ransom_caddywiper": "CaddyWiper", "ransom_medusalocker": "MedusaLocker",
    }
    matched_yara = list(dict.fromkeys(r for r in hits if r in rule_to_family))
    for rule in matched_yara:
        target = rule_to_family[rule]
        for i, (score, fam, fam_ev) in enumerate(scored):
            if fam["name"] == target:
                scored[i] = (score + 10, fam, fam_ev + [
                    {"type": "yara", "signal": "YARA rule %s" % rule, "offset": None}])
                break
        else:
            fam = fam_by_name.get(target)
            if fam is not None:
                scored.append((10, fam, [{"type": "yara",
                                          "signal": "YARA rule %s" % rule, "offset": None}]))

    scored.sort(key=lambda t: -t[0])
    behavior_score = 0
    behavior_ev = []
    # behaviour rules matched by YARA weigh in just like string signals
    for rule in hits:
        if rule.startswith("ransom_") and rule not in rule_to_family:
            behavior_score += 6
            behavior_ev.append({"type": "yara", "signal": "YARA rule %s" % rule,
                                "offset": None})
    for rx, wide, weight, label in _COMPILED_BEHAVIOR:
        hit_at = None
        if rx is not None:
            m = rx.search(data)
            if m:
                hit_at = m.start()
        if hit_at is None:
            m = wide.search(data)
            if m:
                hit_at = m.start()
        if hit_at is None:
            continue
        behavior_score += weight
        if len(behavior_ev) < 10:
            behavior_ev.append({"type": "behavior", "signal": label, "offset": hit_at})

    family = None
    confidence = "none"
    alternatives = []
    if scored and scored[0][0] >= 3:
        top_score, top_fam, top_ev = scored[0]
        family = top_fam["name"]
        confidence = "high" if top_score >= 12 else "medium" if top_score >= 6 else "low"
        evidence = top_ev[:max_evidence]
        alternatives = [{"family": f["name"], "score": s} for s, f, _ in scored[1:4] if s >= 3]
    elif scored:
        alternatives = [{"family": f["name"], "score": s} for s, f, _ in scored[:3]]

    # overall "is this ransomware at all" confidence, independent of family
    top_family_score = scored[0][0] if scored else 0
    if top_family_score >= 10 or behavior_score >= 12 or matched_yara:
        rw_conf = "high"
    elif top_family_score >= 6 or behavior_score >= 6:
        rw_conf = "medium"
    elif top_family_score >= 3 or behavior_score >= 3:
        rw_conf = "low"
    else:
        rw_conf = "none"

    decryptor = None
    if family:
        for fam, _sigs in _COMPILED_FAMILY:
            if fam["name"] == family:
                decryptor = fam.get("decryptor_hint")
                break

    return {
        "family": family,
        "group": next((f.get("group") for f, _ in _COMPILED_FAMILY
                       if f["name"] == family), None),
        "confidence": confidence,
        "score": scored[0][0] if scored else 0,
        "evidence": evidence if family else [],
        "alternatives": alternatives,
        "yara_family_rules": matched_yara,
        "behavior_score": behavior_score,
        "behavior_evidence": behavior_ev,
        "ransomware_confidence": rw_conf,
        "decryptor_hint": decryptor,
    }


def ext_hint(ext: str):
    """Family hint for a single file extension, or None."""
    if not ext:
        return None
    return EXTENSION_HINTS.get(ext.lower())
