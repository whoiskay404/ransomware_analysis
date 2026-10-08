# ransomware_case_analysis

Offline static analysis for **real-world ransomware incidents**. Point it at an
encryptor binary, a ransom note and/or a folder of encrypted victim files and
it produces one case report: family attribution, extracted negotiation
indicators, encryption verdicts per file, the crypto techniques in play,
MITRE ATT&CK mappings, case-level IoCs and responder recommendations.

It never executes an analysed file and never touches the network. Hashes,
wallet addresses and onion URLs are printed for **manual** threat-intel
lookup.

```
C:\Users\karabo\Desktop\vs code\ransomware_case_analysis>
  ransomware_case_analysis.py   <- CLI entry point
  rca/                          <- ransomware analysis layer (this tool)
  Malware-Lab/                  <- static_triage engine (reused, not modified
                                   except for a YARA merge fix; see below)
  rules/ransomware.yar          <- bundled family + behaviour YARA rules
  make_case_fixtures.py         <- synthetic crime scene generator (tests)
  testdata/                     <- generated fixtures (safe to delete)
```

## Quick start

```bat
:: build a synthetic incident scene, then analyse it
python make_case_fixtures.py
python ransomware_case_analysis.py testdata\scene -r

:: a single suspect binary
python ransomware_case_analysis.py encryptor.exe

:: a collected evidence folder, with carved files, notes and IoC export
python ransomware_case_analysis.py E:\case_0412 -r -o evidence -j case.json
```

Example output (trimmed):

```
[ FAMILY ATTRIBUTION ]
  family                 LockBit
  confidence             high
  yara family rules      ransom_lockbit
  decryptor              LockBit 3.0 keys were leaked in 2024 - ...

[ RANSOM NOTES ]
  1) READ_ME.txt  (standalone, score 115, english)
     onion     : lockbit5x7p2mltx.onion
     BTC       : 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
     victim id : Personal ID=0x7A3F9C2B1E

[ ENCRYPTION ARTIFACTS ]
  encrypted              4
  pattern                *.<orig-ext>.lockbit   (4 victims)

[ DESTRUCTIVE BEHAVIOR / MITRE ATT&CK ]
  T1490  [Impact] Inhibit System Recovery - shadow-copy/backup deletion commands
  T1486  [Impact] Data Encrypted for Impact - encrypted/renamed files detected
  ...
```

## Usage

```
ransomware_case_analysis.py TARGETS [options]
```

| Option | Meaning |
|---|---|
| `TARGETS` | file(s) and/or directory(ies) |
| `-r`, `--recursive` | recurse into directories (directories are skipped without it) |
| `-o DIR` | write carved files to `DIR/<target>/`, extracted ransom notes to `DIR/notes/`, and `DIR/iocs.txt` |
| `-j FILE`, `--json FILE` | write the full case report as JSON (`-` = stdout) |
| `-y FILE[,FILE...]` | extra YARA rule file(s), repeatable - **merged** with the bundled rules and the engine's built-ins |
| `--yara-timeout SEC` | per-file YARA match timeout (default 90) |
| `--strings FILE` | append every extracted string to `FILE` |
| `--min-str N` | minimum string length (default 4) |
| `--max-print N` | max items per report list (default 20) |
| `--max-size BYTES` | skip files larger than this (default 256MiB, accepts `50M`, `1.5G`) |
| `--max-read BYTES` | bytes read per file for deep analysis (default 64MiB) |
| `--cjk` | also extract CJK UTF-16LE strings |
| `-v`, `--verbose` | extra per-file detail |
| `-q`, `--quiet` | one-line case summary only |
| `--no-color` | disable ANSI colours |
| `--version` | show version + which optional engines are available |

**Exit codes:** `0` success · `1` nothing analysed / every target failed ·
`2` bad arguments or missing rule file · `130` interrupted.

## What the report tells you

| Section | Contents |
|---|---|
| **FAMILY ATTRIBUTION** | best-fit family, confidence tier, score, evidence (strings, YARA rules, sibling extensions, note filenames), alternatives, decryptor guidance |
| **RANSOM NOTES** | every standalone or embedded note with score, language, matched keywords, preview, and extracted contacts (Tor onions, URLs, e-mails, BTC/XMR, Tox, Session, victim IDs, demanded amounts) |
| **ENCRYPTION ARTIFACTS** | per-file verdict (`encrypted` / `likely_encrypted` / `suspect` / `original`), the case rename pattern (e.g. `*.pdf.lockbit`), and why each file was flagged |
| **ENCRYPTION TECHNIQUE** | crypto fingerprints: cipher constants (AES S-box, ChaCha), CryptoAPI/CNG usage, PEM/XML/CAPI key blobs, key sizes, hybrid RSA+AES verdicts |
| **DESTRUCTIVE BEHAVIOR / ATT&CK** | observed behaviours (shadow-copy deletion, Defender tampering, service stops, credential dumping, exfiltration tooling ...) mapped to ATT&CK techniques with evidence |
| **FILE TRIAGE** | one line per file: size, type, entropy, packing, YARA hits, note/encrypted flags |
| **INDICATORS** | merged case IoCs + SHA-256 list for manual TI lookup |
| **EMBEDDED FILES** | carved objects (type/offset/size) found inside the targets |
| **RECOMMENDATIONS** | actionable next steps driven by what was actually observed |

When several files/directories are analysed the report also prints a case
summary (encrypted count, shared rename pattern, note inventory).

## How attribution works

`rca/families.py` scores ~37 known families against everything the engine
observed:

- **string signals** (family names, builder strings, affiliate handles) in
  ASCII and UTF-16LE, weighted per family
- **YARA hits** from the bundled `rules/ransomware.yar` (+10) and any `-y`
  rules you supply
- **extension evidence** - the ransom extension stamped on sibling victim
  files (`EXTENSION_HINTS`)
- **note filename evidence** - distinctive note names (e.g. `!please_read_me!.txt`)
- **behaviour signals** - generic ransomware wording (multilingual banners,
  extortion phrases) which raise the overall "is this ransomware at all"
  confidence independently of the family

Confidence tiers: `high` (score >= 12), `medium` (>= 6), `low` (>= 3).
When nothing clears the threshold the report says so and lists alternatives -
it never fabricates a family.

Encrypted victim files carry no strings at all, so case-level synthesis uses
the rename pattern and the encryptor/note material for attribution.

## YARA rules

- `rules/ransomware.yar` - 36 family rules + 7 behaviour rules; always loaded
- the engine's built-in CTF/heuristic ruleset - always loaded
- your `-y` files - merged on top

Rule files are additive at every layer. If no YARA engine is installed the
tool falls back to the engine's heuristic matcher and reports that your
`-y` files could not be applied (exit code is not affected).

> Note: `Malware-Lab/static_triage.py` was fixed so that passing extra rules
> no longer silently drops the built-in ruleset (the behaviour its README
> always promised).

## JSON report

`-j case.json` writes:

```json
{
  "tool": "ransomware_case_analysis",
  "version": "1.0.0",
  "environment": { "pefile": true, "yara": true, "libmagic": false, "python": "3.12.10" },
  "case": {
    "family": { ... },
    "encryption": { "verdicts": {...}, "pattern": {...} },
    "notes": [ ... ],
    "crypto": [ ... ],
    "attack_techniques": [ ... ],
    "iocs": { "urls": [], "onion": [], "bitcoin_addresses": [], ... },
    "files": [ ... per-file core triage + verdicts ... ],
    "recommendations": [ ... ]
  }
}
```

## Architecture

| Path | Role |
|---|---|
| `ransomware_case_analysis.py` | CLI: argument parsing, rule validation, report/JSON/IoC output, exit codes |
| `rca/case.py` | orchestrator: per-file pass (core triage + note/encryption/crypto/keyword) and case synthesis (pattern, attribution, IoC merge, ATT&CK, recommendations) |
| `rca/families.py` | family database + scoring/attribution |
| `rca/notes.py` | ransom-note detection, multilingual scoring, contact extraction (ASCII + UTF-16LE, standalone + embedded) |
| `rca/encrypted.py` | per-file encryption verdicts, partial-encryption detection (entropy ramp), rename-pattern derivation |
| `rca/crypto.py` | cipher constants, CryptoAPI/CNG usage, PEM/XML/CAPI key material |
| `rca/attack.py` | evidence key -> ATT&CK technique mapping |
| `rca/report.py` | console report + plain-text `iocs.txt` renderer |
| `rca/core.py` | loader that imports `Malware-Lab/static_triage.py` (hashing, PE parsing, strings, IoC harvesting, YARA, entropy, carving) |
| `Malware-Lab/` | the underlying engine + its own README/fixtures/validation harnesses |
| `make_case_fixtures.py` | builds `testdata/scene/` (mini-PE with real imports, ransom note, encrypted victims, partial encryption, control files) |

The engine is reused, not vendored: `rca/core.py` puts `Malware-Lab/` on
`sys.path` and imports `static_triage`, so both tools stay in sync.

## Requirements

- Python 3.10+ (tested on 3.12, Windows)
- standard library only for the core path
- optional: `pefile` (richer PE parsing), `yara-python` or the `yara` binary
  (real rule matching vs. heuristic fallback), `python-magic` (better type
  identification)

`python ransomware_case_analysis.py --version` shows which engines were found.

## Testing

```bat
python -m compileall -q ransomware_case_analysis.py rca
python make_case_fixtures.py
python ransomware_case_analysis.py testdata\scene -r
python ransomware_case_analysis.py testdata\scene -r -q -o out -j case.json
python Malware-Lab\validate_pe.py       :: engine regression (200 System32 binaries)
python Malware-Lab\make_fixtures.py     :: engine fixtures (flags/carving)
```

## Scope and limitations

- **Static only.** Encrypted files are judged by extension patterns, magic
  mismatches and entropy profiles - never by trying to decrypt them.
- No sandboxing, no detonation, no network lookups. IoCs are exported for
  you to check against VirusTotal, ransomware-teardown blogs or No More
  Ransom.
- Family attribution is a scoring system, not proof; treat `low`/`medium`
  confidence as leads to corroborate, and never rely on it alone for
  payment decisions.
- Partial-encryption detection reads the entropy ramp; verbose/obfuscated
  compressors can produce false "suspect" verdicts - check the listed
  signals.

## Legal

Only analyse material you are authorised to handle. The tool is read-only by
design, but the reports contain criminal indicators and victim data - treat
output as case-sensitive evidence.
