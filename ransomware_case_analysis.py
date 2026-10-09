#!/usr/bin/env python3
"""ransomware_case_analysis - offline ransomware incident case analysis.

Feeds suspect binaries, ransom notes and encrypted victim files through the
static_triage engine, then layers ransomware-specific analysis on top:
family attribution, ransom-note extraction, encryption-artifact verdicts,
crypto-technique fingerprints, MITRE ATT&CK mapping and case-level IoCs.

Never executes an analysed file. No network access - hashes and payment
indicators are printed for manual threat-intel lookup.

examples:
  ransomware_case_analysis.py encryptor.exe
  ransomware_case_analysis.py ./crime_scene -r -o evidence
  ransomware_case_analysis.py note.txt victim.pdf.lockbit -j case.json
  ransomware_case_analysis.py ./scene -r -y extra.yar --max-size 50M -q
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from rca import __version__, report
from rca.case import analyze_case, strip_private
from rca.core import CoreUnavailable, load_core

EXIT_OK = 0
EXIT_NO_TARGETS = 1
EXIT_BAD_ARGS = 2
EXIT_INTERRUPT = 130


def _positive_int(text):
    try:
        value = int(text)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("expected a whole number, got %r" % text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or greater, got %d" % value)
    return value


def parse_args(argv=None):
    core = load_core()
    parser = argparse.ArgumentParser(
        prog="ransomware_case_analysis.py",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Offline ransomware case analysis: attribute families, "
                    "extract notes, verdict encrypted files, map ATT&CK - "
                    "never executes the target.",
        epilog=__doc__.split("examples:", 1)[-1])
    parser.add_argument("targets", nargs="+",
                        help="file(s) and/or directory(ies) to analyse")
    parser.add_argument("-r", "--recursive", action="store_true",
                        help="recurse into directories")
    parser.add_argument("-o", "--out", metavar="DIR",
                        help="write carved files, extracted notes and iocs.txt here")
    parser.add_argument("-j", "--json", metavar="FILE",
                        help="write full JSON case report ('-' for stdout)")
    parser.add_argument("-y", "--rules", action="append", default=[],
                        metavar="FILE[,FILE...]",
                        help="extra .yar rule file(s); merged with the built-ins "
                             "(repeatable or comma-separated)")
    parser.add_argument("--yara-timeout", type=_positive_int, default=90,
                        metavar="SEC", help="YARA match timeout")
    parser.add_argument("--strings", dest="strings_out", metavar="FILE",
                        help="append every extracted string to FILE")
    parser.add_argument("--min-str", type=_positive_int, default=4, metavar="N",
                        help="minimum string length (default 4)")
    parser.add_argument("--max-print", type=_positive_int, default=20, metavar="N",
                        help="max items per report list (default 20)")
    parser.add_argument("--max-size", type=core.parse_size, default=256 << 20,
                        metavar="BYTES",
                        help="skip files bigger than this (default 256MiB)")
    parser.add_argument("--max-read", type=core.parse_size, default=64 << 20,
                        metavar="BYTES",
                        help="read at most this much of each file for deep "
                             "analysis (default 64MiB)")
    parser.add_argument("--cjk", action="store_true",
                        help="also extract CJK UTF-16LE strings")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show extra per-file detail")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="one-line case summary only")
    parser.add_argument("--no-color", action="store_true",
                        help="disable ANSI colours")

    class _VersionAction(argparse.Action):
        def __init__(self, option_strings, dest=argparse.SUPPRESS,
                     default=argparse.SUPPRESS, help="show version and engines"):
            super().__init__(option_strings, dest=dest, default=default,
                             nargs=0, help=help)

        def __call__(self, parser, namespace, values, option_string=None):
            engines = ["pefile=%s" % ("yes" if getattr(core, "HAVE_PEFILE", False) else "no (builtin PE parser)"),
                       "yara=%s" % ("yes" if getattr(core, "HAVE_YARA", False) else "no (builtin matcher)"),
                       "libmagic=%s" % ("yes" if getattr(core, "HAVE_LIBMAGIC", False) else "no (builtin magic table)")]
            print("ransomware_case_analysis %s (python %s) | %s"
                  % (__version__, sys.version.split()[0], "  ".join(engines)))
            parser.exit()

    parser.add_argument("--version", action=_VersionAction)
    return parser.parse_args(argv)


def _style(args, core):
    try:
        core._enable_ansi()
    except Exception:
        pass
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except Exception:
            pass
    core.Style.enabled = (not args.no_color and sys.stdout.isatty()
                          and os.environ.get("NO_COLOR") is None)
    if args.no_color:
        for attr in ("RED", "GREEN", "YELLOW", "BLUE", "MAGENTA", "CYAN",
                     "GREY", "BOLD", "DIM", "RESET"):
            setattr(core.C, attr, "")


def main(argv=None):
    try:
        args = parse_args(argv)
    except CoreUnavailable as exc:
        print("[!] %s" % exc)
        return EXIT_BAD_ARGS
    core = load_core()
    _style(args, core)

    # validate rule files up front (bad rules should not fail mid-batch)
    rules = []
    for chunk in (args.rules or []):
        for rf in chunk.replace(",", " ").split():
            if not os.path.isfile(rf):
                print(core.Style.paint("[!] rule file not found: %s" % rf,
                                       core.C.RED))
                return EXIT_BAD_ARGS
            rules.append(rf)
    args.rules = rules

    targets = core.collect_targets(args.targets, args.recursive, args)
    if not targets:
        print(core.Style.paint("[!] nothing to analyse", core.C.RED))
        return EXIT_NO_TARGETS

    if args.out:
        try:
            os.makedirs(args.out, exist_ok=True)
        except OSError as exc:
            print(core.Style.paint("[!] cannot create output dir: %s" % exc,
                                   core.C.RED))
            return EXIT_BAD_ARGS

    try:
        case = analyze_case(targets, args)
    except KeyboardInterrupt:
        print(core.Style.paint("\n[!] interrupted", core.C.YELLOW))
        return EXIT_INTERRUPT
    except CoreUnavailable as exc:
        print(core.Style.paint("[!] %s" % exc, core.C.RED))
        return EXIT_BAD_ARGS

    case["version"] = __version__
    report.print_case(case, args)

    if args.out:
        iocs_path = os.path.join(args.out, "iocs.txt")
        try:
            with open(iocs_path, "w", encoding="utf-8") as fh:
                fh.write(report.render_iocs_text(case))
            if not args.quiet:
                print(core.Style.paint("[+] IoCs written to %s" % iocs_path,
                                       core.C.GREEN))
        except OSError as exc:
            print(core.Style.paint("[!] could not write iocs.txt: %s" % exc,
                                   core.C.YELLOW))

    if args.json:
        payload = {
            "tool": "ransomware_case_analysis",
            "version": __version__,
            "environment": {
                "pefile": bool(getattr(core, "HAVE_PEFILE", False)),
                "yara": bool(getattr(core, "HAVE_YARA", False)),
                "libmagic": bool(getattr(core, "HAVE_LIBMAGIC", False)),
                "python": sys.version.split()[0],
            },
            "case": strip_private(case),
        }
        text = json.dumps(payload, indent=2, ensure_ascii=False, default=str)
        if args.json == "-":
            print(text)
        else:
            try:
                with open(args.json, "w", encoding="utf-8") as fh:
                    fh.write(text)
                if not args.quiet:
                    print(core.Style.paint("[+] JSON case report written to %s"
                                           % args.json, core.C.GREEN))
            except OSError as exc:
                print(core.Style.paint("[!] could not write JSON: %s" % exc,
                                       core.C.RED))

    # exit 1 when every target failed - useful for scripted pipelines
    if case.get("analyzed", 0) == 0:
        return EXIT_NO_TARGETS
    return EXIT_OK


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.stderr.write("\n[!] interrupted\n")
        sys.exit(EXIT_INTERRUPT)
    except Exception:
        traceback.print_exc()
        sys.exit(EXIT_BAD_ARGS)
