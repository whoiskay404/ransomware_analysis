"""Loader for the Malware-Lab static_triage engine.

The engine is a sibling directory (Malware-Lab/) so the lab keeps its own
README, fixtures and validation scripts while the ransomware layer reuses all
of its parsing, hashing, YARA and carving machinery instead of duplicating it.
"""

from __future__ import annotations

import sys
from pathlib import Path

LAB_DIR = Path(__file__).resolve().parent.parent / "Malware-Lab"
ENGINE_FILE = LAB_DIR / "static_triage.py"
RULES_FILE = Path(__file__).resolve().parent.parent / "rules" / "ransomware.yar"

_core = None


class CoreUnavailable(RuntimeError):
    pass


def load_core():
    """Import and cache the static_triage engine module."""
    global _core
    if _core is None:
        if not ENGINE_FILE.is_file():
            raise CoreUnavailable(
                "static_triage.py not found at %s - the Malware-Lab directory "
                "must sit next to the ransomware_case_analysis tool" % ENGINE_FILE
            )
        lab = str(LAB_DIR)
        if lab not in sys.path:
            sys.path.insert(0, lab)
        try:
            import static_triage as st
        except Exception as exc:
            raise CoreUnavailable("could not import static_triage: %s" % exc)
        _core = st
    return _core


def rules_path():
    """Path of the bundled ransomware YARA ruleset (may not exist)."""
    return RULES_FILE if RULES_FILE.is_file() else None
