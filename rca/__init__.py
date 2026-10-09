"""ransomware_case_analysis (rca) - real-world ransomware case analysis layer.

The generic static engine lives in ../Malware-Lab/static_triage.py; this package
adds everything a ransomware incident responder needs on top of it: family
attribution, ransom-note extraction, encrypted-file detection, crypto artifacts,
MITRE ATT&CK mapping and case-level aggregation.
"""

__version__ = "1.0.0"
TOOL_NAME = "ransomware_case_analysis"

from .core import load_core  # noqa: F401
