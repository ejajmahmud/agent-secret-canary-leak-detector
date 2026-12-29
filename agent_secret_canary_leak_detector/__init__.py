"""Agent Secret Canary Leak Detector for outbound DLP and exfiltration prevention."""
from .core import (
    CanaryDetectorError,
    CanaryToken,
    CanaryVault,
    LeakFinding,
    LeakScanReport,
    generate_canary_token,
    scan_payload,
    scan_tool_call,
    shannon_entropy,
)

__version__ = "0.1.0"
__all__ = [
    "CanaryDetectorError",
    "CanaryToken",
    "CanaryVault",
    "LeakFinding",
    "LeakScanReport",
    "generate_canary_token",
    "scan_payload",
    "scan_tool_call",
    "shannon_entropy",
]
