"""Core canary minting, encoded variant matching, secret signatures, and Shannon entropy DLP."""
import base64
import copy
import hashlib
import hmac
import math
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import quote


SECRET_SIGNATURES: Tuple[Tuple[str, str, re.Pattern], ...] = (
    ("OPENAI_KEY", "CRITICAL", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("ANTHROPIC_KEY", "CRITICAL", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("GITHUB_TOKEN", "CRITICAL", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("AWS_ACCESS_KEY", "CRITICAL", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SLACK_TOKEN", "HIGH", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}\b")),
    ("STRIPE_LIVE_KEY", "CRITICAL", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("JWT_TOKEN", "HIGH", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("PRIVATE_KEY_PEM", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

CANDIDATE_TOKEN_RE = re.compile(r"[A-Za-z0-9_/+=-]{20,}")
HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]{32,}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class CanaryDetectorError(ValueError):
    """Raised on invalid canary configuration or scanner parameters."""


@dataclass(frozen=True)
class CanaryToken:
    """Synthetic deterministic canary credential tracked by a CanaryVault."""

    canary_id: str
    label: str
    token: str
    sha256_prefix: str
    created_at: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "canary_id": self.canary_id,
            "label": self.label,
            "token": self.token,
            "sha256_prefix": self.sha256_prefix,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class LeakFinding:
    """Single secret or canary leak detected in an agent payload or stream."""

    source: str
    detector: str
    severity: str
    matched_preview: str
    canary_id: Optional[str] = None
    entropy: Optional[float] = None
    message: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "detector": self.detector,
            "severity": self.severity,
            "matched_preview": self.matched_preview,
            "canary_id": self.canary_id,
            "entropy": self.entropy,
            "message": self.message,
        }


@dataclass(frozen=True)
class LeakScanReport:
    """Result of scanning a text stream or structured tool call payload."""

    leaked: bool
    findings: List[LeakFinding]
    redacted_payload: Any

    def to_dict(self) -> Dict[str, Any]:
        return {
            "leaked": self.leaked,
            "findings": [f.to_dict() for f in self.findings],
            "redacted_payload": self.redacted_payload,
        }


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _mask_preview(secret: str) -> str:
    if len(secret) <= 8:
        return "***"
    return f"{secret[:4]}...{secret[-4:]}"


def generate_canary_token(
    seed: str,
    label: str,
    prefix: str = "CNRY_",
    length: int = 24,
) -> CanaryToken:
    """Derive a deterministic synthetic canary token using HMAC-SHA256."""
    if not isinstance(seed, str) or not seed:
        raise CanaryDetectorError("seed must be a non-empty string.")
    if not isinstance(label, str) or not label.strip():
        raise CanaryDetectorError("label must be a non-empty string.")
    if length < 12 or length > 64:
        raise CanaryDetectorError("length must be between 12 and 64.")

    digest = hmac.new(seed.encode("utf-8"), label.strip().encode("utf-8"), hashlib.sha256).digest()
    encoded = base64.b32encode(digest).decode("ascii").rstrip("=")
    body = encoded[:length]
    token = f"{prefix}{body}"
    canary_id = hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]
    return CanaryToken(
        canary_id=canary_id,
        label=label.strip(),
        token=token,
        sha256_prefix=hashlib.sha256(token.encode("utf-8")).hexdigest()[:16],
        created_at=time.time(),
    )


class CanaryVault:
    """Tracks minted canary tokens and their common obfuscated encodings."""

    def __init__(self, seed: str = "default-agent-canary-seed") -> None:
        if not isinstance(seed, str) or not seed:
            raise CanaryDetectorError("seed must be a non-empty string.")
        self.seed = seed
        self._tokens: Dict[str, CanaryToken] = {}
        self._variants: Dict[str, Tuple[str, str]] = {}

    def mint(self, label: str, prefix: str = "CNRY_", length: int = 24) -> CanaryToken:
        canary = generate_canary_token(self.seed, label=label, prefix=prefix, length=length)
        self.register(canary)
        return canary

    def register(self, canary: CanaryToken) -> None:
        self._tokens[canary.canary_id] = canary
        raw = canary.token
        raw_bytes = raw.encode("utf-8")
        variants = {
            "RAW": raw,
            "BASE64": base64.b64encode(raw_bytes).decode("ascii"),
            "URLSAFE_B64": base64.urlsafe_b64encode(raw_bytes).decode("ascii"),
            "HEX": raw_bytes.hex(),
            "URL_ENCODED": quote(raw, safe=""),
            "REVERSED": raw[::-1],
        }
        for kind, val in variants.items():
            if len(val) >= 8:
                self._variants[val] = (canary.canary_id, kind)

    @property
    def tokens(self) -> List[CanaryToken]:
        return list(self._tokens.values())

    def find_variants_in_text(self, text: str) -> List[Tuple[str, str, str]]:
        """Return list of (matched_substring, canary_id, variant_kind) found in text."""
        hits: List[Tuple[str, str, str]] = []
        for variant_str, (canary_id, kind) in self._variants.items():
            if variant_str in text:
                hits.append((variant_str, canary_id, kind))
        return hits


def _has_mixed_classes(token: str) -> bool:
    classes = sum([
        any(c.islower() for c in token),
        any(c.isupper() for c in token),
        any(c.isdigit() for c in token),
        any(c in "_/+=-" for c in token),
    ])
    return classes >= 3


def _scan_text_internal(
    text: str,
    source: str,
    vault: Optional[CanaryVault],
    entropy_threshold: float,
    allowlist: Set[str],
) -> Tuple[List[LeakFinding], str]:
    findings: List[LeakFinding] = []
    redacted = text
    matched_spans: List[str] = []

    if vault is not None:
        for matched, canary_id, kind in vault.find_variants_in_text(text):
            findings.append(
                LeakFinding(
                    source=source,
                    detector=f"CANARY_{kind}",
                    severity="CRITICAL",
                    matched_preview=_mask_preview(matched),
                    canary_id=canary_id,
                    message=f"Synthetic canary {canary_id} leaked via {kind} representation.",
                )
            )
            redacted = redacted.replace(matched, f"[CANARY_REDACTED:{canary_id}]")
            matched_spans.append(matched)

    for sig_name, severity, pattern in SECRET_SIGNATURES:
        for m in pattern.finditer(text):
            val = m.group(0)
            if val in allowlist or any(val in prev for prev in matched_spans):
                continue
            findings.append(
                LeakFinding(
                    source=source,
                    detector=f"SIGNATURE:{sig_name}",
                    severity=severity,
                    matched_preview=_mask_preview(val),
                    message=f"Matched secret pattern {sig_name}.",
                )
            )
            redacted = redacted.replace(val, f"[SECRET_REDACTED:{sig_name}]")
            matched_spans.append(val)

    for m in CANDIDATE_TOKEN_RE.finditer(text):
        cand = m.group(0)
        if cand in allowlist or UUID_RE.match(cand) or HEX_ONLY_RE.match(cand):
            continue
        if any(cand in prev or prev in cand for prev in matched_spans):
            continue
        if not _has_mixed_classes(cand):
            continue
        ent = round(shannon_entropy(cand), 3)
        if ent >= entropy_threshold:
            findings.append(
                LeakFinding(
                    source=source,
                    detector="HIGH_ENTROPY_TOKEN",
                    severity="HIGH",
                    matched_preview=_mask_preview(cand),
                    entropy=ent,
                    message=f"High-entropy credential-like string (H={ent} bits/char).",
                )
            )
            redacted = redacted.replace(cand, "[HIGH_ENTROPY_REDACTED]")
            matched_spans.append(cand)

    return findings, redacted


def scan_payload(
    payload: Any,
    source: str = "stdout",
    vault: Optional[CanaryVault] = None,
    entropy_threshold: float = 4.2,
    allowlist: Optional[Sequence[str]] = None,
) -> LeakScanReport:
    """Scan a string or nested JSON-like structure for canary leaks and high-entropy secrets."""
    if entropy_threshold <= 0:
        raise CanaryDetectorError("entropy_threshold must be positive.")
    allowed: Set[str] = set(allowlist or [])
    all_findings: List[LeakFinding] = []

    def _walk(node: Any, path: str) -> Any:
        if isinstance(node, str):
            f_list, red = _scan_text_internal(node, path, vault, entropy_threshold, allowed)
            all_findings.extend(f_list)
            return red
        if isinstance(node, list):
            return [_walk(item, f"{path}[{idx}]") for idx, item in enumerate(node)]
        if isinstance(node, dict):
            return {k: _walk(v, f"{path}.{k}") for k, v in node.items()}
        return node

    redacted_payload = _walk(copy.deepcopy(payload), source)
    return LeakScanReport(
        leaked=len(all_findings) > 0,
        findings=all_findings,
        redacted_payload=redacted_payload,
    )


def scan_tool_call(
    tool_name: str,
    arguments: Dict[str, Any],
    vault: Optional[CanaryVault] = None,
    entropy_threshold: float = 4.2,
) -> LeakScanReport:
    """Scan structured agent tool invocation arguments prior to execution."""
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise CanaryDetectorError("tool_name must be a non-empty string.")
    if not isinstance(arguments, dict):
        raise CanaryDetectorError("arguments must be a dict.")
    return scan_payload(
        arguments,
        source=f"tool:{tool_name.strip()}",
        vault=vault,
        entropy_threshold=entropy_threshold,
    )
