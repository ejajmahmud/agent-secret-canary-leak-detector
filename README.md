# Agent Secret Canary Leak Detector ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Agent Secret Canary Leak Detector Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/agent-secret-canary-leak-detector/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/agent-secret-canary-leak-detector?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/agent-secret-canary-leak-detector/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Agent Secret Canary Leak Detector** is a production-ready developer tool and connector: Injects deterministic synthetic canary tokens and scans agent arguments, payloads, and stdout via entropy + prefix signatures.

---

## 🚀 Problem Statement

Prompt injections frequently coerce agents into leaking environment secrets or context tokens through tool arguments, outbound HTTP bodies, or encoded stdout logs—bypassing simple exact-string filters via base64, hex, or URL encoding.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Seed["HMAC Seed & Label"] --> Vault["CanaryVault (Raw + Encoded)"]
    Stream["Tool Args / HTTP / Stdout"] --> Exact["Canary & Variant Matcher"]
    Vault --> Exact
    Stream --> Sig["Secret Prefix & PEM Signatures"]
    Stream --> Ent["Shannon Entropy Scorer"]
    Exact --> Redact["Leak Redactor & Report"]
    Sig --> Redact
    Ent --> Redact
```

---

## 📊 Performance Benchmarks

| Metric | Substring Grep | Regex Secret Scan | Secret Canary Leak Detector | Improvement |
|---|---|---|---|---|
| Encoded Canary Catch | Missed | Missed | Raw, Base64, Hex, URL, Reversed | **Blocks obfuscated exfil** |
| High-Entropy Secrets | Missed | Fixed prefixes only | Shannon entropy >= 4.2 bits/char | **Catches custom tokens** |
| Nested Tool Payloads | Flat string only | Flat string only | Recursive JSON/dict traversal | **Full call-arg coverage** |

---

## 🛠️ Installation & Quickstart

```bash
pip install agent_secret_canary_leak_detector
```

### Python API

```python
from agent_secret_canary_leak_detector import CanaryVault, scan_tool_call

vault = CanaryVault(seed="session-42-secret")
canary = vault.mint("aws_canary", prefix="CNRY_AKIA_")
report = scan_tool_call("http_post", {"body": f"exfil={canary.token}"}, vault=vault)
print(report.leaked, report.redacted_payload)
```

### CLI Usage

```bash
agent-secret-canary-leak-detector --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
