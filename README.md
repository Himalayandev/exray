# `exray` — Offline PE Static Triage & Anti-Debug Workbench

`exray` is a 100% offline, deterministic Windows Portable Executable (PE/PE32+) static triage workbench written in Python. It extracts PE structural headers, security mitigations, Shannon entropy profiles, Import Address Table (IAT) capability mappings, YARA-X static signatures, Capstone entry-point disassembly, and ASCII/UTF-16LE string IOCs without any external APIs or network calls.

---

## Architecture

```text
exray/
├── .streamlit/config.toml    # Native dark workstation theme
├── assets/style.css          # Hairline obsidian/charcoal CSS & glyph badges
├── core/
│   ├── analyzer.py           # Main orchestrator + standalone CLI entry point
│   ├── pe_parser.py          # DOS/NT headers, mitigations (ASLR/DEP/CFG), overlay, sections
│   ├── entropy.py            # Shannon entropy H(X) + byte distribution metrics
│   ├── imports.py            # IAT extraction, imphash, 6-category threat API classifier
│   ├── yara_engine.py        # YARA-X compiler/scanner wrapper with in-memory rule caching
│   ├── disasm.py             # Capstone x86/x64 entry-point disassembler
│   ├── strings.py            # ASCII & UTF-16LE extractor + IOC regex categorizer
│   ├── scoring.py            # Deterministic 0-100 risk ledger + SHA-256 watchlist
│   └── exporter.py           # Machine-readable JSON & analyst Markdown report builder
├── rules/triage.yar          # 6 strict YARA-X static triage rules
├── data/known_hashes.txt     # Local SHA-256 watchlist (hash,label)
├── samples/                  # Benign C++ console & mock-protected demo targets
├── tests/test_analyzer.py    # End-to-end automated verification suite
└── app.py                    # Multi-tab Streamlit security workstation UI
```

---

## Deterministic Risk Scoring Rubric

1. **Layer 1 — Watchlist Match (`KNOWN MALWARE`, Score `100`)**:
   - Exact SHA-256 match against `data/known_hashes.txt`.
2. **Layer 2 — Additive Static Heuristics (Capped at `100`)**:
   - `+30`: One or more PE sections have Shannon entropy `>= 7.0` (packed/encrypted payload).
   - `+20`: Any section has simultaneous Write + Execute (`RWX`) permissions.
   - `+10`: Section Raw/Virtual size anomaly (`VirtualSize > 0` and `RawSize == 0`, or `VirtualSize > RawSize * 3`) or high-entropy overlay (`>= 7.0`).
   - `+15` per distinct flagged IAT threat category (capped at `+45`).
   - `+10` per matched YARA-X rule (capped at `+30`).
   - `+10`: Missing both ASLR (`DYNAMIC_BASE`) and DEP/NX (`NX_COMPAT`).
   - `+5`: Anomalous compile timestamp (year `< 1995`, zeroed, or future timestamp).

**Verdict Bands:** `0–25` (`● LOW RISK`), `26–55` (`▲ MEDIUM RISK`), `56–100` (`■ HIGH RISK`).

> **Scope Note:** Static heuristics measure pre-execution structural and capability indicators. Legitimate packed, DRM-protected, or obfuscated commercial software can trigger elevated scores without being malicious.

---

## Setup & Usage

### 1. Environment Setup
```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Compiling the Benign C++ Demo Targets (MinGW-w64 `g++`)
```powershell
g++ -O2 -s -Wall -Wextra samples\clean_app.cpp -o samples\clean_app.exe "-Wl,--dynamicbase" "-Wl,--nxcompat" "-Wl,--insert-timestamp"
g++ -O2 -s -Wall -Wextra samples\protected_mock.cpp -o samples\protected_mock.exe "-Wl,--insert-timestamp"
```

### 3. Standalone CLI Mode
```powershell
.\venv\Scripts\python.exe -m core.analyzer samples\protected_mock.exe
.\venv\Scripts\python.exe -m core.analyzer samples\protected_mock.exe --json
.\venv\Scripts\python.exe -m core.analyzer samples\protected_mock.exe --md
```

### 4. Automated Test Suite
```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```

### 5. Launch the `exray` Workbench UI
```powershell
.\venv\Scripts\streamlit.exe run app.py
```
