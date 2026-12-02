<div align="center">

<img src="assets/exray_logo.svg" width="68" height="68" alt="exray logo" />

# exray

**100% Offline, Deterministic Windows PE Static Triage & Anti-Debug Workbench**

[![Python](https://img.shields.io/badge/Python-3.11%2B-0A84FF?style=flat-square&logo=python&logoColor=white)](requirements.txt)
[![Offline](https://img.shields.io/badge/Network-100%25%20Offline%20%C2%B7%20Zero%20APIs-30D158?style=flat-square)](#)
[![Engine](https://img.shields.io/badge/Engine-pefile%20%C2%B7%20Capstone%20%C2%B7%20YARA--X-18181D?style=flat-square)](#architecture)
[![Tests](https://img.shields.io/badge/Tests-7%2F7%20Passing-30D158?style=flat-square)](tests/test_analyzer.py)
[![UI](https://img.shields.io/badge/Workbench-Streamlit%20%2B%20Altair-FF4B4B?style=flat-square&logo=streamlit&logoColor=white)](app.py)

<p>
  <a href="#live-workbench-showcase">Showcase</a> &middot;
  <a href="#six-stage-inspection-pipeline">Pipeline</a> &middot;
  <a href="#verified-sample-benchmarks">Benchmarks</a> &middot;
  <a href="#white-box-risk-scoring-rubric">Scoring Rubric</a> &middot;
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#project-structure">Structure</a>
</p>

</div>

---

**`exray`** is an air-gapped static triage workbench for Windows **PE32 (`x86`)** and **PE32+ (`x64`)** executables (`.exe`, `.dll`, `.sys`, `.bin`). Built for SOC Tier-1 analysts, malware researchers, and reverse-engineering workflows, it extracts structural telemetry, Shannon entropy profiles, two-tier Import Address Table (IAT) capabilities, Rust-backed **YARA-X** matches, **Capstone** entry-point disassembly, and ASCII/UTF-16LE IOCs—all without executing a single instruction or sending bytes over the network.

> [!NOTE]
> **Two-Tier CRT Memory Filtering:** Standard MinGW/GCC binaries import `VirtualProtect` and `VirtualQuery` for CRT pseudo-relocations (`pseudo-reloc.c`). `exray` isolates standalone CRT memory calls as **Informational (0 risk points)** while flagging remote-process APIs (`VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, etc.) or paired `VirtualAlloc` + `LoadLibrary` + `GetProcAddress` calls as high-confidence **Process Injection**.

---

## Live Workbench Showcase

<table>
  <tr>
    <td width="50%" align="center">
      <strong>High-Risk Mock Target (<code>protected_mock.exe</code> — 100 / 100)</strong><br/>
      <sub>Triggers Anti-Debug IAT, Dynamic Resolution, 3 YARA-X rules, and 7.783 <code>.rdata</code> entropy</sub>
      <br/><br/>
      <img src="report_assets/fig_5_2_protected_mock.png" alt="exray protected_mock.exe HIGH RISK view" />
    </td>
    <td width="50%" align="center">
      <strong>Clean Baseline Target (<code>clean_app.exe</code> — 0 / 100)</strong><br/>
      <sub>Zero heuristic false positives; CRT pseudo-relocation imports logged cleanly as informational</sub>
      <br/><br/>
      <img src="report_assets/fig_5_1_clean_app.png" alt="exray clean_app.exe LOW RISK view" />
    </td>
  </tr>
</table>

---

## Six-Stage Inspection Pipeline

```mermaid
flowchart LR
    Input["Target PE Bytes<br/>(.exe / .dll / .sys / .bin)"] --> Orch["core/analyzer.py<br/>Orchestrator & CLI"]
    Orch --> PE["1. PE Parser<br/>Headers, ASLR/DEP/CFG,<br/>Sections & Overlay"]
    PE --> Ent["2. Entropy Engine<br/>Shannon H(X) &<br/>Byte Distribution"]
    Orch --> IAT["3. IAT Classifier<br/>Imphash & Two-Tier<br/>Capability Engine"]
    Orch --> Yara["4. YARA-X Scanner<br/>Cached Rules &<br/>First-Hit Offsets"]
    Orch --> Dis["5. Capstone Disasm<br/>x86/x64 Entry Point<br/>& Flow Tagging"]
    Orch --> Str["6. String Extractor<br/>ASCII / UTF-16LE<br/>& IOC Regex"]
    PE & Ent & IAT & Yara --> Score["scoring.py<br/>Watchlist + 0-100 Ledger"]
    Score & Dis & Str --> UI["Streamlit Workbench<br/>(app.py)"]
    Score & Dis & Str --> Exp["JSON & Markdown<br/>Report Exporter"]
```

### Core Capabilities
- **Defensive PE Parsing (`core/pe_parser.py`):** Safely handles malformed/non-PE uploads, zero-import binaries, and unmapped entry points; decodes `ASLR`, `DEP / NX`, `No-SEH`, `CFG`, `High-Entropy VA`, anomalous COFF timestamps, overlays, `RWX` permissions, and non-`.bss` size anomalies.
- **Mathematical Entropy (`core/entropy.py`):** Exact Shannon entropy $H(X) = -\sum_{i=0}^{255} p(x_i)\log_2 p(x_i)$ per section and whole-file (`Normal < 6.0`, `Elevated 6.0–6.999`, `Packed / Encrypted >= 7.0`) visualized via proportional layout strips and Altair charts.
- **Rust-Backed YARA-X (`core/yara_engine.py`):** Compiles and caches `rules/triage.yar` in memory (`Packer_UPX_Markers`, `AntiDebug_API_Strings`, `Process_Injection_APIs`, `Dynamic_API_Resolution`, `Suspicious_Network_Indicators`, `Obfuscation_XOR_Or_Shellcode_Hints`).
- **Capstone Disassembly (`core/disasm.py`):** Translates `AddressOfEntryPoint` RVA to raw file offset and disassembles up to 45 x86/x64 instructions with `CALL`, `BRANCH`, `INT/TRAP`, and `RET` tagging plus multi-token syntax highlighting in the UI.
- **Deterministic Reports (`core/exporter.py`):** One-click `.md` and `.json` analyst report exports from both the UI and standalone CLI.

---

## Verified Sample Benchmarks

Both benign C++ test targets in `samples/` are compiled with MinGW-w64 `g++` (`GCC 15.2.0`) and verified end-to-end:

| Metric | `samples/clean_app.exe` | `samples/protected_mock.exe` |
| --- | --- | --- |
| **File Size & Arch** | `31,232 bytes` (`30.5 KB`) · `x64 (PE32+)` | `55,808 bytes` (`54.5 KB`) · `x64 (PE32+)` |
| **Whole-File Entropy** | `5.761` (`Normal`) | `7.099` (`Packed / Encrypted`) |
| **Max Section Entropy** | `6.426` (`.text`) | `7.783` (`.rdata` — 24 KB payload) |
| **Flagged IAT APIs** | `0` flagged (`45` total; CRT logged info) | `5` flagged across `3` threat categories |
| **YARA-X Rule Hits** | `0 / 6` | `3 / 6` (`AntiDebug`, `Dynamic_API`, `Obfuscation`) |
| **Score & Verdict** | **`0 / 100` (`LOW RISK`)** | **`100 / 100` (`HIGH RISK`)** |

---

## White-Box Risk Scoring Rubric

Every point in `exray` is itemized in the Risk Ledger (`core/scoring.py`) with zero opaque heuristics:

| Layer / Heuristic | Trigger Condition | Points | Notes |
| --- | --- | :---: | --- |
| **Layer 1: Watchlist** | Exact SHA-256 match in `data/known_hashes.txt` | `100` | Instant verdict: `KNOWN MALWARE` |
| **Layer 2: Entropy** | Any section has Shannon entropy `>= 7.0` | `+30` | Packed or encrypted section payload |
| **Layer 2: Permissions** | Any section has simultaneous Write + Execute (`RWX`) | `+20` | Unpacker stub / self-modifying code |
| **Layer 2: Structure** | Non-`.bss` Raw/Virtual size anomaly or overlay `>= 7.0` | `+10` | Unpacker stub or trailing overlay |
| **Layer 2: IAT APIs** | `+15` per distinct flagged threat API category | `+15` ea | Capped at `+45` |
| **Layer 2: YARA-X** | `+10` per matched rule in `rules/triage.yar` | `+10` ea | Capped at `+30` |
| **Layer 2: Mitigations** | Missing both `ASLR` (`0x0040`) and `DEP/NX` (`0x0100`) | `+10` | Legacy unhardened binary |
| **Layer 2: Timestamp** | Zeroed, pre-1995, or future COFF `TimeDateStamp` | `+5` | Timestomping indicator |

**Verdict Bands:** `0–25` `LOW RISK` · `26–55` `MEDIUM RISK` · `56–100` `HIGH RISK` · Watchlist Match `KNOWN MALWARE`

> [!IMPORTANT]
> Static heuristics measure pre-execution structural and capability indicators. Legitimate packed, DRM-protected, or obfuscated commercial software can trigger elevated scores without being malicious.

---

## Quickstart

### 1. Environment Setup
```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 2. Launch the `exray` Workbench UI
```powershell
.\venv\Scripts\streamlit.exe run app.py
```

### 3. Run Standalone CLI Analysis
```powershell
.\venv\Scripts\python.exe -m core.analyzer samples\protected_mock.exe
.\venv\Scripts\python.exe -m core.analyzer samples\protected_mock.exe --json
.\venv\Scripts\python.exe -m core.analyzer samples\protected_mock.exe --md
```

### 4. Run Automated Verification Suite (`7/7` Tests)
```powershell
.\venv\Scripts\python.exe -m unittest discover -s tests -v
```

### 5. Recompile Benign C++ Demo Targets (MinGW-w64 `g++`)
```powershell
g++ -O2 -s -Wall -Wextra samples\clean_app.cpp -o samples\clean_app.exe "-Wl,--dynamicbase" "-Wl,--nxcompat" "-Wl,--insert-timestamp"
g++ -O2 -s -Wall -Wextra samples\protected_mock.cpp -o samples\protected_mock.exe "-Wl,--insert-timestamp"
```

---

## Project Structure

<details>
<summary>Expand full repository layout</summary>

```text
exray/
├── .streamlit/config.toml      # Obsidian dark theme & Inter/JetBrains Mono font config
├── assets/
│   ├── exray_logo.svg          # Custom 32x32 geometric X-ray aperture mark
│   └── style.css               # Apple Pro Obsidian workstation CSS & x64 syntax tokens
├── core/
│   ├── __init__.py
│   ├── analyzer.py             # Main orchestrator & standalone CLI entry point
│   ├── pe_parser.py            # DOS/NT headers, mitigations, overlay & section parser
│   ├── entropy.py              # Shannon entropy math & byte distribution metrics
│   ├── imports.py              # IAT extraction, imphash & two-tier CRT/threat classifier
│   ├── yara_engine.py          # YARA-X compiler/scanner with mtime-keyed cache
│   ├── disasm.py               # Capstone x86/x64 entry-point disassembler
│   ├── strings.py              # ASCII & UTF-16LE string extractor + IOC regexes
│   ├── scoring.py              # Deterministic 0-100 risk ledger & SHA-256 watchlist
│   └── exporter.py             # Structured JSON & Markdown triage report builders
├── data/known_hashes.txt       # Local SHA-256 watchlist (EICAR + synthetic refs)
├── rules/triage.yar            # 6 YARA-X static triage rules
├── samples/                    # Benign C++ source & compiled verification binaries
├── tests/test_analyzer.py      # End-to-end automated unittest suite (7 tests)
├── app.py                      # Multi-tab Streamlit workbench UI
├── generate_report.py          # Academic mini project report (.docx) generator
├── exray_Mini_Project_Report.docx
├── requirements.txt            # Pinned Python dependencies
└── README.md
```

</details>
