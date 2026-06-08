# ❄️ Frostbyte
> **Windows Forensic Artifact Investigation & Timeline Correlation Framework**

`Frostbyte` is a modular, high-performance, and entirely self-contained digital forensics and incident response (DFIR) framework written in pure Python. It natively decodes binary Windows artifacts, correlates events chronologically, extracts application execution profiles, detects advanced anti-forensic anomalies, and compiles a responsive, glassmorphic SOC dashboard report complete with interactive physics-based network link graphs.

---

## 🚀 Key Features

*   **Pure Python Parsers:** Zero external binary dependencies, DLLs, or wrappers.
*   **Deep-Dive Forensic Support:** Natively parses Windows Event Logs (`.evtx`), Registry Hives (SYSTEM, Amcache, NTUSER.DAT), Prefetch, LNK Files, and Jump Lists.
*   **Timeline Correlation Engine:** Reconstructs user activity timelines by aligning events from all artifacts chronologically.
*   **Advanced Anomaly Center:** Flags timestomping, suspicious execution paths (Temp/User profiles), system binary masquerading, audit log clearances, and PowerShell obfuscation signatures.
*   **Physics SOC Dashboard:** Generates a premium glassmorphic HTML report featuring filter matrices, process charts, collapsing folder browsers, and an interactive 2D node graph powered by `Vis.js`.

---

## 📂 Forensic Artifacts Decoded

| Artifact | Source File(s) | Forensic Data Extracted |
| :--- | :--- | :--- |
| **Event Logs** | `*.evtx` (Security, PowerShell, etc.) | Interactive logons (4624), process spawns (4688), PowerShell scripts (4104), and audit log clears (1102/104). |
| **Prefetch** | `C:\Windows\Prefetch\*.pf` | Execution count, last 8 run timestamps, file size, volume serial, and loaded directory tables (supporting on-the-fly MAM decompression). |
| **LNK Files** | `C:\Users\<User>\AppData\Roaming\Microsoft\Windows\Recent\*.lnk` | Target execution paths, file sizes, creation/access/modification dates, volume serial numbers, and machine MAC trackers. |
| **Jump Lists** | `AutomaticDestinations` & `CustomDestinations` | Decodes the `DestList` version 3 OLECF streams to recover exact run counts, last modified dates, and carves sequential LNK records. |
| **Shimcache** | `SYSTEM` Hive (`AppCompatCache`) | Executable filepath registry entries and last modification times. |
| **Amcache** | `Amcache.hve` (`InventoryApplicationFile`) | First execution/installation timestamps, executable link dates (compile time), publishers, and SHA-1 hashes. |
| **NTUSER Registry** | `NTUSER.DAT` (UserAssist, RunMRU, TypedPaths, Shellbags) | User execution histories (run count/last run), typed Explorer address bar paths, Run dialog entries, and folder browsing actions. |

---

## 🛠️ Project Architecture

```
p2/
├── frostbyte/                   # Core Module Folder
│   ├── core/
│   │   ├── registry.py          # REGF registry hive structure parser
│   │   ├── prefetch.py          # SCCA Prefetch parser + MAM decompressor
│   │   ├── lnk.py               # MS-SHLLINK binary file parser
│   │   ├── jumplist.py          # OLECF parser & DestList decoder
│   │   ├── evtx.py              # BinXml chunk/record EVTX parser
│   │   ├── shimcache.py         # SYSTEM AppCompatCache decoder
│   │   └── amcache.py           # Amcache application inventory extractor
│   ├── cli.py                   # Command-line interface logic
│   ├── correlator.py            # Timeline correlation and anomaly rules
│   └── reporter.py              # HTML dashboard and network graph compiler
├── tests/                       # Verification Folder
│   ├── mock_root/               # Compiled synthetic Windows filesystem
│   ├── generate_mocks.py        # Compiles mock binary registry/evtx files
│   └── test_frostbyte.py        # Renamed unittest regression suite
├── run.py                       # CLI Entrypoint Wrapper
└── requirements.txt             # Lightweight dependencies list (jinja2)
```

---

## ⚙️ Getting Started

### 📋 Prerequisites
Ensure Python 3.8+ is installed. The only dependency is `Jinja2` for compiling HTML reports.
```bash
pip install -r requirements.txt
```

### 1. Run Tests & Verify Functionality
To run the automated regression suite (9 test cases covering all parsers and correlator logic):
```powershell
$env:PYTHONPATH="."
python -m unittest tests/test_frostbyte.py
```

### 2. Generate Forensic Mocks
Compile a synthetic mock filesystem tree to test parsing capabilities safely:
```powershell
python tests/generate_mocks.py
```

### 3. Run a Scan & Generate the SOC Report
To parse the mock filesystem and build the correlation dashboard:
```powershell
python run.py -d tests/mock_root -o frostbyte_report.html
```

---

## 🔍 CLI Options

`Frostbyte` supports offline folder parsing, targeted file decoding, or direct live system scans:

```bash
usage: run.py [-h] [-d DIR] [--live] [-pf PREFETCH [PREFETCH ...]] [-lnk LNK [LNK ...]]
              [-jl JUMPLIST [JUMPLIST ...]] [-reg REG [REG ...]] [-evtx EVTX [EVTX ...]] [-o OUTPUT]

options:
  -h, --help            show this help message and exit
  -d DIR, --dir DIR     Path to a mounted system root directory or forensic folder
  --live                Perform a quick scan of the live running Windows system (requires Admin)
  -pf PREFETCH [PREFETCH ...]
                        Target Prefetch (.pf) files or directories
  -lnk LNK [LNK ...]    Target LNK (.lnk) files or directories
  -jl JUMPLIST [JUMPLIST ...]
                        Target Jump List (*.automaticDestinations-ms) files or directories
  -reg REG [REG ...]    Target Windows Registry hives (SYSTEM, NTUSER.DAT, Amcache.hve)
  -evtx EVTX [EVTX ...] Target Event Log (.evtx) files or directories
  -o OUTPUT, --output OUTPUT
                        Path to save the generated HTML report (default: frostbyte_report.html)
```

### Advanced Examples:

*   **Live System Scan (Run as Administrator):**
    ```powershell
    python run.py --live -o live_scan_report.html
    ```
*   **Offline Artifact Exports Scan:**
    ```powershell
    python run.py -pf C:\Exports\Prefetch -reg C:\Exports\SYSTEM C:\Exports\NTUSER.DAT -o export_report.html
    ```

---

## 🎨 Interactive Dashboard & Vis.js Network
The generated [frostbyte_report.html](file:///c:/Users/vpraj/OneDrive/Desktop/p2/frostbyte_report.html) contains:
*   **Network Graph Panel:** A 2D physics network illustrating the relationships between profiled processes, paths, execution contexts, user accounts, and anomalous markers. Drag, zoom, and click nodes to highlight indicators of compromise (IOCs).
*   **Timeline Matrix:** Chronological matrix of all forensically parsed actions, filterable by artifact source type, event severity, and search keywords.
*   **Execution Profiles:** Shows evidence score counts, last execution dates, and detailed filesystem records.
