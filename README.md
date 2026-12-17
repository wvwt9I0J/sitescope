# SiteScope — Modular Web Scraper & Passive Security Posture Panel

**SiteScope** is a modular desktop and CLI tool built for **web scraping**, **passive security posture auditing**, **bounded TCP port visibility on authorized targets**, **masked local source-code secret scanning**, and **hardware-aware resource protection (`ResourceGuard`)**.

> [!IMPORTANT]
> **Ethical & Authorized Use Notice:** This tool is designed strictly for defensive visibility and security posture checks on systems you own, local test environments, or targets for which you have explicit written authorization.

---

## Purpose

SiteScope was built to combine fast website content/metadata extraction with essential defensive security checks (DNS records, SSL/TLS certificates, HTTP security headers, `security.txt`, bounded open-port visibility, and local secret leak scanning) in a single lightweight application.

Its core design goal is **high execution speed with minimal hardware strain**: the core engine is compiled in zero-dependency Go, while real-time CPU and RAM telemetry automatically throttles workload intensity to prevent overheating or overloading the host machine.

---

## Contents & Architecture

```text
.
├── baslat.bat                     # Builds the Go engine if missing and launches the desktop UI
├── config.json                    # Rate limits, hardware thresholds, output paths, and module settings
├── .env.example                   # Environment variable & API/proxy template (.env is excluded from Git)
├── .gitignore                     # Excludes secrets, local scan reports, binaries, and caches
├── engine/                        # Zero-dependency Go core engine
│   ├── go.mod                     # Go 1.25 module definition
│   ├── cmd/sitescope/main.go      # CLI entrypoint and modular execution pipeline
│   └── internal/
│       ├── scraper/               # robots.txt-compliant web scraper & HTML parser
│       ├── audit/                 # Passive DNS (SPF/DMARC), SSL/TLS, HTTP headers & security.txt auditor
│       ├── portcheck/             # Bounded Nmap TCP (-sT) port visibility for a single authorized host
│       ├── secretscan/            # Local source-code secret scanner with masked findings
│       ├── sysmon/                # Native Windows API CPU/RAM/temperature monitor & ResourceGuard
│       ├── reporter/              # Concurrent JSON and human-readable text report writer
│       ├── config/                # Configuration loader and safe default bounds
│       ├── events/                # Live NDJSON event stream emitter
│       ├── model/                 # Shared report data models and Module interface
│       └── engine_test.go         # Core module unit tests
├── ui/
│   └── app.py                     # Python/Tkinter desktop dashboard
└── plugins/
    └── example_csv_export.py      # Example post-processing Python plugin (CSV export)
```

### Key Features

1. **Polite Web Scraping (`scraper`):** Respects `robots.txt`, request delays, and concurrency caps while extracting page titles, meta tags, links, and summaries. Supports optional HTTP proxy routing.
2. **Passive Security Auditing (`audit`):**
   - **DNS:** Checks SPF and DMARC record presence and configuration.
   - **SSL/TLS:** Inspects certificate validity, expiration dates, and chain details.
   - **HTTP Security Headers:** Scores headers such as HSTS, CSP, `X-Frame-Options`, and `X-Content-Type-Options`.
   - **`security.txt`:** Verifies `/.well-known/security.txt` availability.
3. **Authorized Port Visibility (`portcheck`):** Uses standard TCP connect (`-sT`) Nmap checks on a single authorized hostname or IP (strictly capped at 50 ports, with no evasion or exploitation flags) and generates service/risk classifications alongside defensive recommendations.
4. **Masked Local Secret Scanning (`secretscan`):** Scans a specified local source directory for accidentally committed API key or credential patterns and reports findings with **masked values**.
5. **Hardware Protection (`sysmon` & `ResourceGuard`):** Monitors host CPU and RAM via native Windows APIs (`GetSystemTimes`, `GlobalMemoryStatusEx`) and pauses/throttles execution whenever configured thresholds are exceeded.
6. **Dual-Format Reporting & Plugins:** Writes structured JSON and readable text reports locally (excluded from Git via `.gitignore`) and supports Python post-processing plugins (e.g., CSV export).

---

## Technology Stack

| Layer | Technology | Role |
| :--- | :--- | :--- |
| **Core Engine** | **Go (1.25)** | Zero-dependency, compiled, high-speed, low-memory scanning & auditing pipeline |
| **Desktop UI & Plugins** | **Python 3 + Tkinter** | Lightweight desktop control panel, live log stream, telemetry bar, and plugin runner |
| **Port Visibility** | **Nmap (`-sT`)** | Standard TCP port state & service detection for authorized targets (optional) |
| **System Telemetry** | **Native Windows API** | Low-overhead CPU/RAM/temperature monitoring (`sysmon_windows.go`) |
| **Data & Reporting** | **JSON / NDJSON / TXT / CSV** | Live event streaming, structured audit reports, and plugin exports |

---

## Setup & Usage

### Prerequisites

- **Go** `1.21+` (`1.25+` recommended to build the engine from source)
- **Python** `3.9+` (including `tkinter`)
- **Nmap** *(Optional — only required when enabling the `portcheck` module)*

### 1. Environment Variables & Privacy

Never hardcode API keys, proxy credentials, or personal settings in source files:

```powershell
Copy-Item .env.example .env
```

`.env` and the local `belgeler/` report directory are ignored via `.gitignore` so personal configurations, keys, and local scan outputs are never published to GitHub.

### 2. Launch the Desktop Panel (Recommended)

On Windows, run `baslat.bat` (automatically compiles `bin\sitescope-engine.exe` if needed and opens the Tkinter dashboard):

```bat
baslat.bat
```

Or launch the UI directly with Python:

```powershell
python ui\app.py
```

### 3. Command-Line Usage (CLI)

```powershell
# Basic web scraping and passive security audit
.\bin\sitescope-engine.exe -url "https://example.com" -max-pages 5

# Include standard TCP (-sT) port visibility on an authorized target
.\bin\sitescope-engine.exe -url "http://127.0.0.1:8080" -portcheck=true -ports "80,443,8080"

# Run masked secret scanning on a local project directory only
.\bin\sitescope-engine.exe -scrape=false -audit=false -secretscan=true -local "C:\Path\To\Project"
```

### 4. Manual Build & Tests

```powershell
cd engine
go test ./...
go build -o ..\bin\sitescope-engine.exe .\cmd\sitescope
```

---

## Extensibility

### Adding a Go Module
1. Implement the `Module` interface (`Name()`, `Description()`, `Run(...)`) defined in `engine/internal/model/report.go`.
2. Register your module in `engine/cmd/sitescope/main.go` and rebuild the binary.

### Adding a Python Plugin
Drop a `.py` file into `plugins/` implementing `process_report(report: dict, json_path: str) -> str`. The **Modüler Eklentiler (Plugins)** tab in the UI discovers it automatically:

```python
def process_report(report: dict, json_path: str) -> str:
    # report: full JSON report dictionary produced by the Go engine
    # json_path: path to the saved .json report file
    return "Summary text displayed in the dashboard"
```

---

## Vision & Roadmap

This repository is an early-stage open-source foundation. Planned areas of future development include:

- **Deeper Defensive Security Auditing:** Expanded passive/authorized misconfiguration checks, WAF/rate-limit behavior visibility, and standardized vulnerability reporting.
- **Flexible Network, Proxy & VPN Layer:** Seamless integration of mobile proxies, SOCKS5 routing, and open-source VPN/tunnel configurations directly from the dashboard.
- **Ultra-Lightweight Performance Optimization:** System-level optimizations (Go / C++ where appropriate) to maximize throughput while keeping CPU, GPU, memory, and thermal load minimal.
- **Lightweight AI / Mini-Agent Analysis:** Integrating compact local AI models or mini-agents to summarize, triage, and prioritize JSON scan findings automatically.
- **Richer Plugin Ecosystem:** Community-contributed exporters (HTML, Markdown, PDF), historical scan diffing, and custom post-processors.

---

## Contributing & Call for Cybersecurity Developers

Anyone is welcome to fork, customize, test, and contribute to this project.

In particular, **I am actively looking for help and guidance from experienced, skilled cybersecurity developers and security engineers** to collaborate on:
- Security architecture and code quality reviews,
- Accurate, standards-compliant defensive audit modules,
- Network-layer hardening and safe assessment methodologies,
- Performance optimizations, test coverage, and post-processing plugins.

Issues, Pull Requests, and architectural feedback are all warmly welcome.
