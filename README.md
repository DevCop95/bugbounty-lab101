<div align="center">

```
          ██████╗ ███████╗██╗   ██╗ ██╗ ██████╗  ██╗██╗  ██╗
          ██╔══██╗██╔════╝██║   ██║███║██╔═████╗███║╚██╗██╔╝
          ██║  ██║█████╗  ██║   ██║╚██║██║██╔██║╚██║ ╚███╔╝
          ██║  ██║██╔══╝  ╚██╗ ██╔╝ ██║████╔╝██║ ██║ ██╔██╗
          ██████╔╝███████╗ ╚████╔╝  ██║╚██████╔╝ ██║██╔╝ ██╗
          ╚═════╝ ╚══════╝  ╚═══╝   ╚═╝ ╚═════╝  ╚═╝╚═╝  ╚═╝
```

# BUG BOUNTY LAB

### Bug Bounty Workspace for HackerOne Researchers

[![Stars](https://img.shields.io/github/stars/DevCop95/bugbounty-lab101?style=for-the-badge&color=FFD700)](https://github.com/DevCop95/bugbounty-lab101/stargazers)
[![Forks](https://img.shields.io/github/forks/DevCop95/bugbounty-lab101?style=for-the-badge&color=557C94)](https://github.com/DevCop95/bugbounty-lab101/network/members)
[![License](https://img.shields.io/github/license/DevCop95/bugbounty-lab101?style=for-the-badge&color=00CA4E)](LICENSE)
[![HackerOne](https://img.shields.io/badge/HackerOne-Workbench-000000?style=for-the-badge&logo=hackerone&logoColor=white)](https://hackerone.com/)
[![Kali Linux](https://img.shields.io/badge/Kali-Linux-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)](https://www.kali.org/)
[![400+ tools](https://img.shields.io/badge/400%2B-Tools-FF6B35?style=for-the-badge)](#arsenal-stats)
[![Scope rules](https://img.shields.io/badge/Scope-Rules-00CA4E?style=for-the-badge)](#important-rules)

</div>

---

## Table of Contents

- [What Is This?](#what-is-this)
- [Quick Start](#quick-start)
- [T3MP3ST — AI-Powered War Room](#t3mp3st--ai-powered-war-room)
- [Main Commands](#main-commands)
- [Tool Matrix by Phase](#tool-matrix-by-phase)
- [Tools by Category](#tools-by-category-auto-scanner--support-arsenal)
- [Report Example](#report-example-hackerone-format)
- [Workflow](#workflow)
- [Practice Without Touching Real Programs](#practice-without-touching-real-programs)
- [Project Structure](#project-structure)
- [Important Rules](#important-rules)
- [Troubleshooting](#troubleshooting)
- [Learning Resources](#learning-resources)
- [Arsenal Stats](#arsenal-stats)
- [Changelog](#changelog)

---

## What Is This?

A workspace built around the **real bug bounty workflow on HackerOne**: choose a program, document scope, scan within boundaries, chain findings, and report in a format triagers accept fast. The 400+ generic pentesting arsenal and local VM lab are available as support — not the entry point.

```
┌─────────────────────────────────────────────────────────────────────┐
│                                                                     │
│  SCOPE                RECON/VULN              REPORT                │
│  ═════                ══════════              ══════                │
│                                                                     │
│  ┌───────────┐      ┌───────────────────┐    ┌───────────────┐      │
│  │programs/  │────▶  bugbounty-hunter   ───▶  report.md     │      │
│  │*.md       │      │      .sh          │    │ (H1 template) │      │
│  └───────────┘      └────────┬──────────┘    └───────┬───────┘      │
│  scope check                 │                       │              │
│  (blocks if not              ▼                       ▼              │
│   documented)       ┌─────────────┐         ┌──────────────┐        │
│                     │auto-scanner │         │  Hacktivity  │        │
│                     │ (arsenal)   │         │  dedup check │        │
│                     └─────────────┘         └──────────────┘        │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Quick Start

### 1. Permissions
```bash
cd bugbounty-lab101
chmod +x bugbounty/*.sh auto-scanner/*.sh
# If the repository was cloned without submodules:
git submodule update --init --recursive
```

### 2. Document or import program scope
```bash
cd bugbounty
./bugbounty-hunter.sh new program-name
# Edit ../programs/program-name.md with the EXACT scope from the program policy
# OR import directly from HackerOne CSV / bounty-targets JSON / scope TXT:
./bugbounty-hunter.sh scope-import h1-scope.csv program-name
```

### 3. Verify scope and scan
```bash
./bugbounty-hunter.sh scope target.com          # must say "Scope OK" before proceeding
./bugbounty-hunter.sh scope-explain target.com  # inspect matching rule, status, header & rate limit
./bugbounty-hunter.sh scope-audit               # check all programs/*.md for conflicts & stale dates
./bugbounty-hunter.sh full target.com --resume  # recon -> vuln -> brute -> secrets -> api -> report
```

### 4. Report
```bash
./bugbounty-hunter.sh report target.com
# Complete bugbounty/reports/target.com/report-YYYYMMDD.md with the H1 template
```

Before submitting, read [`docs/hackerone-workflow.md`](docs/hackerone-workflow.md) (Hacktivity dedup, report quality, post-submission steps).

---

## T3MP3ST — AI-Powered War Room

This lab integrates [T3MP3ST](https://github.com/DevCop95/T3MP3ST) as its offensive security engine — a multi-agent framework that turns your AI coding agent into a zero-day hunter.

### Setup

```bash
# 1. Clone T3MP3ST into the lab (it's .gitignored, separate repo)
git clone https://github.com/DevCop95/T3MP3ST t3mp3st
cd t3mp3st && npm install && cd ..

# 2. Configure API keys
cp t3mp3st/.env.example t3mp3st/.env
# Edit t3mp3st/.env with your LLM provider key(s)

# 3. Start the server
./start-server.sh
# War Room → http://127.0.0.1:3333/ui/
```

### What T3MP3ST provides

| Feature        | Description                                               |
| -------------- | --------------------------------------------------------- |
| War Room UI    | Web interface for mission planning and execution          |
| Recon Engine   | nmap, DNS, HTTP fingerprinting — 90.1% pass@1 on XBEN     |
| Exploit Loop   | 8-operator kill chain (Recon → Scanner → Exploiter → ...) |
| Payload DB     | 200+ payloads (SQLi, XSS, SSTI, LFI, SSRF, CMDi, XXE)     |
| MCP Server     | `node t3mp3st/dist/mcp-server.js` for agent integration   |
| Evidence Vault | Persistent findings, evidence, and retest tracking        |

### Keyless mode

T3MP3ST works without API keys by connecting your local AI agent (Claude Code, Codex, Hermes). In the War Room UI, open **Settings** and connect your agent — then describe targets in plain English.

---

## Main Commands

<div align="center">

| Command                                    | Description                                                                  | Example                                                             |
| ------------------------------------------ | ---------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| `bugbounty-hunter.sh new <prog>`           | Create scope tracker for a program                                           | `./bugbounty-hunter.sh new acme-corp`                               |
| `bugbounty-hunter.sh scope <target>`       | Verify target is in scope (+ policy summary)                                 | `./bugbounty-hunter.sh scope target.com`                            |
| `bugbounty-hunter.sh scope-explain <t>`    | Explain matching rule, port/path, header, rate limit                         | `./bugbounty-hunter.sh scope-explain https://target.com/api`        |
| `bugbounty-hunter.sh scope-audit`          | Audit `programs/*.md` for errors, staleness, conflicts                       | `./bugbounty-hunter.sh scope-audit`                                 |
| `bugbounty-hunter.sh scope-import <f> <p>` | Import H1 CSV / JSON / TXT into `programs/<p>.md`                            | `./bugbounty-hunter.sh scope-import h1.csv acme`                    |
| `bugbounty-hunter.sh scope-export <fmt>`   | Export active scope (`burp`, `json`, `txt`, `domains`, `wildcards`, `cidrs`) | `./bugbounty-hunter.sh scope-export burp acme burp.json`            |
| `bugbounty-hunter.sh scope-diff <o> <n>`   | Diff Added/Removed rules between two scope files                             | `./bugbounty-hunter.sh scope-diff old.md new.csv`                   |
| `bugbounty-hunter.sh resolve <host>`       | Detect local DNS hijacking / sinkholes                                       | `./bugbounty-hunter.sh resolve target.com`                          |
| `bugbounty-hunter.sh full <target>`        | Full pipeline (`--resume`, `--fresh`, `--rate-limit N`, `--passive-only`)    | `./bugbounty-hunter.sh full target.com --resume`                    |
| `bugbounty-hunter.sh recon <target>`       | Recon (`parse-httpx`, `clean-urls`, baseline diff)                           | `./bugbounty-hunter.sh recon target.com --passive-only`             |
| `bugbounty-hunter.sh report <target>`      | Render H1 template + recon/vuln telemetry table                              | `./bugbounty-hunter.sh report target.com`                           |
| `browser_capture.sh <url>`                 | Headless Chromium traffic/XHR/WS + body redaction                            | `./auto-scanner/integrations/browser_capture.sh https://target.com` |
| `scripts/duplicate_check.py <q>`           | Check past reports + build Hacktivity query                                  | `python3 scripts/duplicate_check.py "idor booking"`                 |
| `pentest.sh <url>`                         | Generic arsenal (400+ tools)                                                 | `pentest.sh https://target.com`                                     |
| `pentest.sh matrix`                        | Full tool matrix                                                             | `pentest.sh matrix`                                                 |
| `pentest.sh search <function>`             | Search for a tool                                                            | `pentest.sh search sql_injection`                                   |
| `pentest.sh express <url>`                 | Express scan                                                                 | `pentest.sh express https://target.com`                             |
| `pentest.sh install`                       | Install missing tools                                                        | `pentest.sh install`                                                |
| `./start-server.sh`                        | Start T3MP3ST War Room (AI-powered)                                          | `./start-server.sh`                                                 |
| `npm run server`                           | Start T3MP3ST from t3mp3st/ dir                                              | `cd t3mp3st && npm run server`                                      |

</div>

All active scanning commands in `bugbounty-hunter.sh` verify scope against active `programs/*.md` files before touching the target (exact hosts, `*.` and label-glob wildcards, CIDRs, `host:port`, and path-scoped URLs), enforce program `Status` (`Paused`/`Retired` block active scans while exclusions remain enforced), batch-filter discovered hosts with `scripts/scope_guard.py --filter-file`, automatically apply resolved program rate limits (`--rate-limit <N>` or `Special Rules` or safe `10 req/s` default), and resolve the program's research/identification header (from `BB_EXTRA_HEADERS`, `BB_RESEARCH_HEADER`, or ONLY the matching `programs/<program>.md` file). Browser traffic captures redact sensitive `Authorization`/`Cookie` headers and credential POST fields by default (`BB_CAPTURE_UNREDACTED=1` to keep raw data locally). Passive Shodan CTL integration is optional and uses the pinned `vendor/shodan_reconsx` submodule when `recons101x` is not installed.

---

## Tool Matrix by Phase

```
╔═════════════════════════════════════════════════════════════════════════╗
║                                                                         ║
║  PHASE 1          PHASE 2          PHASE 3          PHASE 4             ║
║  RECON            SCANNING         ENUMERATION      EXPLOITATION        ║
║                                                                         ║
║  ┌───────────┐   ┌───────────┐   ┌───────────┐   ┌───────────┐          ║
║  │   nmap    │─▶│   nikto   │─▶│  enum4l   │─▶│  sqlmap   │          ║
║  │   amass   │   │ gobuster  │   │  smbclnt  │   │metasploit │          ║
║  │   dig     │   │  whatweb  │   │  ldapsrc  │   │  xsser    │          ║
║  │   whois   │   │   wfuzz   │   │  rpcclnt  │   │  wpscan   │          ║
║  └───────────┘   └───────────┘   └───────────┘   └───────────┘          ║
║        │              │               │               │                 ║
║        ▼              ▼               ▼               ▼                 ║
║  ┌───────────┐   ┌───────────┐   ┌───────────┐   ┌───────────┐          ║
║  │  theHarv  │   │   dirb    │   │ snmpwalk  │   │ msfvenom  │          ║
║  │  recon-ng │   │   ffuf    │   │  nbtscan  │   │ searchsp  │          ║
║  └───────────┘   └───────────┘   └───────────┘   └───────────┘          ║
║                                                                         ║
╠═════════════════════════════════════════════════════════════════════════╣
║                                                                         ║
║  PHASE 5          PHASE 6          PHASE 7          PHASE 8             ║
║  BUSINESS LOGIC   API TESTING      CHAIN ATTACKS    REPORT              ║
║                                                                         ║
║  ┌───────────┐   ┌───────────┐   ┌───────────┐   ┌───────────┐          ║
║  │auth flow  │   │  swagger  │   │CORS+CSRF  │   │    H1     │          ║
║  │race cond  │   │  graphql  │   │SSRF+RCE   │   │  REPORT   │          ║
║  │mass assn  │   │  nuclei   │   │IDOR+priv  │   │   .md     │          ║
║  └───────────┘   └───────────┘   └───────────┘   └───────────┘          ║
║                                                                         ║
╚═════════════════════════════════════════════════════════════════════════╝
```

---

## Tools by Category (auto-scanner/ — support arsenal)

<div align="center">

### Reconnaissance (50+ tools)

```
┌────────────────────────────────────────────────────────────────┐
│  NETWORK SCANNING:                                             │
│  nmap        masscan      zmap         unicornscan             │
│  netdiscover                                                   │
│                                                                │
│  DNS ENUMERATION:                                              │
│  dnsrecon    dig          host         dnsenum                 │
│  dnsmap      sublist3r    subfinder    subbrute                │
│  dnsgen      gotator      fierce       dnspoodle               │
│                                                                │
│  HTTP RECON:                                                   │
│  httpx       httprobe     gau          waybackurls             │
│  katana      gospider     hakrawler    linkfinder              │
│  jsfinder    secretfinder paramspider  arjun                   │
│                                                                │
│  CLOUD RECON:                                                  │
│  s3scanner   cloud_enum   lazys3       bucket_finder           │
│                                                                │
│  SUBDOMAIN TAKEOVER:                                           │
│  subjack     subover      nuclei       canari                  │
└────────────────────────────────────────────────────────────────┘
```

### Web (20+ tools)

```
┌─────────────────────────────────────────────────────────────────┐
│  SCANNERS:        nikto  whatweb  wapiti  arachni  skipfish     │
│  DIRECTORY BRUTE: gobuster  dirb  feroxbuster  dirsearch        │
│  FUZZING:         wfuzz  ffuf  arjun  x8  paramspider           │
│  VULNERABILITIES: sqlmap  xsser  dalfox  commix  xsstrike       │
│  CMS:             wpscan  joomscan  droopescan  cmseek  cariddi │
└─────────────────────────────────────────────────────────────────┘
```

</div>

---

## Report Example (HackerOne format)

```markdown
# Bug Bounty Report

## Platform
HackerOne

## Program
[program name]

## Researcher
[your-handle]

## Target
prime.example.com

## Weakness (H1 taxonomy)
CWE-538: Insertion of Sensitive Information into Externally-Accessible File

## Executive Summary
S3 bucket with listing enabled exposes N files without authentication,
including internal HR documents.

## Steps to Reproduce
1. curl -k https://prime.example.com/file-service/static/
2. ...

## Impact
[Concrete business impact, not generic]
```

Full template at [`bugbounty/templates/report-template.md`](bugbounty/templates/report-template.md).

---

## Workflow

```
                      ┌─────────────────────┐
                      │  Choose H1 Program  │
                      └──────────┬──────────┘
                                 ▼
                      ┌─────────────────────┐
                      │ bugbounty-hunter.sh │
                      │   new <program>     │
                      └──────────┬──────────┘
                                 ▼
                      ┌─────────────────────┐
                      │  Document scope in  │
                      │   programs/*.md     │
                      └──────────┬──────────┘
                                 ▼
                ┌────────────────────────────────┐
                │ bugbounty-hunter.sh full <t>   │
                └────────────────┬───────────────┘
                                 │
              ┌──────────────────┼──────────────────┐
              ▼                  ▼                  ▼
       ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
       │ RECON/VULN   │   │ MANUAL VERIF │   │ CHAIN ATTACK │
       │  (scripts)   │   │  (manual)    │   │  (manual)    │
       └──────┬───────┘   └──────┬───────┘   └──────┬───────┘
              └──────────────────┼──────────────────┘
                                 ▼
                      ┌─────────────────────┐
                      │  Dedup in Hacktivity│
                      └──────────┬──────────┘
                                 ▼
                      ┌─────────────────────┐
                      │  Submit H1 Report   │
                      └─────────────────────┘
```

Full methodology at [`docs/hackerone-workflow.md`](docs/hackerone-workflow.md).

---

## Practice Without Touching Real Programs

`legacy-vm-practice/` is yours: private IPs you spin up, no third-party scope to respect. Use it to learn new techniques before applying them to a real program.

```bash
cd legacy-vm-practice
./scripts/setup_network.sh   # requires sudo
./scripts/download_vms.sh
./scripts/start_lab.sh
./scripts/verify_lab.sh
```

See `legacy-vm-practice/README.md` and `legacy-vm-practice/docs/quickstart.md`.

---

## Project Structure

```
bugbounty-lab/
│
├── README.md                       # This file — overview + usage guide
│
├── programs/                       # Scope tracker: one .md per H1 program (private *.md gitignored)
│   ├── README.md
│   └── _template.md
│
├── scripts/                        # Scope engine, recon parser/normalizer, duplicate & secret gates
│   ├── scope_guard.py              # Scope v2: path/port/glob matching, audit, diff, import/export
│   ├── recon_utils.py              # httpx JSON parser, URL cleaner/bucketing, baseline diff, reports
│   ├── duplicate_check.py          # Pre-submission self-duplicate & Hacktivity helper
│   └── check-sensitive-files.sh    # Prevents committing raw reports/credentials/programs
│
├── bugbounty/                      # Core bug bounty engine
│   ├── bugbounty-hunter.sh         # scope/resolve/new/recon/vuln/brute/secrets/api/report
│   ├── QUICK-REFERENCE.md          # Commands, payloads, bounty by severity
│   ├── templates/report-template.md
│   └── reports/<target>/           # Output per phase + final report (gitignored)
│
├── auto-scanner/                   # Generic arsenal (400+ tools, not H1-specific)
│   ├── pentest.sh                  # Unified command (incl. `pentest.sh bounty ...`)
│   ├── lib/common.sh               # Shared scope, header resolution & logging helpers
│   ├── integrations/               # browser_capture.{sh,js}, shodan_reconsx.sh
│   ├── tools/registry.sh
│   ├── burp-integration/           # Scope-enforced Burp REST API wrapper (BURP_API_KEY env)
│   └── reports/
│
├── docs/
│   ├── hackerone-workflow.md       # H1 methodology: choose program, dedup, quality
│   ├── agent-workflow.md           # Two-agent investigator + verifier workflow
│   ├── ai-llm-security.md          # OWASP LLM Top 10 & AI attack surfaces
│   ├── ai-assisted-code-review.md  # AI-assisted code/JS review
│   ├── known-cve-watchlist.md      # Most reported CVEs in Hacktivity
│   ├── known-cwe-watchlist.md      # Most reported vuln classes in Hacktivity
│   └── recursos/learning-resources.md
│
├── tests/                          # Unit & functional regression test suite
│
└── legacy-vm-practice/             # Classic VM lab (DVWA, Metasploitable...)
```

### Environment Variables & Local Testing

- `BB_PASSIVE_ONLY=1` (or `--passive-only`): skips all active probing (`httpx`, `katana`, `browser_capture`, active JS fetching, active API/GraphQL checks).
- `BB_RATE_LIMIT=<N>` (or `--rate-limit <N>`): overrides resolved program rate limit for `httpx`, `katana`, `nuclei`, `feroxbuster`, and `ffuf` (default `10 req/s`).
- `BB_SCOPE_MAX_AGE_DAYS=<N>`: review age warning threshold in `scope_guard.py` (default `30` days; `0` disables).
- `BB_RESEARCH_HEADER="X-HackerOne-Research: <handle>"`: overrides program header auto-detection across active scanners and `browser_capture.sh`.
- `BB_EXTRA_HEADERS='{"Header":"val"}'`: raw JSON header override for `browser_capture.js`.
- `BB_CAPTURE_UNREDACTED=1`: keeps raw `Authorization`/`Cookie` headers and POST secret fields in `browser_capture_raw.json` (redacted as `[REDACTED]` by default).
- `BURP_HOST`, `BURP_PORT`, `BURP_API_KEY`: configure `auto-scanner/burp-integration/burp_api.py` and `burp.sh` without hardcoding secrets.
- `SECLISTS_DIR`: overrides default `/usr/share/wordlists/seclists` path for Phase 3 fuzzing.

Run the full test and security suite locally:
```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash tests/test-shell-scope.sh
bash tests/test-pipeline-bugs.sh
bash scripts/check-sensitive-files.sh
```

---

## Important Rules

1. **Never scan an asset that is not documented as In Scope in `programs/<program>.md`.** All active scanners block it, and there is no `FORCE` bypass.
2. **Respect each program's exclusions and special rules** (rate limits, excluded vuln types, test accounts).
3. **Check for duplicates in Hacktivity before reporting.**
4. **Do not run destructive actions** against real targets — see the checklist in `bugbounty/templates/report-template.md`.
5. **`legacy-vm-practice/` is yours**: private IPs you spin up, no third-party scope. Use it to learn new techniques.

---

## Troubleshooting

**`bugbounty-hunter.sh` says "No scope file"**
Run `./bugbounty-hunter.sh new <program>` and add the domain to the `## In Scope` section of the generated file in `programs/`.

**Missing tools (subfinder, nuclei, httpx, etc.)**
```bash
./auto-scanner/pentest.sh install
```

**VM lab won't start**
See troubleshooting in `legacy-vm-practice/README.md` (Host-Only Adapter, NAT, firewall).

---

## Learning Resources

<div align="center">

| Resource                                                                 | Focus                                                |
| ------------------------------------------------------------------------ | ---------------------------------------------------- |
| [Hacker101](https://www.hacker101.com/)                                  | CTFs + HackerOne videos, badges for private programs |
| [HackerOne Hacktivity](https://hackerone.com/hacktivity)                 | Public reports — study quality and avoid duplicates  |
| [HackerOne Directory](https://hackerone.com/directory/programs)          | Choose program by scope and response stats           |
| [PortSwigger Web Security Academy](https://portswigger.net/web-security) | Technical fundamentals of web vulnerabilities        |
| [Dependency and model safety][safety]                                    | Package inventories, licenses and AI model checks    |

</div>

[safety]: docs/recursos/learning-resources.md#dependency-and-model-safety

See the [WSL 2 test results and ModelScan fix](docs/recursos/wsl-checks.md) or browse the [full list of learning resources](docs/recursos/learning-resources.md).

---

## Disclaimer

```
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║  WARNING                                                                     ║
║                                                                              ║
║  This lab is designed for AUTHORIZED bug bounty via HackerOne.               ║
║                                                                              ║
║  Only test assets within the program's published scope                       ║
║  bugbounty-hunter.sh blocks targets without documented scope in programs/    ║
║  Unauthorized use of these tools is ILLEGAL                                  ║
║  Respect each program's exclusions and special rules                         ║
║  Always use these tools ETHICALLY and RESPONSIBLY                            ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
```

---

## Arsenal Stats

The **400+ tools** badge counts distinct names in `auto-scanner/tools/registry.sh`. A tool listed in several categories counts once. Names are case-sensitive.

| Registry snapshot at `41e539c`   | Count |
| -------------------------------- | ----: |
| Categories                       |    14 |
| All entries, including repeats   |   639 |
| Distinct category and name pairs |   572 |
| Distinct tool names              |   464 |

---

## Changelog

See [`CHANGELOG.md`](CHANGELOG.md) for the full list of changes.

---

<div align="center">

```
+=============================================================+
|                                                             |
|   Bug Bounty Lab  •  HackerOne  •  400+ Tools               |
|                                                             |
+=============================================================+
```

**Happy hunting.**

</div>
