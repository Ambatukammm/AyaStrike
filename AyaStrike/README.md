# AyaStrike — All-In-One Penetration Testing Toolkit

**made by Ruel**

A Python desktop application that puts the standard penetration-testing
lifecycle into a single, modern tabbed GUI — with target-scope enforcement,
tamper-evident audit logging, adjustable rate limiting, and AI-assisted
reporting built in from the ground up. AyaStrike is the full-suite evolution of
the AyaRecon cockpit.

> ⚠️ **Authorised use only.** AyaStrike is built exclusively for authorised
> penetration testers, security professionals, and educational lab
> environments. Only test systems you own or have **explicit, written
> permission** to test. See [Legal & Responsible Use](#legal--responsible-use).

---

## Table of contents

1. [Why AyaStrike](#why-ayastrike)
2. [How it's organised](#how-ayastrike-is-organised)
3. [Safety architecture](#safety-architecture)
4. [Setup guide](#setup-guide)
5. [Quick start](#quick-start)
6. [Module reference](#module-reference)
7. [Tutorials — step by step](#tutorials--step-by-step)
8. [External tool references](#external-tool-references)
9. [The plugin architecture](#the-plugin-architecture)
10. [Project layout](#project-layout)
11. [Legal scope guidelines](#legal-scope-guidelines)
12. [Responsible disclosure policy](#responsible-disclosure-policy)
13. [Disclaimer](#disclaimer)

---

## Why AyaStrike

Pentesters normally juggle a dozen separate tools and copy data between them by
hand. AyaStrike keeps the whole engagement in one cockpit:

- **One workspace per engagement** — scope, findings, host/service inventory,
  and audit trail all live together in a local SQLite database.
- **Everything is scope-gated** — no module can touch a target that is not on
  the engagement's authorised whitelist.
- **Everything is logged** — a tamper-evident, hash-chained audit log records
  every action for a defensible record of what was done.
- **Tool-driven** — the 🧰 Toolkit runs the standard pentest tools you install;
  the built-in CVE lookup and AI reporting need no third-party Python packages.
- **Modular** — drop a new Python file in a phase package (or in your plugins
  folder) and it appears in the GUI automatically.

## How AyaStrike is organised

AyaStrike is built **around the 🧰 Toolkit** — the button-driven cockpit for the
standard pentest tools. The remaining tabs are focused features and the safety
infrastructure that wrap around it:

| Tab | What it's for |
|-----|---------------|
| **🧰 Toolkit** | The main workspace — all the external pentest tools (recon, web, network, passwords, exploitation, wireless, forensics), button-driven. |
| **💻 Terminal** | Real interactive shells for typing commands directly — open as many as you like (each with a 📋 Copy button), plus a clickable command cheat sheet for every tool on the left. |
| **📦 Install** | Auto-installer for the whole toolset — shows what each tool does and whether it's installed (✓/✗), installs one or all missing via your OS package manager. |
| **🛡 Vulnerability & CVE** | Built-in CVE/CWE lookup (offline + NVD) plus SSL/TLS audit, security-header and misconfiguration checks. Detection only. |
| **📊 AI-Assisted Reporting** | Risk scoring, attack-path correlation, remediation guidance, export to PDF / HTML / CSV (optional local AI). |
| **◈ Scope** | The authorised-target whitelist — the safety core. |
| **◈ Findings / ◈ Audit** | The live findings table + risk score, and the tamper-evident audit log. |
| **◈ Settings / 📘 Guide** | Tuning (rate limit, AI) and in-app walkthroughs. |

Every tab has a **? Help** button in its top-right explaining it in depth.

## 🧰 Toolkit — the Kali toolset, button-driven

The **🧰 Toolkit** tab is the heart of AyaStrike: a button-driven front end to the
industry-standard external tools a red teamer expects, grouped into categories (a
nested tab each). Pick a tool, fill its fields, and press an
action — each button prints **what it does** and the **exact command**, then runs
it (no shell) with live streaming output and a **Stop** button. Red buttons are
intrusive and ask for authorisation first; every run is audit-logged.

| Category | Tools |
|----------|-------|
| **Recon** | Nmap, OWASP Amass, Shodan CLI, Maltego |
| **Web Application Testing** | sqlmap, Nikto, ffuf, Nuclei, Burp Suite, OWASP ZAP |
| **Network Analysis** | VLAN / VPN Discovery, tcpdump, Snort, bettercap, OpenVAS / GVM |
| **Passwords & Credentials** | Hashcat, John the Ripper, Hydra, CrackMapExec / NetExec, Mimikatz |
| **Exploitation & Frameworks** | Metasploit, Impacket, BloodHound, SET, Cobalt Strike |
| **Wireless** | Aircrack-ng suite, Kismet |
| **Forensics & Monitoring** | Autopsy, OSSEC |

AyaStrike **does not bundle** these tools — it orchestrates the copy you install.
Each tool shows **✓ installed / ✗ not found** plus a **⬇ Install** button (one-click
install via your OS package manager) and an **ℹ Install help** button with the
exact command for your platform (Kali/Debian/Arch/macOS/Windows). Every tool also
has an **Extra flags** field so you can append any options for full power
(e.g. `-T5 --min-rate 5000`).

**VLAN & VPN scanning** — Network Analysis ▸ **VLAN / VPN Discovery** recognises
your VLAN sub-interfaces and VPN/tunnel adapters (WireGuard, OpenVPN, Tailscale,
AnyConnect, GlobalProtect, …), lists the private subnets you can reach, and
scans a VLAN/VPN subnet with nmap. Any routed VLAN or an up VPN tunnel is scanned
just like a LAN; to ride a trunk onto an unrouted VLAN, "Create VLAN sub-interface
(Linux)" tags on with `ip link … type vlan id N` (gated, root).

**Bundled starter wordlists** live in `data/wordlists/`:
`common-passwords.txt` (the canonical weak/breached passwords — rockyou-style top
entries, keyboard walks, season+year patterns) and `top-usernames.txt`. The
Toolkit's password tools (Hashcat, John, Hydra) default to these; point them at
`rockyou.txt` or [SecLists](https://github.com/danielmiessler/SecLists) for a full
engagement.

> **Metasploit** is the Toolkit's Exploitation entry: launch `msfconsole` (search
> and run modules in its own window) or build payloads with `msfvenom`.

## Safety architecture

AyaStrike treats safety as infrastructure, not decoration. These controls are
enforced in the framework (`aya/core/`) so no individual module can bypass them.

- **Startup legal disclaimer** — the app will not run until you affirm
  authorised use; acceptance is recorded.
- **Target scope whitelist** (`core/scope.py`) — every module calls
  `scope.require(target)` before any network action. Supports IPs, CIDRs,
  hostnames, and `*.wildcard` domains, plus a deny-list that always wins.
  Private/loopback ranges are allowed by default for home labs; public targets
  must be added explicitly.
- **Authorisation gate** (`core/authz.py`) — intrusive capabilities (online
  credential testing, exploit launching, offline brute force) are **off by
  default**. Enabling one requires a red-warning dialog, a written-permission
  confirmation checkbox, **and** typing a confirmation phrase. Grants are
  in-memory only and last for the session.
- **Tamper-evident audit log** (`core/audit.py`) — every action is appended to
  a SHA-256 hash-chained JSONL log. `Tools → Verify Audit Log` re-walks the
  chain and reports any tampering.
- **Gated intrusive actions** — brute force, exploitation and Wi-Fi attacks
  require an explicit in-session authorisation (written-permission confirmation)
  and every run is written to the audit log.
- **Adjustable rate limiting** (`core/ratelimit.py`) — a token-bucket limiter
  and concurrency cap keep scans polite and within agreed bounds; everything is
  cancellable instantly from the UI.
- **Safe subprocess runner** (`core/runner.py`) — external tools are invoked as
  argument lists with **no shell**, removing command-injection surface, and
  degrade gracefully when a tool is not installed.

## Setup guide

### Requirements
- **Python 3.9+** (3.11+ recommended). On Windows, use the installer from
  [python.org](https://www.python.org/downloads/) — it includes Tkinter.
- Works on Windows, Linux, and macOS. (Primary target: Windows desktop.)

### Easiest: one-click (Windows)

Unzip, open the `aya_suite` folder, and **double-click `setup_and_run.bat`**.
It finds Python, installs dependencies, checks your environment, and launches
the app — all in one window that stays open so you can read any message. That's
it.

### Manual install

```bash
# 1. Get the code
cd aya_suite

# 2. (Optional) create a virtual environment
python -m venv .venv
.venv\Scripts\activate          # Windows
# source .venv/bin/activate     # Linux/macOS

# 3. Install optional dependencies (the core runs without them)
pip install -r requirements.txt

# 4. Run (any of these)
python main.py                  # from a terminal
#   double-click  setup_and_run.bat   (Windows, one-click)
#   double-click  run_aya.bat         (Windows, if deps already installed)
#   ./run_aya.sh                      (Linux/macOS)
```

Verify your environment at any time with `python main.py --check`.
On Linux, if Tkinter is missing: `sudo apt install python3-tk`.

### Desktop & Start-Menu shortcut (Windows)
Put a one-click **AyaStrike** shortcut (with the red logo, no console window) on
your Desktop and in the Start Menu:

```bash
python create_shortcut.py              # Desktop + Start Menu
python create_shortcut.py --no-desktop # Start Menu only
python create_shortcut.py --remove     # remove them again
```

Right-click the shortcut and choose **Pin to taskbar** / **Pin to Start**. A red
animated loading screen shows while the app starts.

You can also create it from inside the app: **Tools menu → Create Desktop
Shortcut**. And every tab has a **"? Help"** button in its top-right corner that
opens an in-depth explanation of that tab and how to use its features.

### Optional external tools
The **🧰 Toolkit** tab drives the full external toolset (see the table above);
install any of those tools with its **ℹ Install help** button. The built-in
modules also use a few directly:
- **nmap** — advanced scans, OS detection, SMB/SNMP NSE scripts.
- **Metasploit Framework** — launch `msfconsole` / `msfvenom` from the Toolkit's
  Exploitation tab (or install it there with ⬇ Install).
- **Ollama** — local LLM for the AI reporting layer. Install, then:
  `ollama pull llama3.1`. Set the host/model in **Settings**.

## Quick start

1. Launch `python main.py` and accept the disclaimer.
2. At the **Projects** chooser, **＋ Create** a new project (named for your
   engagement) or open a saved one. Each project saves its own results, findings,
   scope and audit log automatically, so you can test several places and reopen
   any later; select one and press **🗑 Delete** to remove it. The **project
   dropdown** in the window's top-right switches between saved projects instantly
   (the ⋯ button, or Project ▸ Open / Delete Project…, reopens the chooser).
3. Go to the **◈ Scope** tab and add every authorised target (e.g.
   `192.168.56.0/24`, `*.lab.example`). Keep **Enforce scope** on.
4. Open the **🧰 Toolkit** and do your work: pick a category, choose a tool,
   fill its fields, press an action (press **⬇ Install** for any missing tool).
   Use **🛡 Vulnerability & CVE** for CVE lookup and the built-in checks.
5. Watch results build up in **◈ Findings** (with a live risk score).
6. When done, run **📊 AI-Assisted Reporting → Generate Report** for PDF/HTML/CSV.
7. Check **◈ Audit** any time; use **Verify Integrity** to confirm the log is
   intact.

## Troubleshooting — "nothing runs"

If double-clicking does nothing or a window flashes and vanishes:

1. **Run the diagnostic.** Open a terminal in the `aya_suite` folder and run:
   ```bash
   python main.py --check
   ```
   It reports your Python version, whether Tkinter is available, which optional
   packages are installed, and whether all modules load. Fix anything marked
   `MISSING` / `FAILED`.
2. **Use the launcher.** On Windows, double-click **`run_aya.bat`** (not
   `main.py`) — it finds Python, runs the app, and **keeps the window open** so
   you can read any error. On Linux/macOS use **`./run_aya.sh`**.
3. **Check Python is installed and on PATH.** `python --version` should print
   3.9+. On Windows, reinstall from [python.org](https://www.python.org/downloads/)
   and tick *"Add python.exe to PATH"* (the Microsoft Store build can lack
   Tkinter).
4. **Tkinter missing?** Windows/macOS: reinstall Python from python.org.
   Linux: `sudo apt install python3-tk`.
5. **Still failing?** A startup crash is written to **`ayastrike_error.log`**
   (in the app folder, or your home directory) and shown in a dialog. That log
   has the exact cause.

You do **not** need to `cd` into any particular folder — the app adds its own
location to the import path, so it runs from anywhere.

## Module reference

Recon, scanning, service, credential and exploitation work is done with the real
tools in the **🧰 Toolkit** (see the Toolkit table above). The only built-in
module tabs are the two below — features, not external-tool duplicates.

### 🛡 Vulnerability & CVE  *(detection only, no exploitation)*
- **CVE / CWE Matching** (`vuln.cve_match`) — maps a product/version (or the
  project inventory) to a bundled offline signature set, optionally cross-checking
  the live NVD database.
- **Web Security Headers / Config** (`vuln.web_scan`) — missing headers,
  insecure cookies, version disclosure, directory listing.
- **SSL/TLS Audit** (`vuln.ssl_audit`) — certificate validity/expiry,
  hostname mismatch, deprecated protocol acceptance.
- **Misconfiguration Review** (`vuln.misconfig`) — flags risky exposed services
  (databases, Redis/Mongo/ES with no auth, Telnet, etc.).

### 📊 AI-Assisted Reporting
- **Generate Report** (`report.generate`) — risk score (0–100 with rating),
  correlated attack paths, AI (local Ollama) executive summary + consolidated
  remediation, exported to HTML, CSV, and PDF. Falls back to deterministic
  templated text when Ollama is unavailable.

## Tutorials — step by step

The same walkthroughs are built into the app (the **📘 Guide** tab and the
**Settings** tab). made by Ruel.

### Before anything: set your scope
The **◈ Scope** tab is the safety core. Add every authorised target to *Allow*:
single IPs (`203.0.113.10`), CIDRs (`192.168.56.0/24`), hostnames
(`host.lab.example`), or wildcard domains (`*.lab.example`). Private/loopback
ranges are allowed by default; public targets must be added explicitly. The
*Deny* list always wins. No module can touch anything out of scope — a
`scope violation` means the target isn't authorised. Click **Save Scope**.

### Typical engagement flow
1. **Project → New Project** (its own DB + audit log).
2. **◈ Scope** — add authorised targets.
3. **🧰 Toolkit** — do the work: pick a category, choose a tool, fill its fields,
   press an action. Output streams live; **■ Stop** cancels. Press **⬇ Install**
   to add a missing tool.
4. **🛡 Vulnerability & CVE** — look up CVEs and run the SSL / headers / misconfig
   checks (fill the form, **▶ Run**).
5. **◈ Findings** — watch the live risk score.
6. **📊 AI-Assisted Reporting → Generate Report** — PDF/HTML/CSV.
7. **◈ Audit** — every tool run and install logged; **Verify Integrity** any time.

### Exploitation (in the 🧰 Toolkit)
Exploitation lives in **🧰 Toolkit → Exploitation & Frameworks** — one place for
Metasploit, Impacket, BloodHound, SET and Cobalt Strike — so there's no separate
exploitation phase tab to duplicate it. AyaStrike ships **no exploits**; it runs
your own install (press **⬇ Install** on a tool to add it).

- **Metasploit** — *Launch msfconsole* opens the full console in its own window
  to search and run exploit / auxiliary / post modules; *Generate payload
  (msfvenom)* builds a reverse-shell payload.
- **Impacket** — `secretsdump`, `psexec`, Kerberoast / AS-REP roasting, `smbclient`.
- **BloodHound** — collect and graph Active Directory attack paths.
- **SET** — the Social-Engineer Toolkit.

Red (gated) buttons open the authorisation dialog on first use — tick the
written-permission checkbox and **Authorise** (in-memory only, audit-logged,
revocable via **Tools → Revoke All Authorisations**). Only run these against
systems you are explicitly, contractually authorised to exploit.

> Only run this against systems you are explicitly, contractually authorised to
> exploit.

### Reporting
**Reporting → Generate Report** produces risk score, correlated attack paths, an
executive summary and consolidated remediation as HTML/CSV/PDF in the project's
`reports/` folder. The narrative is written by a **local Ollama** model
(`ollama pull llama3.1`, set host/model in Settings) so nothing leaves your
machine; without Ollama it falls back to templated text.

## External tool references
- **nmap** — <https://nmap.org/book/man.html>
- **Metasploit** — <https://docs.metasploit.com/>
- **NVD CVE API** — <https://nvd.nist.gov/developers/vulnerabilities>
- **Ollama** — <https://github.com/ollama/ollama>

## The plugin architecture

A module is one class:

```python
from aya.core.plugins import register
from aya.modules.base import BaseModule, Finding, ModuleInput, Phase, Severity

@register
class MyModule(BaseModule):
    id = "vuln.my_thing"           # unique
    name = "My Thing"
    phase = Phase.VULN_ASSESS      # VULN_ASSESS or REPORTING
    description = "What it does."
    inputs = [ModuleInput("target", "Target")]
    # requires_authz = "exploit"   # set to gate it
    # disabled_by_default = True

    def run(self, ctx, params):
        ctx.scope.require(params["target"])   # enforce scope before probing
        ctx.gate()                            # honour the rate limit
        yield Finding(title="…", target=params["target"], severity=Severity.INFO)
```

Drop it in the matching `aya/modules/<phase>/` package, or into
`~/.ayastrike/plugins/` for a user plugin. It appears in the GUI automatically.
The framework enforces scope, authorisation, rate limiting, audit logging, and
cancellation around every `run()`.

## Project layout

```
aya_suite/
├─ main.py                 # entry point (disclaimer → GUI)
├─ requirements.txt
├─ README.md / LICENSE
├─ data/
│  ├─ cve_signatures.json  # bundled offline CVE signatures
│  └─ wordlists/
└─ aya/
   ├─ core/                # config, workspace, scope, audit, ratelimit,
   │                       # authz, runner, plugins, net, ai
   ├─ modules/             # one package per phase (the capabilities)
   └─ gui/                 # Tkinter GUI (theme, disclaimer, authz dialog,
                           # widgets, app)
```

Per-user data lives in `~/.ayastrike/` (override with the `AYASTRIKE_HOME` env var):
`settings.json`, `projects/<name>/` (each with `workspace.db`, `scope.json`,
`audit.jsonl`, `reports/`), `wordlists/`, and `plugins/`.

## Legal scope guidelines

- **Get it in writing.** Before any active phase, have a signed authorisation /
  rules-of-engagement document naming the exact in-scope targets, the permitted
  techniques, the testing window, and emergency contacts.
- **Define scope precisely** in the ◈ Scope tab and keep **Enforce scope** on.
  Add only what you are authorised to touch. Use the deny-list for carve-outs
  (shared infrastructure, third-party services, production you must avoid).
- **Mind third parties.** Cloud-hosted assets, SaaS, and shared hosting often
  require the provider's permission too.
- **Throttle.** Set a rate limit appropriate to the target's fragility to avoid
  outages or account lockouts.
- **Keep the audit log.** It is your evidence that you stayed in scope.
- **Stop if you find something you weren't authorised to access** and follow
  your rules of engagement.

Unauthorised access to computer systems is a crime in most jurisdictions
(e.g. the US *Computer Fraud and Abuse Act*, the UK *Computer Misuse Act 1990*,
Australia's *Criminal Code Act 1995* Part 10.7). Authorisation is what separates
legal security testing from a criminal offence.

## Responsible disclosure policy

If you discover a vulnerability during an authorised engagement:

1. **Report privately first** to the system owner (and, for third-party
   software, the vendor) with enough detail to reproduce and fix it.
2. **Do not exploit beyond proof of concept**, exfiltrate data, or disrupt
   service beyond what is necessary to demonstrate the issue — and only within
   your authorised scope.
3. **Give reasonable time to remediate** (commonly 90 days) before any public
   disclosure, and coordinate timing with the owner.
4. **Request a CVE** through the vendor or a CNA where appropriate.
5. **Keep records** (your audit log and report) and share them with the owner.

Follow any program-specific policy (bug bounty / VDP) and your engagement's
rules of engagement where they are stricter than the above.

## Disclaimer

AyaStrike is provided for **authorised security testing, research, and
education only**. You are solely responsible for ensuring your use is lawful and
authorised. The author (**Ruel**) accepts no liability for misuse or for any
damage arising from use of this software. If you do not have explicit permission
to test a target, **do not**.
