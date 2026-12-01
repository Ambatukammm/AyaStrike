"""In-app tutorial content for AyaStrike.

A single source of truth for the how-to text, surfaced in the GUI (Guide tab
and the Settings tab) and mirrored in the README. Each entry is
(section title, body). Plain text so it renders cleanly in a Tk Text widget.

made by Ruel.
"""

from __future__ import annotations

TUTORIALS: list[tuple[str, str]] = [
    ("Getting started", """\
AyaStrike is built around the 🧰 Toolkit — a button-driven cockpit for the
standard pentest tools (the Kali toolset). The other tabs are focused features
that wrap around it: CVE/vulnerability lookup, AI reporting, and the safety
infrastructure (scope, findings, audit). A typical flow:

  1. Projects  →  at startup, CREATE a new project or OPEN a saved one. Each
                   project stores its own results, findings, scope and audit log.
  2. ◈ Scope   →  add EVERY authorised target. Keep "Enforce scope" ticked.
  3. 🧰 Toolkit →  do the work: recon, scanning, web testing, cracking,
                   exploitation and wireless — each tool is button-driven and
                   streams its output live. Press ⬇ Install to add a missing one.
  4. 🛡 Vulnerability & CVE →  look up CVEs for a product/version and run the
                   built-in SSL / headers / misconfig checks.
  5. 📊 Reporting →  turn findings into a PDF/HTML/CSV report (optional local AI).
  6. ◈ Audit    →  every tool run and install is logged; Verify Integrity anytime.

Every tab has a "? Help" button in its top-right with in-depth guidance."""),

    ("The Toolkit tab (Kali tools, button-driven)", """\
The 🧰 Toolkit tab is a button-driven front end to the industry-standard
pentest tools — the Kali toolset — grouped into categories:

  • Recon                  nmap, Amass, Shodan, Maltego
  • Web Application Testing sqlmap, Nikto, ffuf, Nuclei, Burp Suite, OWASP ZAP
  • Network Analysis        tcpdump, Snort, bettercap, OpenVAS/GVM
  • Passwords & Credentials Hashcat, John the Ripper, Hydra, CrackMapExec, Mimikatz
  • Exploitation & Frameworks  Metasploit, Impacket, BloodHound, SET, Cobalt Strike
  • Wireless                Aircrack-ng suite, Kismet
  • Forensics & Monitoring  Autopsy, OSSEC

Pick a category tab, choose a tool on the left, fill the fields it needs, and
press an action button. Each button prints WHAT IT DOES and the EXACT command,
then runs it (no shell) with live output; press ■ Stop to cancel. Red buttons
are intrusive (brute force / exploit / Wi-Fi attack) and ask for authorisation
first; every run is audit-logged.

AyaStrike does not bundle these tools — it drives the copy you install. Each
tool shows ✓ installed / ✗ not found and an "ℹ Install help" button with the
exact install command for your platform. Password tools default to the bundled
wordlists in data/wordlists (common-passwords.txt, top-usernames.txt); point
them at rockyou.txt or SecLists for a real engagement."""),

    ("Installing the tools (📦 Install tab)", """\
AyaStrike drives your OWN copies of the tools — the 📦 Install tab installs them
for you:

  • Every tool is listed with what it does and a status: ✓ Installed (with its
    path) or ✗ Not installed.
  • Press ⬇ Install on a tool to install it via your OS package manager
    (apt / pacman / brew / winget / pip). It opens a terminal so you can enter
    your password and watch it install.
  • ⬇ Install all missing installs everything absent in one go (tools with no
    auto-installer, like Mimikatz or Cobalt Strike, are listed and skipped).
  • Press ↻ Refresh status to update the ✓/✗ marks afterwards.

You can also install a tool from its own panel in the 🧰 Toolkit (the ⬇ Install
button there). Every install is audit-logged."""),

    ("The Terminal tab", """\
Prefer typing commands? The 💻 Terminal tab gives you real interactive shells.

  • Type any command and press Enter — it runs in a live shell (cmd.exe on
    Windows, your $SHELL on Linux/macOS). Every CLI tool works; ↑/↓ recall
    history.
  • Open as many terminals as you like with ➕ New terminal — each is its own
    shell process in its own sub-tab. ✕ Close closes one, ⟳ Reset restarts a
    stuck shell, Clear wipes the view, 📋 Copy copies the output (or your
    selection) to the clipboard.
  • CHEAT SHEET (left): every tool, with its commands. Click a tool to open its
    command list — several can be open at once, and you can close them again or
    press 'Collapse all'. Click a command to drop it into the active terminal,
    then fill the {placeholders} and run it.

Terminals open in the current project's folder. For full-screen interactive apps
(the msfconsole UI, vim) use the 🧰 Toolkit, which launches them in their own
window."""),

    ("Projects — save your work per target", """\
When AyaStrike starts it asks you to CREATE a new project or OPEN a saved one.
Use one project per engagement / target:

  • Type a name (e.g. "ClientA-external") and press ＋ Create, or double-click a
    saved project to reopen it.
  • Everything you do in that project is SAVED automatically: the findings table
    and risk score, your scope (allow/deny), and the tamper-evident audit log. So
    if you're testing several places, keep a project per place and switch between
    them any time via Project ▸ Open / Delete Project….
  • Switch fast: the project dropdown in the top-right of the window jumps
    straight to any saved project; the ⋯ button next to it opens this chooser.
  • To remove one, select it in the chooser and press 🗑 Delete (it asks to
    confirm, then permanently deletes that project and all its data).
  • Projects live under ~/.ayastrike/projects/<name>/ (override the location with
    the AYASTRIKE_HOME environment variable).

Tool output in the 🧰 Toolkit streams to the console live; the lasting record of
each run (what command, when) is written to that project's audit log."""),

    ("Scanning VLANs & VPNs", """\
Open 🧰 Toolkit ▸ Network Analysis ▸ "VLAN / VPN Discovery":

  • "Detect VLAN / VPN segmentation" lists every local interface and labels it
    [VLAN], [VPN] or [ETH], shows VLAN IDs, and recognises VPN/tunnel adapters
    (WireGuard, OpenVPN, Tailscale, AnyConnect, GlobalProtect, …). It then lists
    the private subnets you can reach.
  • "List reachable subnets" prints just those subnets — copy one into the Subnet
    field (or add it to ◈ Scope).
  • "Ping sweep a subnet" / "Scan a subnet (service)" run nmap across the whole
    VLAN/VPN subnet. A routed VLAN or an up VPN tunnel is scanned exactly like a
    LAN once you can reach it.
  • "Create VLAN sub-interface (Linux)" (gated, root) tags onto a VLAN carried on
    a trunk port when it isn't routed to you (ip link add … type vlan id N).

VPNs: connect with your VPN client first; once the tunnel is up it's detected
automatically and its subnets become scannable."""),

    ("Setting your scope (do this first)", """\
The Scope tab is the safety core of AyaStrike. Add targets to the Allow list:

  • Single IP          203.0.113.10
  • CIDR network       192.168.56.0/24
  • Hostname           host.lab.example
  • Wildcard domain    *.lab.example   (matches any sub-domain)

Private/loopback ranges (10.x, 192.168.x, 127.x) are allowed by default for
home labs. Public targets must be added explicitly. The Deny list always wins —
use it to carve out hosts you must not touch. Click Save Scope when done.

If a module reports a "scope violation", the target is not authorised — add it
to scope (only if you are actually permitted to test it)."""),

    ("Vulnerability & CVE lookup", """\
The 🛡 Vulnerability & CVE tab is DETECTION ONLY — no exploitation. It's a built-in
feature (not an external tool), so it lives outside the Toolkit:
  • CVE / CWE Matching — map a product/version to known CVEs using the bundled
    offline signature set and, if you tick it, the live NVD database.
  • Web Security Headers / Config — missing headers, insecure cookies, CORS.
  • SSL/TLS Audit — cert validity/expiry and deprecated protocol support.
  • Misconfiguration Review — risky exposed services (databases, Redis, Telnet…).

Pick a module, enter a host/URL (or leave blank to use the project inventory),
press ▶ Run. Findings get a severity and feed the risk score and the report.
Do your active scanning (Nmap, Nuclei, Nikto, OpenVAS) from the 🧰 Toolkit."""),

    ("Exploitation (in the Toolkit)", """\
Exploitation lives in the 🧰 Toolkit → Exploitation & Frameworks tab — one place
for Metasploit, Impacket, BloodHound, SET and Cobalt Strike — so there's no
separate exploitation phase tab to duplicate it.

  • Metasploit — "Launch msfconsole" opens the full console in its own window to
    search and run exploit/auxiliary/post modules; "Generate payload (msfvenom)"
    builds a reverse-shell payload.
  • Impacket — secretsdump, psexec, Kerberoast/AS-REP roasting, smbclient.
  • BloodHound — collect and graph Active Directory attack paths.
  • SET — social-engineering toolkit.

Red buttons are gated: the first use pops the Authorisation dialog (tick "I have
WRITTEN authorisation…" and Authorise — in-memory only, audit-logged, revocable
via Tools ▸ Revoke All Authorisations). If a tool isn't installed, press
⬇ Install or ℹ Install help. Only run these against systems you are explicitly,
contractually authorised to exploit."""),

    ("AI-Assisted Reporting", """\
Reporting ▸ "Generate Report" turns your findings into a professional report:
risk score (0-100 + rating), correlated attack paths, an executive summary and
consolidated remediation, exported to HTML, CSV and PDF (in the project's
reports/ folder).

The narrative is written by a LOCAL Ollama model so nothing leaves your machine
— set the Ollama host/model in Settings and run `ollama pull llama3.1` first.
If Ollama isn't running, the report falls back to clear templated text, so it
always produces a complete document."""),

    ("Audit log & responsible use", """\
Every action — scope changes, tool runs and installs, authorisations, and any
scope violation — is appended to a tamper-evident, hash-chained audit log.
Tools ▸ Verify Audit Log (or the Audit tab ▸ Verify Integrity) re-walks the
chain and flags any tampering.

AyaStrike is for AUTHORISED testing only. Get written permission, stay in
scope, throttle your scans, and follow a responsible disclosure process for
anything you find. made by Ruel."""),
]


def as_plain_text() -> str:
    """Whole tutorial as one plain-text blob (used by the Guide/Settings view)."""
    out = []
    for i, (title, body) in enumerate(TUTORIALS, 1):
        out.append(f"{i}. {title}\n{'-' * (len(title) + 3)}\n{body}\n")
    return "\n".join(out)
