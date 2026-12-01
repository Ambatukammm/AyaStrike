"""Main application window for AyaStrike."""

from __future__ import annotations

import subprocess
import sys
import tkinter as tk
from pathlib import Path
from tkinter import ttk, messagebox, simpledialog

from aya import __app_name__, __version__
from aya.core import plugins
from aya.core.config import get_config
from aya.core.workspace import Workspace, list_projects, delete_project
from aya.gui.theme import apply_theme, palette, SEVERITY_COLORS, draw_ayastrike_mark
from aya.gui.widgets import ModulePanel
from aya.gui.toolkit_panel import build_toolkit
from aya.gui.terminal_tab import TerminalTab
from aya.gui.installer_tab import InstallerTab
from aya.modules.base import Phase


# In-depth, per-tab help shown by the top-right "?" button on every tab.
# Each value is (dialog title, body). ALL-CAPS lines render as red headings.
TAB_HELP: dict[str, tuple[str, str]] = {
    "Vulnerability & CVE": ("Vulnerability & CVE",
        "WHAT THIS TAB IS\n"
        "Built-in vulnerability detection and CVE lookup — detection only, no "
        "exploitation. These are features (not external-tool duplicates), so they "
        "live here rather than in the 🧰 Toolkit.\n\n"
        "WHAT'S HERE\n"
        "• CVE / CWE Matching — map a product/version (or your project's discovered "
        "services) to known CVEs, using the bundled offline signature set and, if you "
        "tick it, the live NVD database.\n"
        "• Web Security Headers / Config — missing headers, cookie flags, CORS.\n"
        "• SSL/TLS Audit — protocols, ciphers and certificate problems.\n"
        "• Misconfiguration Review — common insecure defaults.\n\n"
        "HOW TO USE\n"
        "Pick a module on the left, enter the host/URL (or leave blank to use the "
        "project inventory), press ▶ Run. Findings get a severity and feed the risk "
        "score and the report.\n\n"
        "TIP\nRun your scanning tools from the 🧰 Toolkit (Nmap, Nuclei, Nikto, "
        "OpenVAS); use this tab for CVE/vuln analysis and the Reporting tab to write "
        "it up."),

    "AI-Assisted Reporting": ("AI-Assisted Reporting",
        "WHAT THIS TAB IS\n"
        "Turns your findings into a professional report.\n\n"
        "WHAT'S HERE\n"
        "• Risk scoring and rating across all findings.\n"
        "• Attack-path correlation and remediation guidance.\n"
        "• Optional AI (local Ollama) executive summary + remediation narrative.\n"
        "• Export to PDF, HTML and CSV.\n\n"
        "HOW TO USE\n"
        "Run after you've gathered findings (from the Vulnerability & CVE tab, or "
        "add them from your Toolkit work). Optional: set an Ollama host/model in "
        "Settings for AI-written narrative; without it you still get full structured "
        "reports.\n\n"
        "TIP\nCheck the ◈ Findings tab and risk score before exporting."),

    "toolkit": ("The Toolkit (Kali tools, button-driven)",
        "WHAT THIS TAB IS\n"
        "The heart of AyaStrike: a button-driven front end to the industry-standard "
        "external pentest tools — the Kali toolset — grouped into category sub-tabs. "
        "This is where you do your recon, scanning, web testing, cracking, "
        "exploitation and wireless work. AyaStrike does not bundle the tools; it runs "
        "the copy you install (press ⬇ Install on any tool to add it).\n\n"
        "THE CATEGORIES\n"
        "• Recon · Web Application Testing · Network Analysis · Passwords & "
        "Credentials · Exploitation & Frameworks · Wireless · Forensics & Monitoring.\n"
        "Each category sub-tab has its own '?' explaining its tools.\n\n"
        "HOW TO USE\n"
        "1. Open a category sub-tab and pick a tool on the left.\n"
        "2. The top line shows ✓ installed or ✗ not found. If it's missing, press "
        "⬇ Install to install it via your package manager, or ℹ Install help for the "
        "exact command.\n"
        "3. Fill the fields the tool needs, then press an action button. Each button "
        "prints WHAT IT DOES and the EXACT command, then runs it (no shell) with live "
        "output. ■ Stop cancels.\n\n"
        "SAFETY\nRed buttons are intrusive (brute force / exploit / Wi-Fi attack) and "
        "ask for authorisation first; every run and install is audit-logged."),

    "terminal": ("Terminal",
        "WHAT THIS TAB IS\n"
        "Real interactive shells for when you already know the commands. Type "
        "anything and run it like a normal terminal — every CLI tool works.\n\n"
        "MULTIPLE TERMINALS\n"
        "Press ➕ New terminal for another independent shell (each is its own "
        "process, in its own sub-tab). ✕ Close closes one; ⟳ Reset restarts a stuck "
        "shell; Clear wipes the view. ↑/↓ recall your command history.\n\n"
        "CHEAT SHEET (left)\n"
        "A list of every tool. Click a tool to open its command list; several can be "
        "open at once, and you can close them again or press 'Collapse all'. Click "
        "any command to drop it into the active terminal's input — then edit the "
        "placeholders (e.g. {target}) and press Enter.\n\n"
        "NOTES\n"
        "Terminals open in the current project's folder. Full-screen TUIs (vim, the "
        "msfconsole UI) are best launched from the 🧰 Toolkit, which opens them in "
        "their own window; this tab is for ordinary commands and tool runs."),

    "install": ("Tool Installer",
        "WHAT THIS TAB IS\n"
        "A one-click auto-installer for every tool AyaStrike can drive. Each tool "
        "shows what it does and whether it's on your system.\n\n"
        "STATUS\n"
        "✓ Installed (with the path) means it's ready to use. ✗ Not installed means "
        "it isn't on your PATH yet.\n\n"
        "INSTALLING\n"
        "• ⬇ Install on a tool runs the right command for your OS (apt / pacman / "
        "brew / winget / pip) in a terminal window, so you can enter your password "
        "and watch it install.\n"
        "• ⬇ Install all missing installs everything that's absent in one terminal "
        "(tools with no auto-installer — e.g. Mimikatz, Cobalt Strike — are listed "
        "and skipped).\n"
        "• Press ↻ Refresh status afterwards to update the ✓/✗ marks.\n\n"
        "AyaStrike never bundles these tools — it installs and runs your own copies. "
        "Every install is audit-logged."),

    "Recon": ("Toolkit — Recon",
        "WHAT THIS CATEGORY IS\n"
        "Footprinting and OSINT with external tools.\n\n"
        "TOOLS\n"
        "• Nmap — host discovery, port/service/OS detection, NSE scripts.\n"
        "• OWASP Amass — deep subdomain / attack-surface enumeration.\n"
        "• Shodan CLI — query the Shodan internet-scan engine (run 'Initialize API "
        "key' once).\n"
        "• Maltego — visual OSINT link analysis (GUI).\n\n"
        "HOW TO USE\nPick a tool, fill target/domain/query, press an action. Install "
        "a missing tool with ⬇ Install."),

    "Web Application Testing": ("Toolkit — Web Application Testing",
        "WHAT THIS CATEGORY IS\n"
        "Finding and exploiting web-app flaws.\n\n"
        "TOOLS\n"
        "• sqlmap — automatic SQL-injection testing (dumping data is gated).\n"
        "• Nikto — web-server misconfig/vuln scanner.\n"
        "• ffuf — directory/vhost/parameter fuzzing (point Wordlist at a dir list).\n"
        "• Nuclei — template-based vulnerability scanner.\n"
        "• Burp Suite / OWASP ZAP — intercepting proxies (set your browser to "
        "127.0.0.1:8080).\n\n"
        "HOW TO USE\nEnter the target URL, press the action that matches your test. "
        "For ffuf, FUZZ marks where wordlist entries are injected."),

    "Network Analysis": ("Toolkit — Network Analysis",
        "WHAT THIS CATEGORY IS\n"
        "Segmentation discovery, packet-level inspection, IDS and network vuln "
        "scanning.\n\n"
        "TOOLS\n"
        "• VLAN / VPN Discovery — recognises your VLAN sub-interfaces, VPN/tunnel "
        "interfaces and reachable subnets, and scans a VLAN/VPN subnet with nmap. "
        "Start here to see what you're attached to.\n"
        "• tcpdump — CLI capture (to screen or .pcap). Needs root.\n"
        "• Snort — intrusion detection / sniffing against a ruleset.\n"
        "• bettercap — MITM / sniffing framework (active features gated).\n"
        "• OpenVAS / GVM — full network vulnerability scanner (web UI at "
        "https://127.0.0.1:9392).\n\n"
        "SCANNING VLANs & VPNs\n"
        "Run VLAN / VPN Discovery → 'Detect VLAN / VPN segmentation'. It labels each "
        "interface [VLAN]/[VPN]/[ETH] and lists the private subnets you can reach. "
        "Any routed VLAN/VPN subnet is scanned just like a LAN — put it in the Subnet "
        "field (or add it to ◈ Scope) and use nmap's subnet actions. To ride a trunk "
        "onto an unrouted VLAN, use 'Create VLAN sub-interface (Linux)' (gated, root)."),

    "Passwords & Credentials": ("Toolkit — Passwords & Credentials",
        "WHAT THIS CATEGORY IS\n"
        "Cracking hashes and testing credentials.\n\n"
        "TOOLS\n"
        "• Hashcat — GPU hash cracking. Set the hash mode (-m): 0=MD5, 1000=NTLM, "
        "1800=sha512crypt, 22000=WPA, 13100=Kerberoast.\n"
        "• John the Ripper — CPU cracking with autodetection.\n"
        "• Hydra — online login brute force (gated).\n"
        "• CrackMapExec / NetExec — AD/SMB enumeration and spraying (checks gated).\n"
        "• Mimikatz — Windows credential extraction (Windows only, gated).\n\n"
        "WORDLISTS\n"
        "Fields default to the bundled data/wordlists (common-passwords.txt, "
        "top-usernames.txt). Point them at rockyou.txt / SecLists for real work.\n\n"
        "HOW TO USE\nPut the hashes in a file, choose a wordlist, set the mode/format, "
        "press an action. Red buttons ask for authorisation."),

    "Exploitation & Frameworks": ("Toolkit — Exploitation & Frameworks",
        "WHAT THIS CATEGORY IS\n"
        "Full exploitation and post-exploitation frameworks.\n\n"
        "TOOLS\n"
        "• Metasploit — launch msfconsole / the RPC daemon / msfvenom. (The deep, "
        "scope-checked module browser is the Exploitation phase tab.)\n"
        "• Impacket — secretsdump, psexec, Kerberoast/AS-REP, smbclient (gated).\n"
        "• BloodHound — Active Directory attack-path graphing (collector + GUI).\n"
        "• SET — Social-Engineer Toolkit (gated).\n"
        "• Cobalt Strike — commercial C2 (launch your licensed client).\n\n"
        "HOW TO USE\nFill domain/user/password/target as needed and press an action. "
        "Most actions here are gated behind the exploit authorisation and logged."),

    "Wireless": ("Toolkit — Wireless",
        "WHAT THIS CATEGORY IS\n"
        "Wi-Fi auditing and monitoring. Needs a monitor-mode-capable adapter and "
        "root/admin; it's Linux-oriented.\n\n"
        "TOOLS\n"
        "• Aircrack-ng suite — list adapters, monitor mode on/off, scan, capture a "
        "WPA handshake, deauth, and crack WPA/WEP.\n"
        "• Kismet — wireless detector/sniffer with a web UI at http://localhost:2501.\n\n"
        "TYPICAL FLOW\n"
        "1. Monitor mode ON  2. Scan networks (note BSSID + channel)  3. Capture "
        "handshake  4. Deauth a client in parallel to force it  5. Crack WPA/WPA2 "
        "with a wordlist.\n\n"
        "SAFETY\nMonitor/capture/deauth are gated behind the Wi-Fi-attack "
        "authorisation and audit-logged."),

    "Forensics & Monitoring": ("Toolkit — Forensics & Monitoring",
        "WHAT THIS CATEGORY IS\n"
        "Defensive / DFIR tooling.\n\n"
        "TOOLS\n"
        "• Autopsy — digital-forensics platform (disk images, file recovery, "
        "timelines).\n"
        "• OSSEC — host-based intrusion detection (log analysis, integrity, rootkit "
        "checks); control start/stop/status.\n\n"
        "HOW TO USE\nLaunch Autopsy for its UI; use the OSSEC buttons to manage the "
        "HIDS service (binary usually at /var/ossec/bin)."),

    "scope": ("Authorised Target Scope",
        "WHAT THIS TAB IS\n"
        "The safety core of AyaStrike. Nothing active can run against a host unless "
        "it is in scope — this is what keeps you from touching out-of-bounds systems.\n\n"
        "HOW TO USE\n"
        "• Allow list — add every authorised target: a single IP (203.0.113.10), a "
        "CIDR (192.168.56.0/24), a hostname, or a wildcard (*.lab.example).\n"
        "• Deny list — carve out hosts you must never touch. Deny always wins.\n"
        "• Private/loopback ranges (10.x, 192.168.x, 127.x) are allowed by default "
        "for home labs; public targets must be added explicitly.\n"
        "• Keep 'Enforce scope' ticked. Click Save Scope when done.\n\n"
        "IF YOU SEE A SCOPE VIOLATION\nThe target isn't authorised — add it here only "
        "if you are actually permitted to test it."),

    "findings": ("Findings",
        "WHAT THIS TAB IS\n"
        "Every result worth recording, with a live risk score.\n\n"
        "WHAT YOU SEE\n"
        "• A severity-ranked table: severity, title, target, module, CVE.\n"
        "• A risk score (0–100) and rating that update as findings arrive.\n\n"
        "HOW TO USE\n"
        "Findings land here automatically when modules run. Press Refresh to re-read. "
        "Use the 7. Reporting tab to export them to PDF/HTML/CSV.\n\n"
        "TIP\nColours follow severity: critical/high in red-orange down to info."),

    "audit": ("Audit Log",
        "WHAT THIS TAB IS\n"
        "A tamper-evident record of everything AyaStrike did — scans, tool runs, "
        "installs, authorisations and exploit launches.\n\n"
        "WHY IT MATTERS\n"
        "Each entry is hash-chained to the one before it, so any edit or deletion "
        "breaks the chain. This is your evidence trail for an engagement.\n\n"
        "HOW TO USE\n"
        "Press Refresh to load recent events. Press Verify Integrity any time to "
        "confirm the chain is intact — it will name the first bad line if not."),

    "guide": ("Guide",
        "WHAT THIS TAB IS\n"
        "Built-in, step-by-step walkthroughs for every part of AyaStrike, including "
        "the Toolkit and the Metasploit interface.\n\n"
        "HOW TO USE\n"
        "Scroll through the sections (red headings). It mirrors the README, so you "
        "can learn the whole workflow without leaving the app.\n\n"
        "TIP\nEvery tab also has this '?' button in its top-right for focused help."),

    "settings": ("Settings",
        "WHAT THIS TAB IS\n"
        "Tuning for scans and integrations.\n\n"
        "WHAT YOU CAN SET\n"
        "• Rate limit & max concurrency — how aggressive scans are (keep polite).\n"
        "• Connect timeout, nmap path.\n"
        "• MSF RPC host / port / user — must match your msfrpcd for the Exploitation "
        "tab.\n"
        "• Ollama host / model — optional local AI for report narrative.\n\n"
        "HOW TO USE\n"
        "Change a value and press Save Settings. API keys are masked.\n\n"
        "TIP\nCreate a desktop shortcut from the Tools menu → 'Create Desktop "
        "Shortcut'."),
}


class AyaApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.config = get_config()
        self.theme_name = self.config.settings.theme
        self.c = apply_theme(root, self.theme_name)
        self.workspace: Workspace | None = None

        root.title(f"{__app_name__} v{__version__} — made by Ruel")
        root.geometry("1180x780")
        root.minsize(980, 640)

        self._build_menu()
        self._build_layout()
        plugins.discover()
        self._populate_tabs()
        self.root.protocol("WM_DELETE_WINDOW", self._on_exit)
        self._open_last_or_new()

    def _on_exit(self):
        """Clean shutdown: stop terminal shells and close the project."""
        try:
            if getattr(self, "terminal", None):
                self.terminal.shutdown()
        except Exception:
            pass
        try:
            if self.workspace:
                self.workspace.close()
        except Exception:
            pass
        self.root.destroy()

    # -- menu -------------------------------------------------------------
    def _build_menu(self):
        menu = tk.Menu(self.root)
        proj = tk.Menu(menu, tearoff=0)
        proj.add_command(label="New Project…", command=self.new_project)
        proj.add_command(label="Open / Delete Project…", command=self.open_project)
        proj.add_separator()
        proj.add_command(label="Exit", command=self._on_exit)
        menu.add_cascade(label="Project", menu=proj)

        tools = tk.Menu(menu, tearoff=0)
        tools.add_command(label="Create Desktop Shortcut",
                          command=self.create_desktop_shortcut)
        tools.add_separator()
        tools.add_command(label="Verify Audit Log", command=self.verify_audit)
        tools.add_command(label="Revoke All Authorisations",
                          command=self.revoke_authz)
        menu.add_cascade(label="Tools", menu=tools)

        helpm = tk.Menu(menu, tearoff=0)
        helpm.add_command(label="About", command=self.about)
        helpm.add_command(label="Legal / Responsible Use", command=self.legal)
        menu.add_cascade(label="Help", menu=helpm)
        self.root.config(menu=menu)

    # -- layout -----------------------------------------------------------
    def _build_layout(self):
        # Three-column header: brand (left) · logo mark (centre) · status (right).
        top = ttk.Frame(self.root, padding=(12, 8))
        top.pack(fill="x")
        top.columnconfigure(0, weight=1, uniform="hdr")
        top.columnconfigure(1, weight=1, uniform="hdr")
        top.columnconfigure(2, weight=1, uniform="hdr")

        # Left: brand wordmark — "Aya" white, "Strike" red — + tagline.
        brand = ttk.Frame(top)
        brand.grid(row=0, column=0, sticky="w")
        wm = ttk.Frame(brand)
        wm.pack(anchor="w")
        ttk.Label(wm, text="Aya", style="Brand.TLabel").pack(side="left")
        ttk.Label(wm, text="Strike", style="BrandAccent.TLabel").pack(side="left")
        ttk.Label(brand, text="Offensive Security Toolkit · made by Ruel",
                  style="Muted.TLabel").pack(anchor="w")

        # Centre: the AyaStrike logo mark (red spark), top middle centre.
        self.logo = tk.Canvas(top, width=74, height=58, bg=self.c["bg"],
                              highlightthickness=0, bd=0)
        self.logo.grid(row=0, column=1)
        # A soft red halo behind the mark, then the mark itself.
        self.logo.create_oval(16, 2, 58, 44, outline="", fill=self.c["accentdim"])
        draw_ayastrike_mark(self.logo, 37, 26, 46, "#ffffff", self.c["accent"])

        # Right: quick project switcher + authorisation status.
        status = ttk.Frame(top)
        status.grid(row=0, column=2, sticky="e")
        switch = ttk.Frame(status)
        switch.pack(anchor="e")
        ttk.Label(switch, text="Project:", style="Muted.TLabel").pack(
            side="left", padx=(0, 4))
        self.proj_var = tk.StringVar(value="—")
        self.proj_combo = ttk.Combobox(switch, textvariable=self.proj_var,
                                       state="readonly", width=20,
                                       font=("Segoe UI", 9))
        self.proj_combo.pack(side="left")
        self.proj_combo.bind("<<ComboboxSelected>>", self._on_switch_project)
        ttk.Button(switch, text="⋯", width=3, style="Ghost.TButton",
                   command=self.open_project).pack(side="left", padx=4)
        # Back-compat alias so older code paths that set a project label still work.
        self.proj_label = ttk.Label(status, text="")
        self.authz_label = ttk.Label(status, text="", style="Muted.TLabel")
        self.authz_label.pack(anchor="e")

        # Red accent bar under the header.
        accent = tk.Frame(self.root, bg=self.c["accent"], height=3)
        accent.pack(fill="x", padx=12, pady=(2, 0))

        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill="both", expand=True, padx=10, pady=(6, 6))

        self.status = ttk.Label(self.root, text="Ready", style="Muted.TLabel",
                                anchor="w", padding=(12, 4))
        self.status.pack(fill="x")

    # Decorative icons for the surviving built-in feature phases.
    _PHASE_ICON = {
        Phase.VULN_ASSESS.value: "🛡 ",
        Phase.REPORTING.value: "📊 ",
    }

    def _populate_tabs(self):
        by_phase = plugins.by_phase()
        # The 🧰 Toolkit is the centrepiece — it's the first tab.
        tk_tab = self._toolkit_tab()
        self.nb.add(tk_tab, text="🧰 Toolkit")
        self._add_help(tk_tab, "toolkit")
        # 💻 Terminal — interactive shells + command cheat sheet.
        term_tab = ttk.Frame(self.nb)
        self.terminal = TerminalTab(term_tab, self)
        self.terminal.pack(fill="both", expand=True)
        self.nb.add(term_tab, text="💻 Terminal")
        self._add_help(term_tab, "terminal")
        # 📦 Install — auto-installer for the whole toolset.
        inst_tab = ttk.Frame(self.nb)
        self.installer = InstallerTab(inst_tab, self)
        self.installer.pack(fill="both", expand=True)
        self.nb.add(inst_tab, text="📦 Install")
        self._add_help(inst_tab, "install")
        # The surviving built-in feature phases: Vulnerability/CVE and Reporting.
        for phase in Phase:
            modules = by_phase.get(phase.value, [])
            tab = self._phase_tab(modules)
            self.nb.add(tab, text=self._PHASE_ICON.get(phase.value, "") + phase.value)
            self._add_help(tab, phase.value)
        # Core infrastructure tabs — each gets its own top-right "?" help button.
        for builder, text, key in (
            (self._scope_tab, "◈ Scope", "scope"),
            (self._findings_tab, "◈ Findings", "findings"),
            (self._audit_tab, "◈ Audit", "audit"),
            (self._guide_tab, "📘 Guide", "guide"),
            (self._settings_tab, "◈ Settings", "settings"),
        ):
            tab = builder()
            self.nb.add(tab, text=text)
            self._add_help(tab, key)

    # -- per-tab help -----------------------------------------------------
    def _add_help(self, frame, key):
        """Put a '?' button at the top-right of a tab, on its own strip above the
        tab's content, that opens an in-depth explanation of the tab."""
        bar = ttk.Frame(frame)
        slaves = frame.pack_slaves()
        if slaves:
            bar.pack(side="top", fill="x", before=slaves[0])
        else:
            bar.pack(side="top", fill="x")
        ttk.Button(bar, text="?  Help", style="Ghost.TButton", width=8,
                   command=lambda k=key: self.show_help(k)).pack(side="right",
                                                                 padx=6, pady=2)

    def show_help(self, key):
        """Open a scrollable dialog explaining a tab and how to use it."""
        title, body = TAB_HELP.get(key, (str(key), "No help available for this tab yet."))
        win = tk.Toplevel(self.root, bg=self.c["bg"])
        win.title(f"Help — {title}")
        win.geometry("620x560")
        try:
            win.transient(self.root)
        except Exception:
            pass
        hdr = ttk.Frame(win, padding=(14, 12))
        hdr.pack(fill="x")
        ttk.Label(hdr, text=title, style="Title.TLabel").pack(side="left")
        tk.Frame(win, bg=self.c["accent"], height=2).pack(fill="x")
        body_wrap = ttk.Frame(win, padding=(2, 2))
        body_wrap.pack(fill="both", expand=True)
        txt = tk.Text(body_wrap, wrap="word", relief="flat", bg=self.c["entry"],
                      fg=self.c["fg"], insertbackground=self.c["fg"],
                      font=("Segoe UI", 10), padx=16, pady=14, borderwidth=0)
        sb = ttk.Scrollbar(body_wrap, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        txt.tag_configure("h", foreground=self.c["accent2"],
                          font=("Segoe UI", 10, "bold"), spacing1=8, spacing3=2)
        for line in body.splitlines():
            if line.isupper() and line.strip():
                txt.insert("end", line + "\n", "h")
            else:
                txt.insert("end", line + "\n")
        txt.configure(state="disabled")
        sb.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)
        ttk.Button(win, text="Close", style="Accent.TButton",
                   command=win.destroy).pack(pady=10)

    # -- toolkit tab (external pentest tools, by category) ----------------
    def _toolkit_tab(self):
        frame = ttk.Frame(self.nb, padding=(8, 8))
        ttk.Label(frame, text="Pentest Toolkit — click a button to run the command",
                  style="Title.TLabel").pack(anchor="w")
        ttk.Label(frame, text="Industry-standard tools grouped by category. Pick a "
                  "category tab, choose a tool on the left, fill its fields, and press "
                  "an action. Each button shows what it does and the exact command it "
                  "runs (no shell). Tools are driven from your own install.",
                  style="Muted.TLabel", wraplength=900).pack(anchor="w", pady=(0, 6))
        build_toolkit(frame, self, self.theme_name).pack(fill="both", expand=True)
        return frame

    # -- guide / tutorial tab --------------------------------------------
    def _guide_tab(self):
        frame = ttk.Frame(self.nb, padding=12)
        ttk.Label(frame, text="How to use AyaStrike", style="Title.TLabel").pack(anchor="w")
        ttk.Label(frame, text="Walkthroughs for the Toolkit, CVE lookup and AI "
                  "reporting. Every tab also has a ? Help button. made by Ruel.",
                  style="Muted.TLabel").pack(anchor="w", pady=(0, 8))
        self._tutorial_viewer(frame).pack(fill="both", expand=True)
        return frame

    def _tutorial_viewer(self, parent):
        """A scrollable, read-only view of the tutorial content."""
        from aya.gui.tutorials import as_plain_text
        wrap = ttk.Frame(parent)
        txt = tk.Text(wrap, wrap="word", relief="flat", bg=self.c["entry"],
                      fg=self.c["fg"], insertbackground=self.c["fg"],
                      font=("Consolas", 10), padx=16, pady=14, borderwidth=0)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        # Highlight section titles in red.
        txt.tag_configure("title", foreground=self.c["accent2"],
                          font=("Consolas", 11, "bold"), spacing1=10, spacing3=4)
        for line in as_plain_text().splitlines():
            if line and not line.startswith(" ") and (line[0].isdigit() and ". " in line[:5]):
                txt.insert("end", line + "\n", "title")
            elif set(line) == {"-"}:
                continue
            else:
                txt.insert("end", line + "\n")
        txt.configure(state="disabled")
        sb.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)
        return wrap

    def _phase_tab(self, modules):
        frame = ttk.Frame(self.nb)
        if not modules:
            ttk.Label(frame, text="No modules in this phase.",
                      style="Muted.TLabel").pack(pady=40)
            return frame
        paned = ttk.PanedWindow(frame, orient="horizontal")
        paned.pack(fill="both", expand=True)
        left = ttk.Frame(paned, width=220)
        right = ttk.Frame(paned)
        paned.add(left, weight=0)
        paned.add(right, weight=1)

        lb = tk.Listbox(left, bg=self.c["panel"], fg=self.c["fg"],
                        selectbackground=self.c["accent"], relief="flat",
                        highlightthickness=0, font=("Segoe UI", 10), activestyle="none")
        lb.pack(fill="both", expand=True, padx=6, pady=6)
        for m in modules:
            lb.insert("end", ("⛔ " if m.disabled_by_default else "  ") + m.name)

        panels: dict[int, ModulePanel] = {}

        def show(_evt=None):
            sel = lb.curselection()
            if not sel:
                return
            idx = sel[0]
            for p in panels.values():
                p.pack_forget()
            if idx not in panels:
                panels[idx] = ModulePanel(right, self, modules[idx], self.theme_name)
            panels[idx].pack(fill="both", expand=True)
            panels[idx].refresh_sources()  # auto-detect current interfaces/targets

        lb.bind("<<ListboxSelect>>", show)
        lb.selection_set(0)
        self.root.after(100, show)
        return frame

    # -- scope tab --------------------------------------------------------
    def _scope_tab(self):
        frame = ttk.Frame(self.nb, padding=16)
        ttk.Label(frame, text="Authorised Target Scope", style="Title.TLabel").pack(anchor="w")
        ttk.Label(frame, text="Only targets in this whitelist can be probed. "
                  "Private/loopback ranges are allowed by default. Deny entries win.",
                  style="Muted.TLabel", wraplength=800).pack(anchor="w", pady=(0, 10))

        body = ttk.Frame(frame)
        body.pack(fill="both", expand=True)
        # allow
        al = ttk.Frame(body)
        al.pack(side="left", fill="both", expand=True, padx=(0, 8))
        ttk.Label(al, text="Allow", style="H2.TLabel").pack(anchor="w")
        self.allow_list = tk.Listbox(al, bg=self.c["entry"], fg=self.c["fg"],
                                     relief="flat", highlightthickness=0)
        self.allow_list.pack(fill="both", expand=True, pady=4)
        ae = ttk.Frame(al)
        ae.pack(fill="x")
        self.allow_entry = ttk.Entry(ae)
        self.allow_entry.pack(side="left", fill="x", expand=True)
        ttk.Button(ae, text="Add", command=self._add_allow).pack(side="left", padx=4)
        ttk.Button(ae, text="Remove", command=lambda: self._remove_scope(self.allow_list)
                   ).pack(side="left")
        # deny
        dn = ttk.Frame(body)
        dn.pack(side="left", fill="both", expand=True, padx=(8, 0))
        ttk.Label(dn, text="Deny", style="H2.TLabel").pack(anchor="w")
        self.deny_list = tk.Listbox(dn, bg=self.c["entry"], fg=self.c["fg"],
                                    relief="flat", highlightthickness=0)
        self.deny_list.pack(fill="both", expand=True, pady=4)
        de = ttk.Frame(dn)
        de.pack(fill="x")
        self.deny_entry = ttk.Entry(de)
        self.deny_entry.pack(side="left", fill="x", expand=True)
        ttk.Button(de, text="Add", command=self._add_deny).pack(side="left", padx=4)
        ttk.Button(de, text="Remove", command=lambda: self._remove_scope(self.deny_list)
                   ).pack(side="left")

        opts = ttk.Frame(frame)
        opts.pack(fill="x", pady=10)
        self.enforce_var = tk.IntVar(value=1)
        ttk.Checkbutton(opts, text="Enforce scope (strongly recommended)",
                        variable=self.enforce_var,
                        command=self._toggle_enforce).pack(side="left")
        ttk.Button(opts, text="Save Scope", style="Accent.TButton",
                   command=self._save_scope).pack(side="right")
        return frame

    def _refresh_scope_lists(self):
        if not self.workspace:
            return
        self.allow_list.delete(0, "end")
        self.deny_list.delete(0, "end")
        for a in self.workspace.scope.allow:
            self.allow_list.insert("end", a)
        for d in self.workspace.scope.deny:
            self.deny_list.insert("end", d)
        self.enforce_var.set(1 if self.workspace.scope.enforce else 0)

    def _add_allow(self):
        if self.workspace and self.allow_entry.get().strip():
            try:
                self.workspace.scope.add(self.allow_entry.get().strip())
                self.allow_entry.delete(0, "end")
                self._refresh_scope_lists()
            except ValueError as e:
                messagebox.showerror("Invalid entry", str(e))

    def _add_deny(self):
        if self.workspace and self.deny_entry.get().strip():
            try:
                self.workspace.scope.add_deny(self.deny_entry.get().strip())
                self.deny_entry.delete(0, "end")
                self._refresh_scope_lists()
            except ValueError as e:
                messagebox.showerror("Invalid entry", str(e))

    def _remove_scope(self, listbox):
        sel = listbox.curselection()
        if self.workspace and sel:
            self.workspace.scope.remove(listbox.get(sel[0]))
            self._refresh_scope_lists()

    def _toggle_enforce(self):
        if self.workspace:
            if not self.enforce_var.get():
                if not messagebox.askyesno(
                        "Disable scope enforcement?",
                        "Disabling scope enforcement removes the guard that keeps you "
                        "from touching out-of-scope hosts. Only do this in an isolated "
                        "lab you fully control. Continue?"):
                    self.enforce_var.set(1)
                    return
            self.workspace.scope.enforce = bool(self.enforce_var.get())

    def _save_scope(self):
        if self.workspace:
            self.workspace.save_scope()
            self.status.configure(text="Scope saved.")

    # -- findings tab -----------------------------------------------------
    def _findings_tab(self):
        frame = ttk.Frame(self.nb, padding=10)
        bar = ttk.Frame(frame)
        bar.pack(fill="x")
        self.risk_label = ttk.Label(bar, text="Risk: —", style="Title.TLabel")
        self.risk_label.pack(side="left")
        ttk.Button(bar, text="Refresh", command=self.refresh_findings).pack(side="right")
        cols = ("sev", "title", "target", "module", "cve")
        self.find_tree = ttk.Treeview(frame, columns=cols, show="headings")
        for col, w in (("sev", 80), ("title", 420), ("target", 160),
                       ("module", 150), ("cve", 150)):
            self.find_tree.heading(col, text=col.upper())
            self.find_tree.column(col, width=w, anchor="w")
        for sev, col in SEVERITY_COLORS.items():
            self.find_tree.tag_configure(sev, foreground=col)
        self.find_tree.pack(fill="both", expand=True, pady=8)
        return frame

    def refresh_findings(self):
        if not self.workspace:
            return
        for i in self.find_tree.get_children():
            self.find_tree.delete(i)
        findings = self.workspace.findings()
        from aya.modules.reporting.risk_engine import risk_score, SEV_ORDER
        order = {s: i for i, s in enumerate(SEV_ORDER)}
        for f in sorted(findings, key=lambda x: order.get(x["severity"], 9)):
            self.find_tree.insert("", "end", tags=(f["severity"],),
                                  values=(f["severity"].upper(), f["title"],
                                          f["target"], f["module"],
                                          ",".join(f.get("cve", []))))
        r = risk_score(findings)
        self.risk_label.configure(text=f"Risk: {r['score']}/100 ({r['rating']})  ·  "
                                       f"{r['total']} findings")

    def on_finding(self, finding):
        self.refresh_findings()

    # -- audit tab --------------------------------------------------------
    def _audit_tab(self):
        frame = ttk.Frame(self.nb, padding=10)
        bar = ttk.Frame(frame)
        bar.pack(fill="x")
        ttk.Label(bar, text="Audit Log", style="Title.TLabel").pack(side="left")
        ttk.Button(bar, text="Refresh", command=self.refresh_audit).pack(side="right")
        ttk.Button(bar, text="Verify Integrity", command=self.verify_audit
                   ).pack(side="right", padx=6)
        cols = ("time", "action", "module", "target", "sev")
        self.audit_tree = ttk.Treeview(frame, columns=cols, show="headings")
        for col, w in (("time", 160), ("action", 160), ("module", 150),
                       ("target", 180), ("sev", 80)):
            self.audit_tree.heading(col, text=col.upper())
            self.audit_tree.column(col, width=w)
        self.audit_tree.pack(fill="both", expand=True, pady=8)
        return frame

    def refresh_audit(self):
        if not self.workspace:
            return
        for i in self.audit_tree.get_children():
            self.audit_tree.delete(i)
        for rec in reversed(self.workspace.audit.tail(400)):
            self.audit_tree.insert("", "end", values=(
                rec.get("iso", ""), rec.get("action", ""), rec.get("module") or "",
                rec.get("target") or "", rec.get("severity", "")))

    # -- settings tab -----------------------------------------------------
    def _settings_tab(self):
        frame = ttk.Frame(self.nb, padding=16)
        ttk.Label(frame, text="Settings", style="Title.TLabel").pack(anchor="w")
        grid = ttk.Frame(frame)
        grid.pack(fill="x", pady=10)
        s = self.config.settings
        self.setting_vars = {}
        fields = [
            ("rate_limit_per_sec", "Rate limit (req/sec)", s.rate_limit_per_sec),
            ("max_concurrency", "Max concurrency", s.max_concurrency),
            ("connect_timeout", "Connect timeout (s)", s.connect_timeout),
            ("ollama_host", "Ollama host (AI reporting)", s.ollama_host),
            ("ollama_model", "Ollama model (AI reporting)", s.ollama_model),
        ]
        for i, (key, label, val) in enumerate(fields):
            ttk.Label(grid, text=label, style="TLabel").grid(
                row=i, column=0, sticky="w", padx=(0, 12), pady=4)
            var = tk.StringVar(value=str(val))
            self.setting_vars[key] = var
            show = "*" if "key" in key else ""
            ttk.Entry(grid, textvariable=var, width=42, show=show).grid(
                row=i, column=1, sticky="ew", pady=4)
        grid.columnconfigure(1, weight=1)
        ttk.Button(frame, text="Save Settings", style="Accent.TButton",
                   command=self._save_settings).pack(anchor="w", pady=10)
        ttk.Label(frame, text="New to AyaStrike? See the 📘 Guide tab for "
                  "step-by-step tutorials.", style="Muted.TLabel").pack(
                  anchor="w", pady=(14, 0))
        return frame

    def _save_settings(self):
        updates = {}
        for key, var in self.setting_vars.items():
            raw = var.get()
            cur = getattr(self.config.settings, key)
            if isinstance(cur, bool):
                updates[key] = raw.lower() in ("1", "true", "yes")
            elif isinstance(cur, int):
                try:
                    updates[key] = int(raw)
                except ValueError:
                    continue
            elif isinstance(cur, float):
                try:
                    updates[key] = float(raw)
                except ValueError:
                    continue
            else:
                updates[key] = raw
        self.config.update(**updates)
        self.status.configure(text="Settings saved.")

    # -- project lifecycle ------------------------------------------------
    def _open_last_or_new(self):
        # Automation/test hook: skip the dialog and open the named project.
        import os
        auto = os.environ.get("AYASTRIKE_AUTO_PROJECT")
        if auto:
            self.load_workspace(auto)
            return
        # Startup: ask the operator to create a new project or open a saved one.
        self.project_picker(initial=True)

    def new_project(self, initial=False):
        name = simpledialog.askstring("New Project", "Project / engagement name:",
                                      parent=self.root)
        if not name:
            if initial and not self.workspace:
                name = "default"
            else:
                return
        self.load_workspace(name)

    # Menu "Open Project…" and the startup chooser both use this picker.
    def open_project(self):
        self.project_picker(initial=False)

    def project_picker(self, initial=False):
        """Create-or-open dialog. Each project keeps its own results, findings,
        scope and audit log, so you can work several targets and reopen any."""
        existing = list_projects()
        win = tk.Toplevel(self.root, bg=self.c["bg"])
        win.title("AyaStrike — Projects")
        win.geometry("480x480")
        try:
            win.transient(self.root)
            win.grab_set()
        except Exception:
            pass

        ttk.Label(win, text="Projects", style="Title.TLabel").pack(
            anchor="w", padx=16, pady=(14, 2))
        ttk.Label(win, text="Create a new engagement or open a saved one. Each "
                  "project keeps its own scan results, findings, scope and audit log "
                  "— so you can test several places and reopen any of them later.",
                  style="Muted.TLabel", wraplength=440).pack(anchor="w", padx=16)
        tk.Frame(win, bg=self.c["accent"], height=2).pack(fill="x", padx=16, pady=8)

        # New project row.
        nf = ttk.Frame(win)
        nf.pack(fill="x", padx=16, pady=(4, 8))
        ttk.Label(nf, text="New project:", style="TLabel").pack(side="left")
        name_var = tk.StringVar()
        ent = ttk.Entry(nf, textvariable=name_var)
        ent.pack(side="left", fill="x", expand=True, padx=6)

        def create():
            nm = name_var.get().strip()
            if not nm:
                messagebox.showinfo("New project", "Enter a project name.", parent=win)
                return
            self.load_workspace(nm)
            win.destroy()
        ttk.Button(nf, text="＋ Create", style="Accent.TButton",
                   command=create).pack(side="left")
        ent.bind("<Return>", lambda e: create())

        ttk.Label(win, text="Saved projects (double-click to open):",
                  style="TLabel").pack(anchor="w", padx=16, pady=(8, 2))
        lb = tk.Listbox(win, bg=self.c["entry"], fg=self.c["fg"],
                        selectbackground=self.c["accent"], relief="flat",
                        highlightthickness=0, activestyle="none", font=("Segoe UI", 10))
        lb.pack(fill="both", expand=True, padx=16, pady=4)
        for p in existing:
            lb.insert("end", "  " + p)
        if not existing:
            lb.insert("end", "  (no saved projects yet — create one above)")

        def _selected_name():
            sel = lb.curselection()
            if sel and existing and 0 <= sel[0] < len(existing):
                return lb.get(sel[0]).strip()
            return None

        def openp(_evt=None):
            name = _selected_name()
            if name:
                self.load_workspace(name)
                win.destroy()
        lb.bind("<Double-Button-1>", openp)

        def deletep():
            name = _selected_name()
            if not name:
                messagebox.showinfo("Delete project",
                                    "Select a saved project to delete.", parent=win)
                return
            if not messagebox.askyesno(
                    "Delete project",
                    f"Permanently delete project '{name}' and ALL of its results, "
                    "findings, scope and audit log?\n\nThis cannot be undone.",
                    parent=win, icon="warning"):
                return
            # If it's the project that's currently open, close it first.
            if self.workspace and self.workspace.slug == name:
                try:
                    self.workspace.close()
                except Exception:
                    pass
                self.workspace = None
                self.proj_label.configure(text="no project")
                self._update_authz_label()
            if delete_project(name):
                idx = existing.index(name)
                existing.pop(idx)
                lb.delete(idx)
                self.status.configure(text=f"Deleted project '{name}'.")
                self._refresh_project_switcher()
                if not existing:
                    lb.insert("end", "  (no saved projects yet — create one above)")
            else:
                messagebox.showerror("Delete project",
                                     f"Could not delete '{name}'. It may be in use.",
                                     parent=win)

        ttk.Label(win, text="Projects are saved automatically — results, findings, "
                  "scope and the audit log all persist in the project.",
                  style="Muted.TLabel", wraplength=440).pack(anchor="w", padx=16,
                                                             pady=(2, 0))

        # Closing the startup chooser without picking quits the app; the in-session
        # chooser just cancels.
        close = self.root.destroy if initial else win.destroy
        bar = ttk.Frame(win)
        bar.pack(fill="x", padx=16, pady=(6, 14))
        ttk.Button(bar, text="Open selected", style="Accent.TButton",
                   command=openp).pack(side="left")
        ttk.Button(bar, text="🗑 Delete", style="Danger.TButton",
                   command=deletep).pack(side="left", padx=6)
        ttk.Button(bar, text=("Quit" if initial else "Cancel"), style="Ghost.TButton",
                   command=close).pack(side="right")
        win.protocol("WM_DELETE_WINDOW", close)
        (ent if not existing else lb).focus_set()
        self.root.wait_window(win)

    def load_workspace(self, name):
        if self.workspace:
            self.workspace.close()
        self.workspace = Workspace(name)
        self._refresh_scope_lists()
        self.refresh_findings()
        self.refresh_audit()
        self._update_authz_label()
        self._refresh_project_switcher()
        self.status.configure(text=f"Opened project '{self.workspace.name}'.")

    def _refresh_project_switcher(self):
        """Update the header project dropdown to the saved projects + current one."""
        try:
            projects = list_projects()
            self.proj_combo["values"] = projects
            if self.workspace is not None:
                self.proj_var.set(self.workspace.slug)
            else:
                self.proj_var.set("—")
        except Exception:
            pass

    def _on_switch_project(self, _evt=None):
        """Header dropdown: switch to the chosen project if it isn't the current one."""
        chosen = self.proj_var.get().strip()
        if not chosen or chosen == "—":
            return
        if self.workspace is not None and chosen == self.workspace.slug:
            return
        self.load_workspace(chosen)

    def _update_authz_label(self):
        if self.workspace:
            active = self.workspace.authz.active()
            self.authz_label.configure(
                text=("⛔ authorised: " + ", ".join(active)) if active
                else "no intrusive grants")

    # -- tools/help -------------------------------------------------------
    def create_desktop_shortcut(self):
        """Run create_shortcut.py to add Desktop + Start-Menu shortcuts (Windows)."""
        script = Path(__file__).resolve().parents[2] / "create_shortcut.py"
        if not script.exists():
            messagebox.showerror("Shortcut", f"create_shortcut.py not found at:\n{script}")
            return
        if not sys.platform.startswith("win"):
            messagebox.showinfo(
                "Shortcut",
                "Desktop shortcuts are created on Windows. On Linux/macOS, launch "
                "AyaStrike with:\n\n    python main.py")
            return
        if not messagebox.askyesno(
                "Create Desktop Shortcut",
                "Add an 'AyaStrike' shortcut (with the red logo) to your Desktop and "
                "Start Menu?\n\nYou can then right-click it to Pin to taskbar/Start."):
            return
        try:
            exe = sys.executable or "python"
            proc = subprocess.run([exe, str(script)], capture_output=True, text=True,
                                  timeout=120)
            out = (proc.stdout or "") + (proc.stderr or "")
            if proc.returncode == 0:
                messagebox.showinfo("Shortcut created",
                                    out.strip() or "Shortcuts created on your Desktop "
                                    "and in the Start Menu.")
                self.status.configure(text="Desktop + Start-Menu shortcut created.")
            else:
                messagebox.showerror("Shortcut failed",
                                     out.strip() or "Shortcut creation failed.")
        except Exception as e:
            messagebox.showerror("Shortcut failed", str(e))

    def verify_audit(self):
        if not self.workspace:
            return
        ok, bad = self.workspace.audit.verify()
        if ok:
            messagebox.showinfo("Audit integrity", "Audit log hash chain is intact. ✔")
        else:
            messagebox.showerror("Audit integrity",
                                 f"Audit log integrity FAILED at line {bad}. "
                                 "The log may have been tampered with.")

    def revoke_authz(self):
        if self.workspace:
            self.workspace.authz.revoke_all()
            self.workspace.audit.log("authz_revoke_all", severity="warn")
            self._update_authz_label()
            self.status.configure(text="All intrusive authorisations revoked.")

    def about(self):
        messagebox.showinfo(
            "About",
            f"{__app_name__} v{__version__}\nAll-In-One Penetration Testing Toolkit\n"
            "made by Ruel\n\nFor authorised security testing and education only.")

    def legal(self):
        from aya import LEGAL_BANNER
        messagebox.showinfo("Legal / Responsible Use", LEGAL_BANNER)
