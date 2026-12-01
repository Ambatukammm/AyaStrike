"""Installer tab — one-click auto-installer for the whole toolset.

Lists every tool in the catalog with what it does and whether it's installed
(✓ / ✗). Install a single tool, or install everything that's missing, using your
OS package manager (apt / pacman / brew / winget / pip). Press ↻ to re-check.
"""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import tkinter as tk
from tkinter import ttk, messagebox

from aya.gui.theme import palette
from aya.gui.toolkit_panel import _resolve, install_command
from aya.tools import TOOLS, CATEGORIES, tools_by_category

_IS_WIN = platform.system() == "Windows"


def _open_shell_line(line: str) -> None:
    """Open a terminal window running a full shell command line (for installs)."""
    if _IS_WIN:
        subprocess.Popen(["cmd", "/k", line])
        return
    if platform.system() == "Darwin":
        subprocess.Popen(["osascript", "-e",
                          f"tell application \"Terminal\" to do script {json.dumps(line)}"])
        return
    for term in ("x-terminal-emulator", "gnome-terminal", "konsole", "xfce4-terminal"):
        if shutil.which(term):
            if term == "gnome-terminal":
                subprocess.Popen([term, "--", "bash", "-lc", line + "; exec bash"])
            else:
                subprocess.Popen([term, "-e", "bash", "-lc", line + "; exec bash"])
            return
    subprocess.Popen(["bash", "-lc", line])


class InstallerTab(ttk.Frame):
    def __init__(self, master, app):
        super().__init__(master, padding=(10, 8))
        self.app = app
        self.c = palette(app.theme_name)
        self._rows: dict[str, dict] = {}   # tool.id -> {status, button, tool}
        self._build()
        self.refresh()

    # -- UI ---------------------------------------------------------------
    def _build(self):
        bar = ttk.Frame(self)
        bar.pack(fill="x")
        ttk.Label(bar, text="Tool Installer", style="Title.TLabel").pack(side="left")
        self.summary = ttk.Label(bar, text="", style="Muted.TLabel")
        self.summary.pack(side="left", padx=14)
        ttk.Button(bar, text="↻ Refresh status", style="Ghost.TButton",
                   command=self.refresh).pack(side="right")
        ttk.Button(bar, text="⬇ Install all missing", style="Accent.TButton",
                   command=self._install_all_missing).pack(side="right", padx=6)
        ttk.Label(self, text="Every tool AyaStrike can drive. ✓ means it's on your "
                  "PATH. Press ⬇ Install to add one via your OS package manager "
                  "(apt / pacman / brew / winget / pip) — it opens a terminal so you "
                  "can enter your password; then press ↻ to update the status.",
                  style="Muted.TLabel", wraplength=900).pack(anchor="w", pady=(2, 6))

        # Scrollable body.
        canvas = tk.Canvas(self, bg=self.c["bg"], highlightthickness=0, bd=0)
        sb = ttk.Scrollbar(self, orient="vertical", command=canvas.yview)
        self.body = ttk.Frame(canvas)
        self.body.bind("<Configure>",
                       lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        win = canvas.create_window((0, 0), window=self.body, anchor="nw")
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(win, width=e.width))
        canvas.configure(yscrollcommand=sb.set)
        canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        canvas.bind("<Enter>", lambda e: canvas.bind_all(
            "<MouseWheel>", lambda ev: canvas.yview_scroll(int(-ev.delta / 120), "units")))
        canvas.bind("<Leave>", lambda e: canvas.unbind_all("<MouseWheel>"))

        by_cat = tools_by_category()
        for cat in CATEGORIES:
            tools = by_cat.get(cat, [])
            if not tools:
                continue
            ttk.Label(self.body, text=cat, style="H2.TLabel").pack(
                anchor="w", padx=4, pady=(10, 2))
            for tool in tools:
                self._tool_row(tool)

    def _tool_row(self, tool):
        row = ttk.Frame(self.body, style="Card.TFrame", padding=(10, 8))
        row.pack(fill="x", padx=4, pady=3)
        left = ttk.Frame(row, style="Card.TFrame")
        left.pack(side="left", fill="x", expand=True)
        ttk.Label(left, text=tool.name, style="H2.TLabel").pack(anchor="w")
        ttk.Label(left, text=tool.summary, style="PanelMuted.TLabel",
                  wraplength=640).pack(anchor="w")
        status = ttk.Label(left, text="", style="PanelMuted.TLabel")
        status.pack(anchor="w", pady=(2, 0))
        btn = ttk.Button(row, text="⬇ Install", style="Accent.TButton",
                         command=lambda t=tool: self._install_one(t))
        btn.pack(side="right", padx=(8, 0))
        self._rows[tool.id] = {"tool": tool, "status": status, "button": btn}

    # -- status -----------------------------------------------------------
    def refresh(self):
        installed = 0
        for info in self._rows.values():
            tool = info["tool"]
            path = _resolve(tool)
            if path:
                installed += 1
                info["status"].configure(text=f"✓ Installed   ({path})",
                                         foreground=self.c["ok"])
                info["button"].configure(text="✓ Installed", state="disabled")
            else:
                has_auto = install_command(tool) is not None
                info["status"].configure(text="✗ Not installed",
                                         foreground=self.c["muted"])
                info["button"].configure(
                    text="⬇ Install" if has_auto else "ℹ How to install",
                    state="normal")
        total = len(self._rows)
        self.summary.configure(text=f"{installed} of {total} installed · "
                                    f"{total - installed} missing")

    # -- install ----------------------------------------------------------
    def _install_one(self, tool):
        if _resolve(tool) is not None:
            messagebox.showinfo("Install", f"{tool.name} is already installed.")
            return
        cmd = install_command(tool)
        if not cmd:
            messagebox.showinfo(
                f"Install {tool.name}",
                f"No automatic installer for {tool.name} on this OS (it's commercial "
                f"or manual).\n\n{tool.install or ''}\n\n{tool.website or ''}")
            return
        if self.app.workspace is not None:
            self.app.workspace.audit.log("tool_install", module=f"tool.{tool.id}",
                                         detail={"tool": tool.name, "cmd": " ".join(cmd)})
        _open_shell_line(" ".join(cmd))
        self.app.status.configure(
            text=f"Installing {tool.name} — follow the terminal, then press ↻.")

    def _install_all_missing(self):
        missing = [i["tool"] for i in self._rows.values() if _resolve(i["tool"]) is None]
        cmds, manual = [], []
        for tool in missing:
            c = install_command(tool)
            if c:
                cmds.append(" ".join(c))
            else:
                manual.append(tool.name)
        if not cmds:
            messagebox.showinfo("Install all missing",
                                "Nothing to auto-install — everything is either "
                                "installed or must be installed manually"
                                + (f":\n• " + "\n• ".join(manual) if manual else "."))
            return
        sep = " & " if _IS_WIN else " ; "
        note = (f"Open a terminal and run {len(cmds)} install command(s) for the "
                f"missing tools?")
        if manual:
            note += ("\n\nThese have no auto-installer and are skipped:\n• "
                     + "\n• ".join(manual))
        if not messagebox.askyesno("Install all missing", note):
            return
        if self.app.workspace is not None:
            self.app.workspace.audit.log("tool_install_all",
                                         detail={"count": len(cmds)})
        _open_shell_line(sep.join(cmds))
        self.app.status.configure(
            text=f"Installing {len(cmds)} tool(s) — follow the terminal, then press ↻.")
