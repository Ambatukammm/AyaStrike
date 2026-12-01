"""Button-driven panels for the external pentest-tool catalog.

``ToolPanel`` renders one :class:`~aya.tools.catalog.Tool`: an install-status line,
only the fields that tool needs, and one button per action. Clicking a button
prints what it does and the exact command, then runs it (no shell) through
:mod:`aya.core.runner`, streaming output live. Gated actions require the matching
authorisation and every run is audit-logged.

``CategoryView`` is the left tool-list + right panel for one category; the app
stacks these into a nested "Toolkit" notebook, one tab per category.
"""

from __future__ import annotations

import queue
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import ttk, filedialog

from aya.core import runner
from aya.gui.theme import palette
from aya.tools import FIELDS, render, tools_by_category


def _resolve(tool) -> str | None:
    """Path to the tool's executable if any candidate is on PATH, else None."""
    for name in (tool.binaries or [tool.binary]):
        hit = shutil.which(name)
        if hit:
            return hit
    return None


def install_command(tool) -> list | None:
    """Build the package-manager install command for the current OS, or None."""
    pkg = getattr(tool, "pkg", {}) or {}
    if not pkg:
        return None
    if sys.platform.startswith("win"):
        if pkg.get("winget") and shutil.which("winget"):
            return ["winget", "install", "-e", "--id", pkg["winget"]]
        if pkg.get("pip"):
            return ["pip", "install", pkg["pip"]]
        return None
    if sys.platform == "darwin":
        if pkg.get("brew"):
            return ["brew", "install", pkg["brew"]]
        if pkg.get("pip"):
            return ["pip3", "install", pkg["pip"]]
        return None
    # Linux: prefer the native package manager that's present.
    if pkg.get("apt") and shutil.which("apt"):
        return ["sudo", "apt", "install", "-y", pkg["apt"]]
    if pkg.get("pacman") and shutil.which("pacman"):
        return ["sudo", "pacman", "-S", "--noconfirm", pkg["pacman"]]
    if pkg.get("pipx") and shutil.which("pipx"):
        return ["pipx", "install", pkg["pipx"]]
    if pkg.get("pip"):
        return ["pip3", "install", pkg["pip"]]
    return None


def _open_in_terminal(cmd: list[str]) -> None:
    """Launch an interactive/GUI command in its own window (best effort)."""
    if sys.platform.startswith("win"):
        # cmd.exe is invoked explicitly (no shell=True): 'start' opens a new window.
        subprocess.Popen(["cmd", "/c", "start", "", *cmd])
        return
    if sys.platform == "darwin":
        subprocess.Popen(["open", "-a", "Terminal", cmd[0]])
        return
    for term in ("x-terminal-emulator", "gnome-terminal", "konsole", "xfce4-terminal"):
        if shutil.which(term):
            flag = "--" if term == "gnome-terminal" else "-e"
            subprocess.Popen([term, flag, *cmd])
            return
    subprocess.Popen(cmd)  # last resort: detached, no terminal


class ToolPanel(ttk.Frame):
    def __init__(self, master, app, tool, theme="red"):
        super().__init__(master, style="Panel.TFrame", padding=14)
        self.app = app
        self.tool = tool
        self.c = palette(theme)
        self._queue: "queue.Queue" = queue.Queue()
        self._cancel = threading.Event()
        self._busy = False
        self._btns: list[ttk.Button] = []
        self.vars: dict[str, tk.StringVar] = {}
        self._build()

    # -- construction -----------------------------------------------------
    def _build(self):
        head = ttk.Frame(self, style="Panel.TFrame")
        head.pack(fill="x")
        ttk.Label(head, text=self.tool.name, style="H2.TLabel").pack(side="left")
        self.status_dot = ttk.Label(head, text="", style="PanelMuted.TLabel")
        self.status_dot.pack(side="left", padx=10)
        ttk.Label(self, text=self.tool.summary, style="Panel.TLabel",
                  wraplength=680).pack(anchor="w", pady=(2, 2))
        if self.tool.notes:
            ttk.Label(self, text="⚠ " + self.tool.notes, style="PanelMuted.TLabel",
                      wraplength=680).pack(anchor="w", pady=(0, 6))

        # Fields (only the ones this tool uses).
        if self.tool.fields:
            form = ttk.Frame(self, style="Panel.TFrame")
            form.pack(fill="x", pady=(2, 4))
            for i, key in enumerate(self.tool.fields):
                self._field(form, i, FIELDS[key])
            form.columnconfigure(1, weight=1)

        # Action buttons (wrap across rows).
        wrap = ttk.Frame(self, style="Panel.TFrame")
        wrap.pack(fill="x", pady=(6, 4))
        col = 0
        row = ttk.Frame(wrap, style="Panel.TFrame")
        row.pack(fill="x", anchor="w")
        for act in self.tool.actions:
            if col >= 3:
                row = ttk.Frame(wrap, style="Panel.TFrame")
                row.pack(fill="x", anchor="w")
                col = 0
            style = ("Danger.TButton" if act.authz else
                     "Accent.TButton" if act.kind == "launch" else "TButton")
            b = ttk.Button(row, text=act.label, style=style,
                           command=lambda a=act: self._do(a))
            b.pack(side="left", padx=4, pady=3)
            self._btns.append(b)
            col += 1

        # Run bar + console.
        bar = ttk.Frame(self, style="Panel.TFrame")
        bar.pack(fill="x", pady=(6, 4))
        self.stop_btn = ttk.Button(bar, text="■ Stop", command=self._stop,
                                   state="disabled")
        self.stop_btn.pack(side="left")
        ttk.Button(bar, text="Clear", style="Ghost.TButton",
                   command=self._clear).pack(side="left", padx=6)
        ttk.Button(bar, text="⬇ Install", style="Accent.TButton",
                   command=self._install_tool).pack(side="left")
        ttk.Button(bar, text="ℹ Install help", style="Ghost.TButton",
                   command=self._install_help).pack(side="left", padx=6)
        self.run_status = ttk.Label(bar, text="idle", style="PanelMuted.TLabel")
        self.run_status.pack(side="left", padx=12)

        self.console = tk.Text(self, height=11, wrap="word", relief="flat",
                               bg=self.c["entry"], fg=self.c["fg"],
                               insertbackground=self.c["fg"], font=("Consolas", 9))
        self.console.pack(fill="both", expand=True, pady=(4, 0))
        for level, colr in (("info", self.c["muted"]), ("cmd", self.c["accent2"]),
                            ("desc", self.c["fg"]), ("ok", self.c["ok"]),
                            ("warn", self.c["warn"]), ("err", self.c["err"])):
            self.console.tag_configure(level, foreground=colr)
        self.console.configure(state="disabled")
        self._refresh_status()

    def _field(self, parent, row, f):
        ttk.Label(parent, text=f.label, style="Panel.TLabel").grid(
            row=row, column=0, sticky="w", padx=(0, 10), pady=3)
        var = tk.StringVar(value=f.default)
        self.vars[f.key] = var
        cell = ttk.Frame(parent, style="Panel.TFrame")
        cell.grid(row=row, column=1, sticky="ew", pady=3)
        if f.kind == "interface":
            vals = self._interfaces()
            combo = ttk.Combobox(cell, textvariable=var, values=vals)
            if vals and not var.get():
                var.set(vals[0])
            combo.pack(side="left", fill="x", expand=True)
            ttk.Button(cell, text="⟳", width=3,
                       command=lambda c=combo: c.configure(values=self._interfaces())
                       ).pack(side="left", padx=4)
        elif f.kind in ("file_open", "file_save"):
            ttk.Entry(cell, textvariable=var).pack(side="left", fill="x", expand=True)
            pick = (filedialog.askopenfilename if f.kind == "file_open"
                    else filedialog.asksaveasfilename)
            ttk.Button(cell, text="…", width=3,
                       command=lambda v=var, p=pick: v.set(p() or v.get())
                       ).pack(side="left", padx=4)
        else:
            show = "*" if f.kind == "secret" else ""
            ttk.Entry(cell, textvariable=var, show=show).pack(
                side="left", fill="x", expand=True)
        if f.help:
            ttk.Label(parent, text=f.help, style="Muted.TLabel", wraplength=300).grid(
                row=row, column=2, sticky="w", padx=8)

    @staticmethod
    def _interfaces() -> list[str]:
        try:
            from aya.core.interfaces import interface_names
            return interface_names()
        except Exception:
            return []

    def _refresh_status(self):
        path = _resolve(self.tool)
        if path:
            self.status_dot.configure(text=f"✓ installed  ({path})")
        else:
            self.status_dot.configure(text="✗ not found on PATH — see ℹ Install help")

    # -- actions ----------------------------------------------------------
    def _vals(self) -> dict:
        return {k: v.get() for k, v in self.vars.items()}

    def _do(self, act):
        if act.kind == "note":
            self._log(f"# {act.desc}", "desc")
            if act.hint:
                self._log(act.hint, "info")
            return
        if self._busy:
            self._log("A command is already running — press ■ Stop first.", "warn")
            return
        ws = self.app.workspace
        if ws is None:
            self._log("No active project. Create/open one in the Project menu.", "err")
            return

        # Built-in (internal Python) action — no external command.
        if act.kind == "builtin":
            self._run_builtin(act)
            return

        try:
            cmd = render(act.template, self._vals())
        except ValueError as e:
            self._log(str(e), "warn")
            return
        # Append the optional "Extra flags" for full power.
        extra = self.vars.get("extra")
        if extra is not None and extra.get().strip():
            import shlex
            try:
                cmd += shlex.split(extra.get().strip())
            except ValueError:
                cmd += extra.get().strip().split()

        # Install check.
        if _resolve(self.tool) is None and not shutil.which(cmd[0]):
            self._log(f"'{cmd[0]}' is not installed / not on PATH.", "err")
            self._install_help()
            return

        # Authorisation gate for intrusive actions.
        if act.authz:
            if not ws.authz.is_authorised(act.authz):
                from aya.gui.authz_dialog import request_authorization
                granted = request_authorization(self.app.root, ws.authz, act.authz,
                                                 self.app.theme_name)
                ws.audit.log("authz_grant" if granted else "authz_declined",
                             module=f"tool.{self.tool.id}",
                             detail={"capability": act.authz}, severity="warn")
                if not granted:
                    self._log("Authorisation declined — command not run.", "warn")
                    return

        ws.audit.log("tool_run", module=f"tool.{self.tool.id}",
                     detail={"tool": self.tool.name, "action": act.label,
                             "cmd": " ".join(cmd)},
                     severity="warn" if act.authz else "info")

        self._clear()
        self._log(f"# {act.desc}", "desc")
        self._log(f"$ {' '.join(cmd)}", "cmd")
        if act.hint:
            self._log(act.hint, "info")

        if act.kind == "launch":
            try:
                _open_in_terminal(cmd)
                self._log(f"Launched {self.tool.name} in a separate window.", "ok")
            except FileNotFoundError:
                self._log(f"'{cmd[0]}' is not installed / not on PATH.", "err")
                self._install_help()
            except Exception as e:
                self._log(f"Could not launch: {e}", "err")
            return

        # Streaming command.
        self._cancel = threading.Event()
        self._set_busy(True)
        self.run_status.configure(text=f"running: {act.label}…")
        timeout = 86400.0 if act.long else 900.0

        def worker():
            try:
                runner.run(cmd, timeout=timeout, cancel=self._cancel,
                           on_line=lambda ln: self._queue.put(("line", ln)))
                self._queue.put(("done", None))
            except runner.ToolNotFound:
                self._queue.put(("missing", None))
                self._queue.put(("done", None))
            except Exception as e:  # pragma: no cover
                self._queue.put(("err", str(e)))
                self._queue.put(("done", None))

        threading.Thread(target=worker, daemon=True).start()
        self.after(80, self._drain)

    # -- built-in (internal) actions -------------------------------------
    def _run_builtin(self, act):
        """Run an internal Python action (e.g. VLAN/VPN detection) off-thread and
        stream its output lines into the console like a command."""
        key = act.template[0] if act.template else ""
        ws = self.app.workspace
        if ws is not None:
            ws.audit.log("tool_run", module=f"tool.{self.tool.id}",
                         detail={"tool": self.tool.name, "action": act.label,
                                 "builtin": key})
        self._clear()
        self._log(f"# {act.desc}", "desc")
        self._cancel = threading.Event()
        self._set_busy(True)
        self.run_status.configure(text=f"running: {act.label}…")

        def worker():
            try:
                from aya.core import interfaces
                if key == "segmentation":
                    lines = interfaces.segmentation_lines()
                elif key == "subnets":
                    subs = interfaces.discovered_subnets(private_only=False)
                    lines = ["Reachable subnets:"] + [f"  • {s}" for s in subs] \
                        or ["No subnets detected."]
                else:
                    lines = [f"Unknown built-in action: {key}"]
                for ln in lines:
                    self._queue.put(("line", ln))
            except Exception as e:  # pragma: no cover
                self._queue.put(("err", str(e)))
            finally:
                self._queue.put(("done", None))

        threading.Thread(target=worker, daemon=True).start()
        self.after(80, self._drain)

    def _drain(self):
        try:
            while True:
                kind, payload = self._queue.get_nowait()
                if kind == "line":
                    self._log(payload, "info")
                elif kind == "missing":
                    self._log(f"'{self.tool.binary}' is not installed.", "err")
                    self._install_help()
                elif kind == "err":
                    self._log(f"Error: {payload}", "err")
                elif kind == "done":
                    self._set_busy(False)
                    self.run_status.configure(text="done")
                    return
        except queue.Empty:
            pass
        self.after(80, self._drain)

    def _set_busy(self, busy):
        self._busy = busy
        self.stop_btn.configure(state="normal" if busy else "disabled")
        for b in self._btns:
            b.configure(state="disabled" if busy else "normal")

    def _stop(self):
        self._cancel.set()
        self.run_status.configure(text="stopping…")

    def _install_tool(self):
        """One-click install via the OS package manager, in a terminal window."""
        if _resolve(self.tool) is not None:
            self._log(f"{self.tool.name} is already installed.", "ok")
            return
        cmd = install_command(self.tool)
        if not cmd:
            self._log(f"No automatic installer for {self.tool.name} on this OS — "
                      "it's commercial or manual. See ℹ Install help.", "warn")
            self._install_help()
            return
        ws = self.app.workspace
        if ws is not None:
            ws.audit.log("tool_install", module=f"tool.{self.tool.id}",
                         detail={"tool": self.tool.name, "cmd": " ".join(cmd)})
        self._log(f"# Installing {self.tool.name} via your package manager", "desc")
        self._log(f"$ {' '.join(cmd)}", "cmd")
        try:
            _open_in_terminal(cmd)
            self._log("Installer launched in a terminal window — follow its prompts "
                      "(you may be asked for your password), then re-check the status.",
                      "ok")
        except Exception as e:
            self._log(f"Could not start the installer: {e}", "err")
            self._install_help()

    def _install_help(self):
        self._log(f"Install {self.tool.name}:", "warn")
        if self.tool.install:
            self._log("  " + self.tool.install, "info")
        if self.tool.website:
            self._log("  Docs: " + self.tool.website, "info")

    # -- console ----------------------------------------------------------
    def _log(self, msg, level="info"):
        self.console.configure(state="normal")
        self.console.insert("end", msg + "\n", level)
        self.console.see("end")
        self.console.configure(state="disabled")

    def _clear(self):
        self.console.configure(state="normal")
        self.console.delete("1.0", "end")
        self.console.configure(state="disabled")


class CategoryView(ttk.Frame):
    """Left list of the category's tools + right ToolPanel for the selected one."""

    def __init__(self, master, app, tools, theme="red", help_key=None):
        super().__init__(master)
        self.app = app
        self.tools = tools
        self.theme = theme
        self.help_key = help_key
        self.c = palette(theme)
        self._panels: dict[int, ToolPanel] = {}
        self._build()

    def _build(self):
        # Top-right "?" help for this category.
        if self.help_key and hasattr(self.app, "show_help"):
            bar = ttk.Frame(self)
            bar.pack(side="top", fill="x")
            ttk.Button(bar, text="?  Help", style="Ghost.TButton", width=8,
                       command=lambda: self.app.show_help(self.help_key)).pack(
                       side="right", padx=6, pady=2)
        paned = ttk.PanedWindow(self, orient="horizontal")
        paned.pack(fill="both", expand=True)
        left = ttk.Frame(paned, width=210)
        self.right = ttk.Frame(paned)
        paned.add(left, weight=0)
        paned.add(self.right, weight=1)

        self.lb = tk.Listbox(left, bg=self.c["panel"], fg=self.c["fg"],
                             selectbackground=self.c["accent"], relief="flat",
                             highlightthickness=0, font=("Segoe UI", 10),
                             activestyle="none")
        self.lb.pack(fill="both", expand=True, padx=6, pady=6)
        for t in self.tools:
            self.lb.insert("end", "  " + t.name)
        self.lb.bind("<<ListboxSelect>>", self._show)
        self.lb.selection_set(0)
        self.after(60, self._show)

    def _show(self, _evt=None):
        sel = self.lb.curselection()
        idx = sel[0] if sel else 0
        for p in self._panels.values():
            p.pack_forget()
        if idx not in self._panels:
            self._panels[idx] = ToolPanel(self.right, self.app, self.tools[idx],
                                          self.theme)
        self._panels[idx].pack(fill="both", expand=True)


def build_toolkit(parent, app, theme="red") -> ttk.Notebook:
    """A nested notebook with one tab per tool category."""
    nb = ttk.Notebook(parent)
    by_cat = tools_by_category()
    from aya.tools import CATEGORIES
    for cat in CATEGORIES:
        tools = by_cat.get(cat, [])
        if not tools:
            continue
        nb.add(CategoryView(nb, app, tools, theme, help_key=cat), text=cat)
    return nb
