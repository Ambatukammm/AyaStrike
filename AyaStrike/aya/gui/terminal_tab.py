"""Terminal tab — real interactive shells plus a clickable command cheat sheet.

Right side: one or more live shell sessions (cmd.exe on Windows, your $SHELL on
Linux/macOS). Type any command and run it like a normal terminal — every CLI
tool works. Open as many terminals as you like; each is its own shell process.

Left side: a cheat sheet of every tool in the catalog. Click a tool to open its
command list (several can be open at once; close them again any time). Click a
command to drop it into the active terminal's input, ready to edit and run.
"""

from __future__ import annotations

import os
import platform
import queue
import subprocess
import threading
import tkinter as tk
from tkinter import ttk

from aya.gui.theme import palette
from aya.tools import TOOLS, CATEGORIES, template_to_str, tools_by_category

_IS_WIN = platform.system() == "Windows"
# Run the piped shell windowless on Windows — its I/O goes to the in-app console,
# so a separate cmd.exe window must never pop up.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if _IS_WIN else 0


def _shell_cmd() -> list[str]:
    if _IS_WIN:
        return [os.environ.get("COMSPEC", "cmd.exe")]
    return [os.environ.get("SHELL", "/bin/bash")]


class ShellSession(ttk.Frame):
    """One live, interactive shell: output view + input line, backed by a real
    shell subprocess with its stdout/stderr streamed in."""

    _count = 0

    def __init__(self, master, app, on_close=None):
        super().__init__(master, style="Panel.TFrame")
        self.app = app
        self.on_close = on_close
        ShellSession._count += 1
        self.index = ShellSession._count
        self.title = f"Terminal {self.index}"
        self.c = palette(app.theme_name)
        self._q: "queue.Queue" = queue.Queue()
        self.proc: subprocess.Popen | None = None
        self._history: list[str] = []
        self._hist = 0
        self._build()
        self._start()
        self.after(60, self._drain)

    # -- UI ---------------------------------------------------------------
    def _build(self):
        bar = ttk.Frame(self, style="Panel.TFrame")
        bar.pack(fill="x")
        self.cwd_label = ttk.Label(bar, text="", style="PanelMuted.TLabel")
        self.cwd_label.pack(side="left", padx=6)
        ttk.Button(bar, text="✕ Close", style="Ghost.TButton",
                   command=self._close).pack(side="right", padx=2)
        ttk.Button(bar, text="⟳ Reset", style="Ghost.TButton",
                   command=self._reset).pack(side="right")
        ttk.Button(bar, text="📋 Copy", style="Ghost.TButton",
                   command=self._copy).pack(side="right", padx=2)
        ttk.Button(bar, text="Clear", style="Ghost.TButton",
                   command=self._clear).pack(side="right", padx=2)

        self.out = tk.Text(self, bg="#070709", fg="#e6e6ea", relief="flat",
                           insertbackground="#e6e6ea", font=("Consolas", 10),
                           wrap="char", borderwidth=0, padx=8, pady=6)
        self.out.pack(fill="both", expand=True, padx=2, pady=(2, 0))
        self.out.tag_configure("prompt", foreground=self.c["accent2"])
        self.out.tag_configure("err", foreground=self.c["err"])
        self.out.tag_configure("sys", foreground=self.c["muted"])
        self.out.configure(state="disabled")

        inbar = ttk.Frame(self, style="Panel.TFrame")
        inbar.pack(fill="x", pady=2)
        ttk.Label(inbar, text="❯", style="H2.TLabel").pack(side="left", padx=(6, 4))
        self.entry = ttk.Entry(inbar, font=("Consolas", 10))
        self.entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.entry.bind("<Return>", self._send)
        self.entry.bind("<Up>", self._hist_up)
        self.entry.bind("<Down>", self._hist_down)
        ttk.Button(inbar, text="Run", style="Accent.TButton",
                   command=self._send).pack(side="left", padx=(0, 6))

    def insert_command(self, text: str):
        """Drop a command from the cheat sheet into the input (don't run it)."""
        self.entry.delete(0, "end")
        self.entry.insert(0, text)
        self.entry.focus_set()
        self.entry.icursor("end")

    # -- shell process ----------------------------------------------------
    def _start(self):
        cwd = os.path.expanduser("~")
        ws = getattr(self.app, "workspace", None)
        if ws is not None:
            try:
                cwd = str(ws.root)
            except Exception:
                pass
        self.cwd_label.configure(text=f"{self.title}  ·  {cwd}")
        try:
            self.proc = subprocess.Popen(
                _shell_cmd(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, bufsize=1, cwd=cwd,
                universal_newlines=True, creationflags=_NO_WINDOW)
        except Exception as e:
            self._write(f"[could not start shell: {e}]\n", "err")
            return
        threading.Thread(target=self._reader, daemon=True).start()
        # Quieten the interactive prompt so output reads cleanly; we echo the
        # user's own commands ourselves.
        if _IS_WIN:
            self._raw("prompt $S")
        else:
            self._raw("PS1=''")
        self._write("Interactive shell ready. Type any command and press Enter "
                    "(↑/↓ for history).\n", "sys")

    def _reader(self):
        try:
            assert self.proc and self.proc.stdout
            for line in self.proc.stdout:
                self._q.put(line)
        except Exception:
            pass
        finally:
            self._q.put(None)

    def _raw(self, cmd: str):
        if self.proc and self.proc.stdin:
            try:
                self.proc.stdin.write(cmd + "\n")
                self.proc.stdin.flush()
            except Exception:
                pass

    def _send(self, _evt=None):
        cmd = self.entry.get()
        if not cmd.strip():
            return
        self._history.append(cmd)
        self._hist = len(self._history)
        self.entry.delete(0, "end")
        self._write(f"❯ {cmd}\n", "prompt")
        if self.proc is None or self.proc.poll() is not None:
            self._write("[shell is not running — press ⟳ Reset]\n", "err")
            return
        self._raw(cmd)

    def _drain(self):
        try:
            while True:
                item = self._q.get_nowait()
                if item is None:
                    self._write("\n[shell exited — press ⟳ Reset to start a new one]\n",
                                "sys")
                    continue
                self._write(item)
        except queue.Empty:
            pass
        if self.winfo_exists():
            self.after(60, self._drain)

    # -- history ----------------------------------------------------------
    def _hist_up(self, _evt=None):
        if self._history and self._hist > 0:
            self._hist -= 1
            self.entry.delete(0, "end")
            self.entry.insert(0, self._history[self._hist])
        return "break"

    def _hist_down(self, _evt=None):
        if self._history and self._hist < len(self._history) - 1:
            self._hist += 1
            self.entry.delete(0, "end")
            self.entry.insert(0, self._history[self._hist])
        else:
            self._hist = len(self._history)
            self.entry.delete(0, "end")
        return "break"

    # -- output helpers ---------------------------------------------------
    def _write(self, text, tag=None):
        self.out.configure(state="normal")
        self.out.insert("end", text, tag or ())
        self.out.see("end")
        self.out.configure(state="disabled")

    def _clear(self):
        self.out.configure(state="normal")
        self.out.delete("1.0", "end")
        self.out.configure(state="disabled")

    def _copy(self):
        """Copy the terminal output (or the selection, if any) to the clipboard."""
        try:
            text = self.out.get("sel.first", "sel.last")
        except tk.TclError:
            text = self.out.get("1.0", "end-1c")
        if not text:
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        try:
            self.app.status.configure(text="Terminal output copied to clipboard.")
        except Exception:
            pass

    # -- lifecycle --------------------------------------------------------
    def _reset(self):
        self._kill()
        self._clear()
        ShellSession._count += 0  # keep index
        self._start()

    def _kill(self):
        p, self.proc = self.proc, None
        if p and p.poll() is None:
            try:
                p.terminate()
            except Exception:
                pass

    def _close(self):
        self._kill()
        if self.on_close:
            self.on_close(self)


class CheatSheet(ttk.Frame):
    """Scrollable, collapsible list of every tool's commands. Click a command to
    send it to the active terminal."""

    def __init__(self, master, app, on_pick):
        super().__init__(master, style="Panel.TFrame")
        self.app = app
        self.on_pick = on_pick
        self.c = palette(app.theme_name)
        self._open: dict[str, ttk.Frame] = {}
        self._build()

    def _build(self):
        head = ttk.Frame(self, style="Panel.TFrame")
        head.pack(fill="x")
        ttk.Label(head, text="Cheat sheet", style="H2.TLabel").pack(side="left", padx=6)
        ttk.Button(head, text="Collapse all", style="Ghost.TButton",
                   command=self._collapse_all).pack(side="right", padx=4)
        ttk.Label(self, text="Click a tool to open its commands; click a command "
                  "to drop it in the terminal.", style="PanelMuted.TLabel",
                  wraplength=250).pack(anchor="w", padx=6, pady=(0, 4))

        canvas = tk.Canvas(self, bg=self.c["panel"], highlightthickness=0, bd=0,
                           width=260)
        sb = ttk.Scrollbar(self, orient="vertical", command=canvas.yview)
        self.inner = ttk.Frame(canvas, style="Panel.TFrame")
        self.inner.bind("<Configure>",
                        lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=self.inner, anchor="nw")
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
            ttk.Label(self.inner, text=cat.upper(), style="PanelMuted.TLabel",
                      font=("Segoe UI", 8, "bold")).pack(anchor="w", padx=6,
                                                         pady=(8, 2))
            for tool in tools:
                self._tool_row(tool)

    def _tool_row(self, tool):
        btn = ttk.Button(self.inner, text=f"▸  {tool.name}", style="Ghost.TButton")
        btn.configure(command=lambda t=tool, b=btn: self._toggle(t, b))
        btn.pack(fill="x", padx=4, pady=1)

    def _toggle(self, tool, btn):
        if tool.id in self._open:
            self._open.pop(tool.id).destroy()
            btn.configure(text=f"▸  {tool.name}")
            return
        body = ttk.Frame(self.inner, style="Panel.TFrame")
        body.pack(fill="x", padx=10, pady=(0, 4), after=btn)
        self._open[tool.id] = body
        btn.configure(text=f"▾  {tool.name}")
        shown = 0
        for act in tool.actions:
            if act.kind in ("note", "builtin"):
                continue
            cmd = template_to_str(act.template)
            ttk.Label(body, text=f"• {act.label}", style="PanelMuted.TLabel",
                      wraplength=230).pack(anchor="w")
            lbl = tk.Label(body, text=cmd, bg=self.c["panel"], fg=self.c["accent2"],
                           anchor="w", justify="left", wraplength=230,
                           font=("Consolas", 8), cursor="hand2")
            lbl.pack(anchor="w", padx=(8, 0), pady=(0, 3))
            lbl.bind("<Button-1>", lambda e, s=cmd: self.on_pick(s))
            lbl.bind("<Enter>", lambda e, w=lbl: w.configure(fg=self.c["accent"]))
            lbl.bind("<Leave>", lambda e, w=lbl: w.configure(fg=self.c["accent2"]))
            shown += 1
        if not shown:
            ttk.Label(body, text="(GUI/launch tool — no CLI commands)",
                      style="PanelMuted.TLabel").pack(anchor="w")

    def _collapse_all(self):
        for tid in list(self._open):
            self._open.pop(tid).destroy()
        for w in self.inner.winfo_children():
            if isinstance(w, ttk.Button):
                txt = w.cget("text")
                if txt.startswith("▾"):
                    w.configure(text="▸" + txt[1:])


class TerminalTab(ttk.Frame):
    """Cheat sheet (left) + a notebook of live terminals (right)."""

    def __init__(self, master, app):
        super().__init__(master)
        self.app = app
        self.c = palette(app.theme_name)
        self._sessions: list[ShellSession] = []
        self._build()

    def _build(self):
        paned = ttk.PanedWindow(self, orient="horizontal")
        paned.pack(fill="both", expand=True)
        left = CheatSheet(paned, self.app, self._pick)
        right = ttk.Frame(paned)
        paned.add(left, weight=0)
        paned.add(right, weight=1)

        bar = ttk.Frame(right)
        bar.pack(fill="x")
        ttk.Button(bar, text="➕ New terminal", style="Accent.TButton",
                   command=self.new_terminal).pack(side="left", padx=4, pady=4)
        ttk.Label(bar, text="Open as many terminals as you like — each is its own "
                  "shell.", style="Muted.TLabel").pack(side="left", padx=6)

        self.nb = ttk.Notebook(right)
        self.nb.pack(fill="both", expand=True, padx=2, pady=2)
        self.new_terminal()

    def new_terminal(self):
        sess = ShellSession(self.nb, self.app, on_close=self._close_session)
        self._sessions.append(sess)
        self.nb.add(sess, text=sess.title)
        self.nb.select(sess)

    def _close_session(self, sess):
        try:
            self.nb.forget(sess)
        except Exception:
            pass
        if sess in self._sessions:
            self._sessions.remove(sess)
        sess.destroy()
        if not self._sessions:          # always keep at least one terminal
            self.new_terminal()

    def _pick(self, command: str):
        """Send a cheat-sheet command to the currently selected terminal."""
        cur = self.nb.select()
        if not cur:
            self.new_terminal()
            cur = self.nb.select()
        sess = self.nb.nametowidget(cur)
        if isinstance(sess, ShellSession):
            sess.insert_command(command)

    def shutdown(self):
        for s in list(self._sessions):
            s._kill()
