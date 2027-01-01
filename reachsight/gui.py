"""ReachSight app window (Tkinter, part of Python's standard library)."""
import os
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__, ai, findings, load

THEMES = {
    "dark": dict(BG="#0d1218", CARD="#141b23", LINE="#243040", INK="#eef6f4", MUTE="#93a1ad", ACC="#2ee6c5",
                 RED="#ff6b6b", AMB="#ffc35c", BLU="#7ab8ff", SEL="#1d3b39", ONACC="#06211c", ACC2="#5ff0d6",
                 GREEN="#4fd18b"),
    "light": dict(BG="#f4f6f8", CARD="#ffffff", LINE="#d3dbe3", INK="#14202b", MUTE="#5b6975", ACC="#0a8f7a",
                  RED="#c62828", AMB="#a15c00", BLU="#1f5fbf", SEL="#d5f0ea", ONACC="#ffffff", ACC2="#0bb89c",
                  GREEN="#1b7f3b"),
}
PREF = os.path.join(os.path.expanduser("~"), ".reachsight-theme")


def set_theme(name):
    g = globals()
    g.update(THEMES[name])
    g["THEME"] = name


def _saved_theme():
    try:
        with open(PREF, encoding="utf-8") as fh:
            name = fh.read().strip()
        return name if name in THEMES else "dark"
    except OSError:
        return "dark"


set_theme("dark")
HERE = os.path.dirname(os.path.abspath(__file__))
FONT = ("Segoe UI", 10)
LIMITS = findings.LIMITS


class App:
    def __init__(self, root):
        self.root, self.paths, self.result = root, [], None
        root.title(f"ReachSight {__version__}")
        root.configure(bg=BG)
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        root.geometry(f"{min(1280, sw - 40)}x{min(820, sh - 90)}+10+10")   # never bigger than the screen
        root.minsize(min(980, sw - 40), min(600, sh - 90))
        try:
            self.logo = tk.PhotoImage(file=os.path.join(HERE, "logo.png")).subsample(9, 9)
            root.iconphoto(True, tk.PhotoImage(file=os.path.join(HERE, "logo.png")))
        except tk.TclError:
            self.logo = None
        set_theme(_saved_theme())
        root.configure(bg=BG)
        self.style()
        self.build()

    def toggle_theme(self):
        """Light or dark: everything is drawn again in the other colours, and the choice is remembered."""
        set_theme("light" if THEME == "dark" else "dark")
        try:
            with open(PREF, "w", encoding="utf-8") as fh:
                fh.write(THEME)
        except OSError:
            pass
        tab = self.nb.index(self.nb.select()) if getattr(self, "nb", None) else 0
        for w in self.root.winfo_children():
            w.destroy()
        self.root.configure(bg=BG)
        self.style()
        self.build()
        self.root.update_idletasks()   # lay the window out first, so the path boxes get the full width
        if self.result:
            self.done(self.paths, self.label, self.result, None)
        self.nb.select(tab)

    def style(self):
        s = ttk.Style(self.root)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=INK, fieldbackground=CARD, font=FONT, bordercolor=LINE)
        s.configure("TButton", background=CARD, foreground=INK, padding=(10, 5), borderwidth=1)
        s.map("TButton", background=[("active", LINE)])
        s.configure("Accent.TButton", background=ACC, foreground=ONACC, font=(FONT[0], 10, "bold"))
        s.map("Accent.TButton", background=[("active", ACC2)])
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=CARD, foreground=MUTE, padding=(12, 7))
        s.map("TNotebook.Tab", background=[("selected", LINE)], foreground=[("selected", INK)])
        s.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=INK, rowheight=28, borderwidth=0)
        s.configure("Treeview.Heading", background=BG, foreground=MUTE, font=(FONT[0], 9, "bold"), relief="flat")
        s.map("Treeview", background=[("selected", SEL)], foreground=[("selected", INK)])
        s.configure("TCombobox", fieldbackground=CARD, background=CARD, foreground=INK, arrowcolor=INK)
        s.map("TCombobox", fieldbackground=[("readonly", CARD)], foreground=[("readonly", INK)],
              selectbackground=[("readonly", CARD)], selectforeground=[("readonly", INK)])
        self.root.option_add("*TCombobox*Listbox.background", CARD)
        self.root.option_add("*TCombobox*Listbox.foreground", INK)
        s.configure("TRadiobutton", background=CARD, foreground=INK, indicatorbackground=CARD,
                    indicatorforeground=CARD, indicatorrelief="flat", indicatormargin=(0, 0, 8, 0))
        s.map("TRadiobutton", indicatorbackground=[("selected", ACC), ("disabled", LINE)],
              background=[("active", CARD)], foreground=[("disabled", MUTE)])
        s.configure("TCheckbutton", background=BG, foreground=INK)

    def build(self):
        top = tk.Frame(self.root, bg=BG)
        top.pack(fill="x", padx=18, pady=(14, 6))
        if self.logo:
            tk.Label(top, image=self.logo, bg=BG).pack(side="left")
        name = tk.Frame(top, bg=BG)
        name.pack(side="left", padx=(10, 4))
        tk.Label(name, text="ReachSight", bg=BG, fg=INK, font=(FONT[0], 18, "bold")).pack(anchor="w")
        tk.Label(name, text="AWS · Azure · Google Cloud", bg=BG, fg=MUTE,
                 font=(FONT[0], 9)).pack(anchor="w")
        for txt, cmd, st in (("Ask AI", self.ask, "TButton"), ("Prove…", self.prove, "TButton"),
                             ("Save…", self.save, "TButton"), ("Demo", self.demo, "TButton"),
                             ("Open…", self.open, "TButton"), ("Connect…", self.connect, "Accent.TButton"),
                             ("Help", self.help, "TButton"),
                             ("Light" if THEME == "dark" else "Dark", self.toggle_theme, "TButton")):
            if not _has(cmd):
                continue   # a one-file copy leaves out Ask, Prove and the demo data
            ttk.Button(top, text=txt, command=cmd, style=st, width=-len(txt)).pack(side="right", padx=2)

        self.tiles = tk.Frame(self.root, bg=BG)
        self.tiles.pack(fill="x", padx=18, pady=6)
        self.tile_vars = []
        for label, col in (("public addresses", INK), ("servers open to internet", RED), ("of them AI", ACC),
                           ("managed AI open", RED), ("cloud services open", RED), ("can't tell", BLU)):
            f = tk.Frame(self.tiles, bg=CARD, highlightbackground=LINE, highlightthickness=1)
            f.pack(side="left", fill="x", expand=True, padx=4)
            v = tk.StringVar(value="–")
            tk.Label(f, textvariable=v, bg=CARD, fg=col, font=(FONT[0], 22, "bold")).pack(anchor="w", padx=14, pady=(8, 0))
            tk.Label(f, text=label, bg=CARD, fg=MUTE, font=FONT).pack(anchor="w", padx=14, pady=(0, 10))
            self.tile_vars.append(v)

        nb = ttk.Notebook(self.root)
        nb.pack(fill="both", expand=True, padx=18, pady=(6, 4))
        self.nb = nb
        pane = tk.PanedWindow(nb, orient="vertical", bg=BG, sashwidth=6, bd=0)
        self.guide = tk.Label(self.root, text="", bg=SEL, fg=INK, font=FONT, justify="left", anchor="w", wraplength=1180,
                              padx=14, pady=8, cursor="hand2")
        self.guide.bind("<Button-1>", lambda _e: self.guide.pack_forget())
        cols = ("status", "ai", "public", "target", "ports", "from")
        holder = tk.Frame(pane, bg=CARD)
        self.tree = ttk.Treeview(holder, columns=cols, show="headings", selectmode="browse")
        ysb = ttk.Scrollbar(holder, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=ysb.set)
        ysb.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        for c, w, t in zip(cols, (100, 250, 140, 280, 120, 200),
                           ("Status", "AI", "Public address", "Reaches", "Ports", "From")):
            self.tree.heading(c, text=t)
            self.tree.column(c, width=w, anchor="w")
        self.tree.tag_configure("reachable", foreground=RED)
        self.tree.tag_configure("restricted", foreground=AMB)
        self.tree.tag_configure("unknown", foreground=BLU)
        self.tree.bind("<<TreeviewSelect>>", self.show)
        self.detail = tk.Text(pane, bg=CARD, fg=INK, insertbackground=INK, relief="flat", wrap="word",
                              font=("Consolas", 10), padx=12, pady=10, height=10)
        self.detail.tag_configure("h", foreground=ACC, font=(FONT[0], 11, "bold"))
        self.detail.tag_configure("m", foreground=MUTE)
        pane.add(holder, stretch="always", minsize=120)
        pane.add(self.detail, height=320, minsize=140)
        nb.add(pane, text="Open to the internet")
        self.outbound = self.text_tab("Outbound (AI)")
        self.managed = self.text_tab("Managed AI")
        self.services_tab()
        self.warn = self.text_tab("Can't tell")
        lim = self.text_tab("What it can't see")
        self.put(lim, *[(ln + "\n", "h") if ln and not ln.startswith(" ") else ln + "\n" for ln in LIMITS.splitlines()])

        self.status = tk.StringVar(value="Start: Connect… reads your cloud (AWS, Azure or Google Cloud) with the login you "
                                         "already have. Or open something read before, or try the Demo. Help explains it all.")
        tk.Label(self.root, textvariable=self.status, bg=BG, fg=MUTE, font=FONT, anchor="w").pack(fill="x", padx=20, pady=(0, 8))

    def show_guide(self, label):
        """On the demo, a short 'what am I looking at' line above the tabs; gone for a real export."""
        if label and "demo" in label:
            self.guide.configure(text=DEMO_GUIDE)
            self.guide.pack(fill="x", padx=18, pady=(0, 4), before=self.nb)
        else:
            self.guide.pack_forget()

    def help(self):
        win = tk.Toplevel(self.root, bg=CARD)
        win.title("Help")
        win.geometry("760x620")
        t = tk.Text(win, bg=CARD, fg=INK, relief="flat", wrap="word", font=FONT, padx=18, pady=14)
        t.tag_configure("h", foreground=ACC, font=(FONT[0], 12, "bold"))
        t.tag_configure("m", foreground=MUTE)
        t.tag_configure("c", font=("Consolas", 10), foreground=INK)
        sb = ttk.Scrollbar(win, orient="vertical", command=t.yview)
        t.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        t.pack(fill="both", expand=True)
        for line in HELP.strip("\n").splitlines():
            if line.startswith("# "):
                t.insert("end", line[2:] + "\n", "h")
            elif line.startswith("    "):
                t.insert("end", line + "\n", "c")
            else:
                t.insert("end", line + "\n")
        t.configure(state="disabled")

    def connect(self):
        """Read a cloud from here, with the command-line login the person already has. Read-only, nothing typed in."""
        import shutil
        win = tk.Toplevel(self.root, bg=CARD)
        win.title("Connect to a cloud (read-only)")
        win.transient(self.root)
        win.geometry("720x560")
        tk.Label(win, text="Read a cloud's network settings", bg=CARD, fg=INK, font=(FONT[0], 12, "bold")).pack(
            anchor="w", padx=18, pady=(14, 2))
        tk.Label(win, text="Uses the cloud's own command-line tool and the login you already have. Nothing is changed "
                 "and no password or key is typed here.", bg=CARD, fg=MUTE, font=FONT, wraplength=680,
                 justify="left").pack(anchor="w", padx=18)
        cloud = tk.StringVar(value="azure")
        row = tk.Frame(win, bg=CARD)
        row.pack(fill="x", padx=18, pady=10)
        for key, name in (("aws", "AWS"), ("azure", "Azure"), ("gcp", "Google Cloud")):
            ok = _exporter(key)
            tk.Radiobutton(row, text=f"  {name}  ", value=key, variable=cloud, indicatoron=0, width=14, bg=CARD, fg=INK,
                           selectcolor=SEL, activebackground=LINE, activeforeground=INK, disabledforeground=MUTE,
                           relief="flat", offrelief="flat", bd=1, highlightthickness=1, highlightbackground=LINE,
                           font=FONT, pady=4, state="normal" if ok else "disabled",
                           command=lambda: refresh()).pack(side="left", padx=(0, 6))
        what = tk.Label(win, text="", bg=CARD, fg=INK, font=FONT, anchor="w", justify="left", wraplength=680)
        what.pack(anchor="w", padx=18)
        val = tk.StringVar()
        ent = ttk.Entry(win, textvariable=val, width=70)
        ent.pack(anchor="w", padx=18, pady=(4, 0))
        hint = tk.Label(win, text="", bg=CARD, fg=MUTE, font=(FONT[0], 9), anchor="w", justify="left", wraplength=680)
        hint.pack(anchor="w", padx=18, pady=(2, 8))
        bar = tk.Frame(win, bg=CARD)
        bar.pack(side="bottom", fill="x", padx=18, pady=10)   # the buttons first, so they always show
        log = tk.Text(win, bg=BG, fg=INK, relief="flat", font=("Consolas", 9), height=14, padx=10, pady=8)
        log.pack(fill="both", expand=True, padx=18)
        log.insert("end", "What it reads appears here, line by line. When it finishes, the result opens by itself.\n")
        start = ttk.Button(bar, text="Read", style="Accent.TButton")
        start.pack(side="right")
        ttk.Button(bar, text="Close", command=win.destroy).pack(side="right", padx=6)
        tools = {"azure": "az", "aws": "aws", "gcp": "gcloud"}
        asks = {"azure": ("Subscriptions (names or ids, comma separated). Leave empty for every subscription you can see.",
                          "Needs: Azure CLI, then 'az login' once in a terminal. Reader role is enough."),
                "aws": ("Regions (comma separated), for example: us-east-1, eu-west-1",
                        "Needs: AWS CLI, then 'aws configure' or 'aws sso login'. Read-only access is enough."),
                "gcp": ("Projects (ids, comma separated)",
                        "Needs: Google Cloud CLI, then 'gcloud auth login'. Viewer role is enough.")}

        def say(line):
            log.insert("end", line)
            log.see("end")

        def refresh():
            c = cloud.get()
            what.configure(text=asks[c][0])
            missing = not (shutil.which(tools[c]) or shutil.which(tools[c] + ".cmd"))
            hint.configure(text=asks[c][1] + ("\n" + f"'{tools[c]}' was not found on this computer: install it first."
                                               if missing else ""), fg=RED if missing else MUTE)
            val.set("")

        def go():
            c = cloud.get()
            items = [x.strip() for x in val.get().split(",") if x.strip()]
            if c != "azure" and not items:
                messagebox.showinfo("Connect", asks[c][0], parent=win)
                return
            flag = {"azure": "--subscription", "aws": "--region", "gcp": "--project"}[c]
            name = "-".join(items)[:60] if items else "all-subscriptions"
            folder = _data_folder(c, name)
            argv = ["--out", folder] + [x for it in items for x in (flag, it)]
            start.configure(state="disabled")
            log.delete("1.0", "end")
            say(STEPS[c] + f"\nSaving to: {folder}\n\n")
            import queue
            q = queue.Queue()

            class Out:
                def write(self, t):
                    q.put(t)

                def flush(self):
                    pass

            def work():
                import contextlib
                import importlib
                code = 1
                try:
                    with contextlib.redirect_stdout(Out()), contextlib.redirect_stderr(Out()):
                        code = importlib.import_module(f"{__package__}.export.{c}").main(argv) or 0
                except SystemExit as e:
                    q.put(f"\n{e.code if isinstance(e.code, str) else 'stopped'}\n")
                except Exception as e:   # shown, never a crash
                    q.put(f"\nCould not read: {e}\n")
                q.put(("done", code))

            def pump():
                while not q.empty():
                    m = q.get()
                    if isinstance(m, tuple):
                        start.configure(state="normal")
                        why = plain_error(log.get("1.0", "end"), only_known=True)
                        if why:
                            say("\n" + "=" * 60 + "\nWHAT WENT WRONG, IN PLAIN WORDS\n" + why + "\n")
                        elif m[1] == 0:
                            say("\nReading finished. Checking every path now; the result opens in the main window.\n")
                            self.run([folder])
                        else:
                            say("\nNot finished: see the message above. Nothing was changed in your cloud.\n")
                        return
                    say(m)
                win.after(150, pump)
            threading.Thread(target=work, daemon=True).start()
            pump()

        start.configure(command=go)
        refresh()

    def services_tab(self):
        """Cloud services as a table with a filter, so hundreds of private ones do not bury the open ones."""
        box = tk.Frame(self.nb, bg=CARD)
        self.services = tk.Text(box, bg=CARD, fg=INK, relief="flat", wrap="word", font=FONT, padx=16, pady=10, height=10)
        self.services.tag_configure("h", foreground=ACC, font=(FONT[0], 11, "bold"))
        self.services.tag_configure("bad", foreground=RED, font=(FONT[0], 10, "bold"))
        self.services.tag_configure("m", foreground=MUTE)
        self.services.pack(fill="x")
        bar = tk.Frame(box, bg=CARD)
        bar.pack(fill="x", padx=14, pady=(0, 6))
        tk.Label(bar, text="Show:", bg=CARD, fg=MUTE, font=FONT).pack(side="left")
        self.svc_filter = tk.StringVar(value=SHOW[0])
        cb = ttk.Combobox(bar, textvariable=self.svc_filter, values=SHOW, state="readonly", width=34)
        cb.pack(side="left", padx=6)
        cb.bind("<<ComboboxSelected>>", lambda _e: self.fill_services())
        self.svc_count = tk.StringVar()
        tk.Label(bar, textvariable=self.svc_count, bg=CARD, fg=MUTE, font=FONT).pack(side="left", padx=8)
        cols = ("state", "name", "service", "from", "notes")
        self.svc_tree = ttk.Treeview(box, columns=cols, show="headings")
        for c, w, t in zip(cols, (110, 260, 150, 260, 420), ("State", "Name", "Service", "Reachable from", "Notes")):
            self.svc_tree.heading(c, text=t)
            self.svc_tree.column(c, width=w, anchor="w")
        for st, col in (("open", RED), ("restricted", AMB), ("unknown", BLU), ("private", MUTE)):
            self.svc_tree.tag_configure(st, foreground=col)
        sb = ttk.Scrollbar(box, orient="vertical", command=self.svc_tree.yview)
        self.svc_tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.svc_tree.pack(fill="both", expand=True, padx=(14, 0), pady=(0, 10))
        self.svc_items = []
        self.nb.add(box, text="Cloud services")

    def fill_services(self):
        want = WANT[SHOW.index(self.svc_filter.get())]
        order = {"open": 0, "unknown": 1, "restricted": 2, "private": 3}
        rows = [m for m in self.svc_items if m.get("public") in want]
        rows.sort(key=lambda m: (order.get(m.get("public"), 4), m.get("service") not in RISKY, m.get("service"),
                                 m.get("name")))
        self.svc_tree.delete(*self.svc_tree.get_children())
        for m in rows:
            st = m.get("public")
            self.svc_tree.insert("", "end", tags=(st,), values=(str(st).upper(), m.get("name"), m.get("service"),
                                                                 m.get("from"), "; ".join(m.get("reasons") or [])))
        self.svc_count.set(f"{len(rows)} of {len(self.svc_items)} services")

    def text_tab(self, name):
        t = tk.Text(self.nb, bg=CARD, fg=INK, relief="flat", wrap="word", font=FONT, padx=16, pady=12)
        t.tag_configure("h", foreground=ACC, font=(FONT[0], 11, "bold"))
        t.tag_configure("bad", foreground=RED, font=(FONT[0], 10, "bold"))
        t.tag_configure("amb", foreground=AMB, font=(FONT[0], 10, "bold"))
        t.tag_configure("m", foreground=MUTE)
        self.nb.add(t, text=name)
        return t

    @staticmethod
    def put(t, *parts):
        t.configure(state="normal")
        t.delete("1.0", "end")
        for p in parts:
            if isinstance(p, tk.Widget):  # a drawing inside the text, such as the path boxes
                t.window_create("end", window=p, padx=12, pady=4)
            elif isinstance(p, tuple):
                t.insert("end", p[0], p[1])
            else:
                t.insert("end", p)
        t.configure(state="disabled")

    # ---- actions --------------------------------------------------------------------------------
    def open(self):
        """A folder an export wrote, or one file: a .zip of that folder (from a browser shell) or a Terraform plan."""
        here = os.path.join(os.getcwd(), "reachsight-data")
        start = here if os.path.isdir(here) else None

        def folder():
            d = filedialog.askdirectory(title="Export folder (AWS, Azure or Google Cloud)", initialdir=start)
            if d:
                self.run([d])

        def file():
            f = filedialog.askopenfilename(title="Export zip, or a Terraform plan (.json)", initialdir=start,
                                           filetypes=[("Export zip or JSON", "*.zip *.json"), ("All files", "*.*")])
            if f:
                self.run([f], os.path.basename(f))
        m = tk.Menu(self.root, tearoff=0, font=FONT)
        m.add_command(label="A folder…   (what Connect or the command saved)", command=folder)
        m.add_command(label="A file…   (a .zip from the browser shell, or a Terraform plan)", command=file)
        w = self.root.focus_get() if isinstance(self.root.focus_get(), ttk.Button) else self.root
        m.tk_popup(w.winfo_rootx(), w.winfo_rooty() + w.winfo_height())

    def demo(self):
        self.run(load.demo_paths(), "built-in demo (AWS · Azure · Google Cloud)")

    def run(self, paths, label=None):
        self.status.set("Reading and checking every path…")
        self.root.config(cursor="watch")

        def work():
            from .__main__ import analyse
            try:
                res = analyse(paths)
                err = None
            except Exception as e:  # shown to the person, never a crash
                res, err = None, e
            self.root.after(0, lambda: self.done(paths, label, res, err))
        threading.Thread(target=work, daemon=True).start()

    def done(self, paths, label, res, err):
        self.root.config(cursor="")
        if err:
            self.status.set("Could not read that export.")
            messagebox.showerror("ReachSight", plain_error(str(err)))
            return
        self.paths, self.label, self.result = paths, label, res
        topo, regions, warnings, _ = res
        fs = findings.build(topo, regions)
        self.fs = fs
        reach = [f for f in fs if f.status != "blocked"]
        reached = {f.entry for f in reach}
        unknown = [f for f in fs if f.status == "blocked" and f.unknown and f.entry not in reached]
        managed = findings.ai_managed(topo)
        services = findings.paas(topo)
        vals = (len(topo.public), len({f.target for f in reach}), len({f.target for f in reach if f.ai}),
                sum(m.get("public") == "open" for m in managed), sum(m.get("public") == "open" for m in services),
                len(unknown))
        for v, n in zip(self.tile_vars, vals):
            v.set(str(n))
        self.tree.delete(*self.tree.get_children())
        self.rows = {}
        for f in reach + unknown:
            st = "unknown" if f.status == "blocked" else f.status
            iid = self.tree.insert("", "end", tags=(st,), values=(
                st.upper(), ai.KINDS[f.ai] if getattr(f, "ai", None) else "", f.entry,
                getattr(f, "asset_name", "") or getattr(f, "target_name", "") or "(cannot be decided)", getattr(f, "ports", ""), getattr(f, "sources", "")))
            self.rows[iid] = f
        kids = self.tree.get_children()
        if kids:
            self.tree.selection_set(kids[0])
        else:
            self.put(self.detail, ("Nothing here is open to the internet.\n", "h"),
                     ("No server can be reached from the internet through every gate. Check the Cloud services and "
                      "Can't tell tabs too.", "m"))
        self.show_guide(label)
        parts = [("AI services the cloud runs for you (SageMaker, Azure OpenAI, Vertex AI and others). They have no "
                  "server or firewall of their own, so the only gate is the service's own public-access setting. "
                  "OPEN means anyone on the internet can call it.\n\n", "m")]
        order = {"open": 0, "restricted": 1, "private": 2}
        for m in sorted(managed, key=lambda m: (order.get(m.get("public"), 3), m.get("name"))):
            st = m.get("public")
            parts += [(f"{str(st).upper():<12}", {"open": "bad", "restricted": "amb"}.get(st, "h")),
                      (f"{m.get('name')}", "h"), f"   {m.get('service')}\n   reachable from: {m.get('from')}\n",
                      ("   " + "; ".join(m.get("reasons") or []) + "\n\n", "m")]
        self.put(self.managed, *(parts if managed else [("No managed AI services in this export.", "m")]))
        self.put(self.services, *services_text(services))
        self.svc_items = services
        self.fill_services()
        from . import egress
        eg = egress.get(topo, regions)
        out = [("Where AI workloads can send data. If one is tricked (for example by prompt injection), "
                "this is where it could send your data.\n", "m"),
               ("UNKNOWN means its outbound traffic is sent to a firewall or gateway whose rules are not in the cloud "
                "settings (often a central firewall in the hub), so ReachSight cannot tell whether it gets out. That is "
                "common in company networks and usually means 'it goes through the firewall': check that firewall's "
                "rules for these servers.\n\n", "m")]
        tag = {"anywhere": "bad", "limited": "amb", "named": "amb", "unknown": "h", "none": "h", "skipped": "m"}
        groups = {}   # servers with the same answer are listed together, so 50 AI servers stay one screen
        for x in [x for x in eg if x.ai]:
            how = f" via {', '.join(x.how)}" if x.how else ""
            named = tuple(f"firewall {n['firewall']} also allows these names on {n['ports']}: {', '.join(n['names'][:8])}"
                          for n in x.named)
            groups.setdefault((x.word, x.text + how, named), []).append(f"{x.name} ({x.ip})")
        rank = {"anywhere": 0, "named": 1, "limited": 2, "unknown": 3, "skipped": 4, "none": 5}
        for (word, text, named), who in sorted(groups.items(), key=lambda g: (rank.get(g[0][0], 9), -len(g[1]))):
            out += [(f"{word.upper():<10}", tag.get(word, "h")), (f"{len(who)} server{'s' if len(who) != 1 else ''}", "h"),
                    f": {text}\n"]
            out += [f"   {n}\n" for n in named]
            out += [("   " + ", ".join(who[:40]) + (f" and {len(who) - 40} more" if len(who) > 40 else "") + "\n\n", "m")]
        others = sorted({x.name for x in eg if not x.ai and x.word == "anywhere"})
        if others:
            out.append((f"{len(others)} other servers can reach any website: {', '.join(others[:20])}\n", "m"))
        self.put(self.outbound, *(out if len(out) > 1 else [("No AI workloads with outbound paths in this export.", "m")]))
        self.put(self.warn, ("Paths that end inside something ReachSight cannot see (marked UNKNOWN, never safe)\n", "h"),
                 ("In plain words: the path reaches a device whose own rules are not in the cloud settings (a VPN or "
                  "ExpressRoute gateway, an application gateway's route out, a third-party firewall). ReachSight does "
                  "not guess what it allows. This is not a problem found: it is a place to check by hand.\n\n", "m"),
                 *[f"  {f.entry}: {'; '.join(f.unknown)}\n" for f in unknown] or [("  none\n", "m")],
                 ("\nWhat could not be modelled exactly\n", "h"),
                 ("Each note says what part of the picture is missing. It does not mean something is wrong.\n\n", "m"),
                 *[p for w, n in plain_warnings(warnings) for p in (f"  - {w}" + (f"  (x{n})" if n > 1 else "") + "\n",
                                                                     (f"      {explain(w)}\n" if explain(w) else "", "m"))]
                 or [("  none\n", "m")])
        self.status.set(findings.summary_text(findings.summary(topo, regions, fs)).replace("->", "\u2192"))

    def show(self, _=None):
        sel = self.tree.selection()
        if not sel:
            return
        f = self.rows[sel[0]]
        if f.status == "blocked":
            self.put(self.detail, ("Cannot be decided\n", "h"), "The path passes a gate ReachSight cannot see inside:\n",
                     *[f"  {g}\n" for g in f.unknown])
            return
        who = "Anyone on the internet" if f.status == "reachable" else f"Only {f.sources}"
        parts = [(f"{f.entry} → {f.target_name}\n", "h"),
                 f"{who} can open port {f.ports} ({'/'.join(f.protocols)}) on this server. "
                 "Every gate below lets it through, and the reply gets back out.\n"]
        if f.ai:
            parts.append((f"Why AI ({f.ai_strength} signal): {'; '.join(f.ai_reasons)}\n", "m"))
        parts.append(("\nThe whole path, gate by gate (green = this gate lets it through):\n", "h"))
        if getattr(self, "_cv", None):
            self._cv.destroy()
        self._cv = draw_chain(self.detail, chain(f.path), self.detail.winfo_width() - 40)
        parts += [self._cv, "\n"]
        if getattr(f, "fix", None):
            parts += [("\nFix (checked: this one change closes the path)\n", "h"), findings.fix_text(f.fix) + "\n"]
        parts.append(("\nThe same path in words, step by step:\n", "h"))
        parts += [(f"  {i + 1:>2}. {findings.describe(p)}\n", "m") for i, p in enumerate(f.path)]
        self.put(self.detail, *parts)

    def save(self):
        if not self.result:
            messagebox.showinfo("ReachSight", "Open an export or the demo first.")
            return
        office = _office()
        win = tk.Toplevel(self.root, bg=CARD)
        win.title("Save report")
        win.transient(self.root)
        tk.Label(win, text="Save the report as", bg=CARD, fg=INK, font=(FONT[0], 12, "bold")).pack(anchor="w", padx=18,
                                                                                                  pady=(14, 6))
        pick = tk.StringVar(value="xlsx" if office else "html")
        for ext, name, note, needs in FORMATS:
            ok = office or not needs
            row = tk.Frame(win, bg=CARD)
            row.pack(fill="x", padx=18, pady=2)
            tk.Radiobutton(row, text=f"  {name} (.{ext})", value=ext, variable=pick, indicatoron=0, width=18,
                           anchor="w", bg=CARD, fg=INK, selectcolor=SEL, activebackground=LINE, activeforeground=INK,
                           disabledforeground=MUTE, relief="flat", offrelief="flat", bd=1, highlightthickness=1,
                           highlightbackground=LINE, font=FONT, padx=4, pady=3,
                           state="normal" if ok else "disabled").pack(side="left")
            tk.Label(row, text=note if ok else "needs the app file (reachsight-azure-app.py)", bg=CARD, fg=MUTE,
                     font=(FONT[0], 9)).pack(side="left", padx=8)

        def go():
            ext = pick.get()
            p = filedialog.asksaveasfilename(parent=win, title="Save report", defaultextension="." + ext,
                                             initialfile=f"reachsight-report.{ext}",
                                             filetypes=[(dict((f[0], f[1]) for f in FORMATS)[ext], "*." + ext)])
            if not p:
                return
            if not p.lower().endswith("." + ext):
                p += "." + ext
            from .__main__ import report_body, write_report
            topo, regions, warnings, kinds = self.result
            try:
                body = report_body(ext, topo, regions, warnings, [self.label] if self.label else self.paths)
                write_report(p, body)
            except (SystemExit, Exception) as e:   # never a crash: say what happened
                messagebox.showerror("Save report", str(e) or "Could not save.", parent=win)
                return
            win.destroy()
            self.status.set(f"Saved {p}")

        bar = tk.Frame(win, bg=CARD)
        bar.pack(fill="x", padx=18, pady=(12, 16))
        ttk.Button(bar, text="Save…", command=go, style="Accent.TButton").pack(side="right")
        ttk.Button(bar, text="Cancel", command=win.destroy).pack(side="right", padx=6)

    def prove(self):
        if not self.result:
            messagebox.showinfo("ReachSight", "Open an export first.")
            return
        if self.label:  # the demo: its addresses are made up and belong to other people
            messagebox.showinfo("Prove", "Prove only works on your own export. The demo's addresses are made up, "
                                "and on the real internet they belong to other people, so ReachSight will not "
                                "connect to them.")
            return
        from . import prove
        if not messagebox.askyesno("Prove (optional)", prove.WARNING + "\n\nDo you own, or have permission to test, "
                                   "every public address in this export?", icon="warning", default="no"):
            return
        topo, regions, _, _ = self.result
        win = tk.Toplevel(self.root, bg=BG)
        win.title("Prove")
        t = tk.Text(win, bg=CARD, fg=INK, font=("Consolas", 10), width=110, height=26, wrap="none")
        xs = ttk.Scrollbar(win, orient="horizontal", command=t.xview)
        t.configure(xscrollcommand=xs.set)
        xs.pack(side="bottom", fill="x")
        t.pack(fill="both", expand=True)

        def out(line):
            self.root.after(0, lambda: (t.insert("end", line + "\n"), t.see("end")))
        threading.Thread(target=lambda: prove.run(topo, regions, True, out=out), daemon=True).start()

    def ask(self):
        if not self.result:
            messagebox.showinfo("ReachSight", "Open an export first.")
            return
        win = tk.Toplevel(self.root, bg=BG)
        win.title("Ask (a model on this computer)")
        tk.Label(win, text="Answered by Ollama on this computer. Nothing leaves it. Optional: needs Ollama installed.",
                 bg=BG, fg=MUTE, font=FONT).pack(anchor="w", padx=10, pady=6)
        q = ttk.Entry(win, width=90)
        q.insert(0, "Which AI servers can anyone on the internet reach, and on which ports?")
        q.pack(fill="x", padx=10)
        t = tk.Text(win, bg=CARD, fg=INK, font=FONT, width=100, height=20, wrap="word")
        t.pack(fill="both", expand=True, padx=10, pady=8)

        def go():
            from . import ask as ak
            topo, regions, warnings, _ = self.result
            question = q.get()
            t.delete("1.0", "end")
            t.insert("end", "Thinking (on this computer)…\n")

            def work():
                try:
                    model, ans = ak.ask(question, topo, regions, warnings)
                    msg = f"[{model}]\n{ans}"
                except Exception as e:  # shown, never a crash
                    msg = str(e)
                self.root.after(0, lambda: (t.delete("1.0", "end"), t.insert("end", msg)))
            threading.Thread(target=work, daemon=True).start()
        ttk.Button(win, text="Ask", command=go, style="Accent.TButton").pack(pady=(0, 10))


chain = findings.path_boxes


def draw_chain(parent, boxes, width):
    """Draw the boxes left to right, wrapping onto more rows when the pane is narrow."""
    bw, bh, gap, pad = 150, 84, 34, 8
    per = max(2, (max(width, 400) - 2 * pad + gap) // (bw + gap))
    rows = (len(boxes) + per - 1) // per
    cv = tk.Canvas(parent, bg=CARD, highlightthickness=0, width=min(len(boxes), per) * (bw + gap) - gap + 2 * pad + 20,
                   height=rows * (bh + 18) + pad)
    edge = {"net": INK, "gate": GREEN, "srv": RED}
    for i, (title, name, badge, style) in enumerate(boxes):
        r, c = divmod(i, per)
        x, y = pad + 20 + c * (bw + gap), pad + r * (bh + 18)
        if c == 0 and i:
            cv.create_text(x - 12, y + bh / 2, text="→", fill=MUTE, font=(FONT[0], 13))
        cv.create_rectangle(x, y, x + bw, y + bh, outline=edge[style], width=2, fill=BG)
        cv.create_text(x + bw / 2, y + 16, text=title, fill=MUTE, font=(FONT[0], 8))
        cv.create_text(x + bw / 2, y + 38, text=name if len(name) <= 20 else name[:19] + "…", fill=INK, font=(FONT[0], 10, "bold"))
        cv.create_text(x + bw / 2, y + 64, text=badge, fill=edge[style] if style != "net" else MUTE, font=(FONT[0], 9, "bold"))
        if c < per - 1 and i < len(boxes) - 1:
            cv.create_text(x + bw + gap / 2, y + bh / 2, text="→", fill=MUTE, font=(FONT[0], 13))
    return cv


def dpi_aware():
    """Sharp text on Windows displays with scaling above 100%."""
    if os.name == "nt":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass


SHOW = ("Open, unknown and restricted", "Open only", "Everything", "Private only")
WANT = (("open", "unknown", "restricted"), ("open",), ("open", "unknown", "restricted", "private"), ("private",))
RISKY = ("Storage account", "SQL server", "Cosmos DB", "PostgreSQL", "MySQL", "Key Vault", "Container registry")


def services_text(services):
    """Cloud services, most worrying first: data stores open to the internet, then apps, then the rest."""
    if not services:
        return [("No storage, app, database, Key Vault, messaging or registry services in this export.", "m")]
    opened = [m for m in services if m.get("public") == "open"]
    risky = [m for m in opened if m.get("service") in RISKY]
    parts = [("Storage, apps, databases, Key Vault, messaging and registries. They have no server and no firewall "
              "path: each one's own network setting decides who can reach it. OPEN means anyone on the internet can "
              "try to connect (a sign-in or key may still be needed); RESTRICTED means only the listed addresses.\n\n",
              "m"),
             (f"Look at these first: {len(risky)} data service{'s' if len(risky) != 1 else ''} open to the internet",
              "bad" if risky else "h"),
             " (storage, databases, Key Vault, registries usually should not be).\n",
             f"Apps open to the internet: {len(opened) - len(risky)} (normal for public sites and APIs; check the "
             "ones that should be internal).\n\n"]
    count = {}
    for m in services:
        count.setdefault(m.get("service"), {}).setdefault(m.get("public"), 0)
        count[m.get("service")][m.get("public")] += 1
    parts.append("By service:  " + "   ·   ".join(
        f"{svc} " + ", ".join(f"{count[svc][k]} {k}" for k in ("open", "unknown", "restricted", "private")
                             if count[svc].get(k)) for svc in sorted(count, key=lambda k: (k not in RISKY, k))) + "\n")
    return parts


PLAIN = (
    ("VirtualNetwork tag", "A rule says 'VirtualNetwork', which in Azure also includes your on-premises networks "
     "reached over VPN/ExpressRoute. Those ranges are not in the cloud settings, so paths from on-premises are not "
     "shown. Paths from the internet are not affected."),
    ("not resolved", "A rule names something that could not be looked up, so results through that rule may be "
     "incomplete."),
    ("was not read", "These networks are linked to networks in subscriptions that were not read, so paths through "
     "them are not followed. Read those subscriptions too to include them."),
    ("were not read", "These networks are linked to networks in subscriptions that were not read, so paths through "
     "them are not followed. Read those subscriptions too to include them."),
    ("VPN/ExpressRoute gateway", "Traffic to on-premises goes through a VPN/ExpressRoute gateway. What is behind it "
     "(your own data centre or office) is outside the cloud and cannot be seen."),
    ("an appliance", "Traffic is sent through a firewall or appliance whose rules are not in the cloud settings, so "
     "what it allows cannot be checked here."),
    ("FQDN", "A firewall rule uses website names instead of addresses; that part is not checked."),
    ("not in export", "Something a rule points to was not in what was read, so that part is left out."),
)


def explain(w):
    return next((why for key, why in PLAIN if key in w), "")


def plain_warnings(warnings):
    """Notes that repeat for many networks are shown once, with how many times."""
    import re
    seen = {}
    for w in warnings:
        k = re.sub(r" in \S+ also covers", " in (a network) also covers", w)
        seen[k] = seen.get(k, 0) + 1
    return list(seen.items())


DEMO_GUIDE = ("This is the DEMO: a made-up company with servers on AWS, Azure and Google Cloud. Each red row in 'Open to "
              "the internet' is a server anyone online can connect to. Click one: the boxes show every gate the "
              "connection passes (address, load balancer, firewall rule) and the one change that would close it. The "
              "other tabs show where AI can send data, cloud services left open, and what could not be checked. "
              "To check your own cloud, press Connect…   (click this note to hide it)")

HELP = """
# What this app answers
Which of your servers, AI models and cloud services can someone on the internet actually reach, and where your AI can send data. It follows every gate a connection passes (public address, load balancer, firewall and security rules, routes), not one rule at a time, so a rule that looks open but is blocked further along is not reported.

# Three ways to start
1. Connect…  reads AWS, Azure or Google Cloud now, with the command-line login you already have.
2. Open…  opens something read before: a folder this app or its command wrote, a .zip of one (from a cloud's browser shell, see below), or a Terraform plan (terraform show -json).
3. Demo  a made-up company, to see what the results look like.

# No command line on your computer? Use the browser shell
Every cloud has a command line inside its website, already signed in with your portal login and with Python on it. Nothing to install on your computer.
1. Sign in to the cloud's website and open its shell:
    Azure Portal: the >_ button at the top (Cloud Shell, choose Bash)
    AWS console: the CloudShell icon at the top
    Google Cloud console: the >_ button (Activate Cloud Shell)
2. Upload the install file (reachsight-...-py3-none-any.whl, from the same download page as this app) with the shell's Upload button, then type:
    pip install --user reachsight-*.whl
    python3 -m reachsight export azure --out mydata
        (AWS: python3 -m reachsight export aws --region us-east-1 --out mydata)
        (Google: python3 -m reachsight export gcp --project YOUR-PROJECT --out mydata)
    zip -r mydata.zip mydata
3. Download mydata.zip with the shell's Download button (Azure: Manage files > Download; AWS: Actions > Download file; Google: More > Download), and type mydata.zip as the file.
4. Here: Open… > A file… and pick mydata.zip.
The shell only reads, exactly like Connect.

# What you need to Connect
Azure: the Azure CLI, then once in a terminal:
    az login
AWS: the AWS CLI, then:
    aws configure        (or: aws sso login)
Google Cloud: the Google Cloud CLI, then:
    gcloud auth login
Read-only access is enough (Reader / ReadOnlyAccess / Viewer). Nothing is ever changed in your cloud.

# Reading the results
Open to the internet: anyone online can start a connection to this server, through every gate. Usually the first thing to fix, unless it is meant to be public (a website, a VPN gateway).
Restricted: only the listed addresses can connect.
Private: not reachable from the internet at all.
Can't tell: the path goes through something whose rules are not in the cloud settings (a VPN gateway, a third-party firewall). Not a problem found: a place to check by hand. Never counted as safe.
Outbound (AI): where an AI server could send data if it were tricked, for example by a prompt injection.
Cloud services: storage, databases, Key Vault, apps and queues. Open means the service accepts connections from any address (a sign-in or key may still be needed).

# Saving
Save… writes Excel, Word, PDF, a web page, CSV or JSON.

# Privacy
Everything stays on this computer. The only network calls are the cloud's own read API, made by its command-line tool with your login. No account, no upload, no AI service unless you choose to ask a model running on this computer.
"""


STEPS = {
    "azure": "What happens now:\n  1. The Azure CLI (az) asks Azure, with your login, for the network settings of each subscription: "
             "networks, firewall rules, public addresses, load balancers, and the network settings of storage, databases "
             "and apps.\n  2. They are saved as files on this computer.\n  3. The app checks every path from the internet and "
             "shows the result. Nothing is changed in Azure.",
    "aws": "What happens now:\n  1. The AWS CLI asks AWS, with your login, for the network settings in each region.\n"
           "  2. They are saved as files on this computer.\n  3. The app checks every path and shows the result. "
           "Nothing is changed in AWS.",
    "gcp": "What happens now:\n  1. The Google Cloud CLI asks Google, with your login, for each project's network settings.\n"
           "  2. They are saved as files on this computer.\n  3. The app checks every path and shows the result. "
           "Nothing is changed in Google Cloud.",
}


def plain_error(text, only_known=False):
    """The cloud tools' errors, said so that someone who is not a network person knows what to do."""
    t = text.lower()
    if "certificate verification failed" in t or "certificate_verify_failed" in t or "self-signed certificate" in t:
        return ("Nothing could be read. The cloud's command-line tool could not make a secure connection, because "
                "something on this computer or network is checking secure (https) traffic: usually antivirus 'web "
                "shield' or 'HTTPS scanning', a company proxy, or a VPN. The tool does not trust it, so it stopped. "
                "Nothing was changed anywhere.\n\nTo fix: turn off HTTPS scanning in the antivirus for a minute, or "
                "disconnect the VPN/proxy, then press Read again. At work, ask IT for the proxy's certificate and set "
                "REQUESTS_CA_BUNDLE to it.")
    if "az login" in t or "please run 'az login'" in t or "aws sso login" in t or "gcloud auth login" in t \
            or "no subscription found" in t or "unable to locate credentials" in t:
        return ("Nothing could be read because you are not signed in (or the sign-in expired). Open a terminal, run "
                "the sign-in command shown in Help (az login, aws sso login, or gcloud auth login), then press Read again.")
    if "authorizationfailed" in t or "does not have authorization" in t or "accessdenied" in t or "permission denied" in t:
        return ("You are signed in, but this account is not allowed to read the network settings. Ask for read-only "
                "access (Azure: Reader, AWS: ReadOnlyAccess, Google: Viewer) and try again.")
    if "was not found" in t and ("az" in t or "aws" in t or "gcloud" in t) and "not recognized" in t:
        return "The cloud's command-line tool is not installed on this computer. Install it, sign in, then try again."
    return None if only_known else text


def _exporter(cloud):
    import importlib.util
    try:
        return importlib.util.find_spec(f"{__package__}.export.{cloud}") is not None
    except (ImportError, ValueError):
        return False


def _data_folder(cloud, name):
    """<here>/reachsight-data/<cloud>-<name>, emptied of an earlier read of the same name so nothing mixes in."""
    import re
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-") or "all"
    for base in (os.path.join(os.getcwd(), "reachsight-data"), os.path.join(os.path.expanduser("~"), "reachsight-data")):
        folder = os.path.join(base, f"{cloud}-{safe}")
        try:
            os.makedirs(folder, exist_ok=True)
            for f in os.listdir(folder):
                if f.endswith(".json"):
                    os.remove(os.path.join(folder, f))
            return folder
        except OSError:
            continue
    raise OSError("no folder could be written for the data")


FORMATS = (("html", "Web page", "opens in any browser; print it to PDF from there", False),
           ("xlsx", "Excel", "one sheet per section, easy to filter and share", True),
           ("docx", "Word", "a written report with the paths drawn as boxes", True),
           ("pdf", "PDF", "ready to print or attach", True),
           ("csv", "CSV", "plain table for other tools", False),
           ("json", "JSON", "everything, for scripts", False))


def _office():
    import importlib.util
    try:
        return importlib.util.find_spec(f"{__package__}.office") is not None
    except (ImportError, ValueError):
        return False


def _has(cmd):
    """Is this button's part in this copy? (Ask and Prove are separate modules; the demo is a data folder.)"""
    import importlib.util
    name = cmd.__name__
    if name == "demo":
        return os.path.isdir(os.path.join(HERE, "demo"))
    if name in ("ask", "prove"):
        try:
            return importlib.util.find_spec(f"{__package__}.{name}") is not None
        except (ImportError, ValueError):
            return False
    return True


def main(argv=None):
    """argv: optionally a saved export folder to open straight away (nothing is read from the cloud)."""
    dpi_aware()
    root = tk.Tk()
    app = App(root)
    folder = (argv or [None])[0]
    if folder:
        if os.path.isdir(folder):
            root.after(200, lambda: app.run([folder]))
        else:
            messagebox.showerror("ReachSight", f"No such folder: {folder}")
    elif os.environ.get("REACHSIGHT_DEMO"):
        app.demo()
    root.mainloop()
    return 0
