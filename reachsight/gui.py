"""ReachSight app window (Tkinter, part of Python's standard library)."""
import os
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import __version__, ai, findings, load

BG, CARD, LINE, INK, MUTE = "#0d1218", "#141b23", "#243040", "#eef6f4", "#93a1ad"
ACC, RED, AMB, BLU = "#2ee6c5", "#ff6b6b", "#ffc35c", "#7ab8ff"
HERE = os.path.dirname(os.path.abspath(__file__))
FONT = ("Segoe UI", 10)
LIMITS = """What ReachSight can tell you
  - Which public addresses lead to which servers, on which ports, from which sources.
  - Every gate on the way: firewall rule, route, peering link, load balancer, port forwarding.
  - Which reachable servers look like AI, and why. Which managed AI services accept internet traffic.

What it cannot tell you
  - Whether a program is listening on an open port (use Prove, on your own addresses only).
  - Who can sign in: identity, keys and passwords are not checked.
  - Anything outside the export: on-premises firewalls, CDN or DNS rules, other accounts.
  - Inside third-party firewalls, VPNs and appliances: those paths are marked UNKNOWN, never safe.

Privacy
  - Works offline from export files. Sends nothing anywhere.
  - Prove makes real connections, only when you tick the box.
  - Ask uses a model on this computer (Ollama), only when you ask. No paid service, no key.
"""


class App:
    def __init__(self, root):
        self.root, self.paths, self.result = root, [], None
        root.title(f"ReachSight {__version__}")
        root.configure(bg=BG)
        root.geometry("1280x800")
        root.minsize(980, 620)
        try:
            self.logo = tk.PhotoImage(file=os.path.join(HERE, "logo.png")).subsample(9, 9)
            root.iconphoto(True, tk.PhotoImage(file=os.path.join(HERE, "logo.png")))
        except tk.TclError:
            self.logo = None
        self.style()
        self.build()

    def style(self):
        s = ttk.Style(self.root)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=INK, fieldbackground=CARD, font=FONT, bordercolor=LINE)
        s.configure("TButton", background=CARD, foreground=INK, padding=(8, 5), borderwidth=1)
        s.map("TButton", background=[("active", LINE)])
        s.configure("Accent.TButton", background=ACC, foreground="#06211c", font=(FONT[0], 10, "bold"))
        s.map("Accent.TButton", background=[("active", "#5ff0d6")])
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", background=CARD, foreground=MUTE, padding=(16, 7))
        s.map("TNotebook.Tab", background=[("selected", LINE)], foreground=[("selected", INK)])
        s.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=INK, rowheight=28, borderwidth=0)
        s.configure("Treeview.Heading", background=BG, foreground=MUTE, font=(FONT[0], 9, "bold"), relief="flat")
        s.map("Treeview", background=[("selected", "#1d3b39")])
        s.configure("TCheckbutton", background=BG, foreground=INK)

    def build(self):
        top = tk.Frame(self.root, bg=BG)
        top.pack(fill="x", padx=18, pady=(14, 6))
        for txt, cmd, st in (("Ask (local AI)", self.ask, "TButton"), ("Prove…", self.prove, "TButton"),
                             ("Save report…", self.save, "TButton"), ("Demo", self.demo, "TButton"),
                             ("Open export…", self.open, "Accent.TButton")):
            ttk.Button(top, text=txt, command=cmd, style=st, width=13).pack(side="right", padx=3)
        if self.logo:
            tk.Label(top, image=self.logo, bg=BG).pack(side="left")
        name = tk.Frame(top, bg=BG)
        name.pack(side="left", padx=(10, 4))
        tk.Label(name, text="ReachSight", bg=BG, fg=INK, font=(FONT[0], 18, "bold")).pack(anchor="w")
        tk.Label(name, text="AWS · Azure · Google Cloud", bg=BG, fg=MUTE,
                 font=(FONT[0], 9)).pack(anchor="w")

        self.tiles = tk.Frame(self.root, bg=BG)
        self.tiles.pack(fill="x", padx=18, pady=6)
        self.tile_vars = []
        for label, col in (("public addresses checked", INK), ("servers reachable", RED), ("AI assets reachable", ACC),
                           ("managed AI open to all", RED), ("unknown paths", BLU)):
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
        cols = ("status", "ai", "public", "target", "ports", "from")
        self.tree = ttk.Treeview(pane, columns=cols, show="headings", selectmode="browse")
        for c, w, t in zip(cols, (110, 230, 150, 260, 130, 220),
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
        pane.add(self.tree, stretch="always")
        pane.add(self.detail, height=340)
        nb.add(pane, text="Reachable from the internet")
        self.outbound = self.text_tab("Outbound (AI)")
        self.managed = self.text_tab("Managed AI services")
        self.warn = self.text_tab("Unknown and warnings")
        lim = self.text_tab("What it can and cannot tell")
        self.put(lim, *[(ln + "\n", "h") if ln and not ln.startswith(" ") else ln + "\n" for ln in LIMITS.splitlines()])

        self.status = tk.StringVar(value="Open an export folder (AWS, Azure or Google Cloud), or try the demo.")
        tk.Label(self.root, textvariable=self.status, bg=BG, fg=MUTE, font=FONT, anchor="w").pack(fill="x", padx=20, pady=(0, 8))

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
        d = filedialog.askdirectory(title="Export folder (AWS, Azure or Google Cloud)")
        if d:
            self.run([d])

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
            messagebox.showerror("ReachSight", str(err))
            return
        self.paths, self.label, self.result = paths, label, res
        topo, regions, warnings, _ = res
        fs = findings.build(topo, regions)
        self.fs = fs
        reach = [f for f in fs if f.status != "blocked"]
        reached = {f.entry for f in reach}
        unknown = [f for f in fs if f.status == "blocked" and f.unknown and f.entry not in reached]
        managed = list(getattr(topo, "managed", []))
        vals = (len(topo.public), len({f.target for f in reach}), len({f.target for f in reach if f.ai}),
                sum(m.get("public") == "open" for m in managed), len(unknown))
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
        from . import egress
        eg = egress.get(topo, regions)
        out = [("Where AI workloads can send data. If one is tricked (for example by prompt injection), "
                "this is where it could send your data.\n\n", "m")]
        tag = {"anywhere": "bad", "limited": "amb", "named": "amb", "unknown": "h", "none": "h"}
        for x in [x for x in eg if x.ai]:
            how = f" via {', '.join(x.how)}" if x.how else ""
            out += [(f"{x.word.upper():<10}", tag[x.word]), (x.name, "h"), f"  ({x.ip})\n   {x.text}{how}\n"]
            out += [f"   firewall {n['firewall']} also allows these names on {n['ports']}: {', '.join(n['names'][:8])}\n"
                    for n in x.named]
            out.append("\n")
        others = sorted({x.name for x in eg if not x.ai and x.word == "anywhere"})
        if others:
            out.append((f"{len(others)} other servers can reach any website: {', '.join(others[:20])}\n", "m"))
        self.put(self.outbound, *(out if len(out) > 1 else [("No AI workloads with outbound paths in this export.", "m")]))
        self.put(self.warn, ("Paths that end inside something ReachSight cannot see (marked UNKNOWN, never safe)\n", "h"),
                 *[f"  {f.entry}: {'; '.join(f.unknown)}\n" for f in unknown] or [("  none\n", "m")],
                 ("\nWhat could not be modelled exactly\n", "h"), *[f"  - {w}\n" for w in warnings] or [("  none\n", "m")])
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
        p = filedialog.asksaveasfilename(title="Save report", defaultextension=".html", initialfile="reachsight-report.html",
                                         filetypes=[("Web page", "*.html"), ("JSON", "*.json"), ("CSV (Excel)", "*.csv"),
                                                    ("SARIF", "*.sarif")])
        if not p:
            return
        from .__main__ import _fmt_from_name, report_body
        topo, regions, warnings, kinds = self.result
        body = report_body(_fmt_from_name(p) or "html", topo, regions, warnings, [self.label] if self.label else self.paths)
        with open(p, "w", encoding="utf-8", newline="") as fh:
            fh.write(body)
        self.status.set(f"Saved {p}")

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


def chain(path):
    """The path as boxes: [(title, name, badge, style)], internet first, server last, then the reply.
    Every gate on a reachable path was passed, so each one is marked open."""
    out, server, back = [], [], []
    for step in path:
        kind, _, rest = step.partition(":")
        if kind == "public":
            out += [("starts on", "THE INTERNET", "anyone", "net"), ("public address", rest, "OPEN ✓", "gate")]
        elif kind == "device":
            bits = rest.split(":")
            if len(bits) > 2:
                out.append(("forwarding rule", bits[2], "OPEN ✓", "gate"))
            else:
                out.append(("load balancer" if bits[0] == "lb" else "gateway", bits[-1].split("/")[-1], "OPEN ✓", "gate"))
        elif kind == "filter":
            r = rest.rsplit(":", 1)[-1]
            fw = rest.split("#")[0].split("/")[-1].split(":")[-1]
            out.append(("firewall rule", f"{fw} #{r}" if r.isdigit() else r.split("/")[0], "OPEN ✓", "gate"))
        elif kind == "route":
            out.append(("route", rest.split(":")[0].split("/")[-1].split("@")[-1], "OK ✓", "gate"))
        elif kind == "endpoint":
            server.append(("server", rest.split("/")[-1].split(":")[-1], "REACHED", "srv"))
        elif kind == "return":
            back.append(("the reply", "gets back out", "WORKS ✓", "gate"))
    return out + server + back


def draw_chain(parent, boxes, width):
    """Draw the boxes left to right, wrapping onto more rows when the pane is narrow."""
    bw, bh, gap, pad = 150, 84, 34, 8
    per = max(2, (max(width, 400) - 2 * pad + gap) // (bw + gap))
    rows = (len(boxes) + per - 1) // per
    cv = tk.Canvas(parent, bg=CARD, highlightthickness=0, width=min(len(boxes), per) * (bw + gap) - gap + 2 * pad + 20,
                   height=rows * (bh + 18) + pad)
    edge = {"net": INK, "gate": "#4fd18b", "srv": RED}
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


def main(argv=None):
    dpi_aware()
    root = tk.Tk()
    app = App(root)
    if os.environ.get("REACHSIGHT_DEMO"):
        app.demo()
    root.mainloop()
    return 0
