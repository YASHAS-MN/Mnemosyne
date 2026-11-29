#!/usr/bin/env python3
"""EphimTrace offline desktop investigator (no elevated privileges)."""
import argparse
import json
import os
from pathlib import Path
import queue
import sys
import threading

import ephimtrace as ops
import investigator_model as model

try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
except ImportError:
    sys.exit("Tk is required: install python3-tk using your distribution's package manager.")

PAGE = 250
NEIGHBORS = 10
COLORS = {"NODE_PROCESS": "#deecfb", "NODE_MEMFD": "#ffedd6",
          "NODE_FS_OBJECT": "#e3f2e8", "NODE_NET_ENDPOINT": "#eee5fa"}


def tree(parent, columns, widths):
    frame = ttk.Frame(parent)
    widget = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse")
    for col, width in zip(columns, widths):
        widget.heading(col, text=col)
        widget.column(col, width=width, minwidth=60, stretch=True)
    ys = ttk.Scrollbar(frame, orient="vertical", command=widget.yview)
    xs = ttk.Scrollbar(frame, orient="horizontal", command=widget.xview)
    widget.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
    widget.grid(row=0, column=0, sticky="nsew")
    ys.grid(row=0, column=1, sticky="ns")
    xs.grid(row=1, column=0, sticky="ew")
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    return frame, widget


class Investigator:
    def __init__(self, root, initial_case=None):
        self.root = root
        self.graph = None
        self.selected = None
        self.busy = False
        self.results = queue.Queue()
        self.matches = []
        self.node_page = self.edge_page = 0
        self.events = []
        root.title("EphimTrace | Investigator")
        root.geometry("1280x790")
        root.minsize(960, 620)
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style(root)
        style.configure("Title.TLabel", font=("Sans", 17, "bold"))
        style.configure("Treeview", rowheight=26)
        style.configure("Section.TLabel", font=("Sans", 11, "bold"))

        header = ttk.Frame(root, padding=(14, 10))
        header.pack(fill="x")
        ttk.Label(header, text="EphimTrace", style="Title.TLabel").pack(side="left")
        ttk.Label(header, text="  /  Offline investigator  ·  Research preview").pack(side="left")
        self.open_button = ttk.Button(header, text="Open case & verify", command=self.choose)
        self.open_button.pack(side="right")

        summary = ttk.Frame(root, padding=(14, 4, 14, 10))
        summary.pack(fill="x")
        self.case_text = tk.StringVar(value="No case loaded")
        self.integrity = tk.StringVar(value="Open a private case to perform strict replay.")
        self.counts = tk.StringVar(value="")
        for var in (self.case_text, self.integrity, self.counts):
            ttk.Label(summary, textvariable=var, wraplength=900).pack(anchor="w")
        ttk.Separator(root).pack(fill="x")
        body = ttk.Panedwindow(root, orient="horizontal")
        body.pack(fill="both", expand=True, padx=12, pady=10)
        left = ttk.Frame(body, padding=(4, 0, 8, 0))
        right = ttk.Frame(body, padding=(8, 0, 4, 0))
        body.add(left, weight=2)
        body.add(right, weight=3)

        ttk.Label(left, text="Entity inventory", style="Section.TLabel").pack(anchor="w")
        self.query = tk.StringVar()
        entry = ttk.Entry(left, textvariable=self.query)
        entry.pack(fill="x", pady=(7, 3))
        entry.bind("<Return>", lambda _: self.search())
        ttk.Label(left, text="Search name, PID, token, inode, device or node ID").pack(anchor="w")
        filterbar = ttk.Frame(left)
        filterbar.pack(fill="x", pady=5)
        self.kind = tk.StringVar(value="All")
        combo = ttk.Combobox(filterbar, values=("All",) + model.NODE_TYPES,
                             textvariable=self.kind, state="readonly", width=20)
        combo.pack(side="left")
        combo.bind("<<ComboboxSelected>>", lambda _: self.search())
        ttk.Button(filterbar, text="Search", command=self.search).pack(side="left", padx=4)
        ttk.Button(filterbar, text="Clear", command=self.clear_search).pack(side="left")
        frame, self.nodes = tree(left, ("Type", "Entity", "Observed state"), (92, 200, 150))
        frame.pack(fill="both", expand=True)
        self.nodes.bind("<<TreeviewSelect>>", self.select_row)
        nav = ttk.Frame(left)
        nav.pack(fill="x", pady=5)
        ttk.Button(nav, text="Previous", command=lambda: self.node_move(-1)).pack(side="left")
        ttk.Button(nav, text="Next", command=lambda: self.node_move(1)).pack(side="left", padx=4)
        self.node_range = tk.StringVar()
        ttk.Label(nav, textvariable=self.node_range).pack(side="right")

        self.focus_text = tk.StringVar(value="Select an entity to investigate")
        ttk.Label(right, textvariable=self.focus_text, style="Section.TLabel",
                  wraplength=700).pack(anchor="w", pady=(0, 8))
        self.tabs = ttk.Notebook(right)
        self.tabs.pack(fill="both", expand=True)
        graph_tab = ttk.Frame(self.tabs)
        events_tab = ttk.Frame(self.tabs)
        detail_tab = ttk.Frame(self.tabs)
        self.tabs.add(graph_tab, text="Relationships")
        self.tabs.add(events_tab, text="Timeline")
        self.tabs.add(detail_tab, text="Inspector")

        self.graph_note = tk.StringVar(value="Direct observed relationships only.")
        ttk.Label(graph_tab, textvariable=self.graph_note, wraplength=600).pack(anchor="w", padx=5, pady=5)
        self.canvas = tk.Canvas(graph_tab, background="#f7f9fc", highlightthickness=0)
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda _: self.draw())
        ttk.Label(graph_tab, text="Arrows point from source to target. Click a neighbor to focus.",
                  wraplength=600).pack(anchor="w", padx=5, pady=5)

        ttk.Label(events_tab, text="Incident graph edges, ordered by kernel-relative nanoseconds.",
                  wraplength=600).pack(anchor="w", pady=5)
        frame, self.timeline = tree(events_tab, ("Timestamp (ns)", "Relationship", "Source", "Target"),
                                    (145, 160, 180, 180))
        frame.pack(fill="both", expand=True)
        self.timeline.bind("<<TreeviewSelect>>", self.select_edge)
        self.timeline.bind("<Double-1>", lambda _: self.tabs.select(detail_tab))
        edge_nav = ttk.Frame(events_tab)
        edge_nav.pack(fill="x", pady=5)
        ttk.Button(edge_nav, text="Previous", command=lambda: self.edge_move(-1)).pack(side="left")
        ttk.Button(edge_nav, text="Next", command=lambda: self.edge_move(1)).pack(side="left", padx=4)
        ttk.Button(edge_nav, text="Inspect edge", command=lambda: self.tabs.select(detail_tab)).pack(side="left")
        self.edge_range = tk.StringVar()
        ttk.Label(edge_nav, textvariable=self.edge_range).pack(side="right")

        self.detail = tk.Text(detail_tab, wrap="word", font=("Monospace", 10), state="disabled")
        scroll = ttk.Scrollbar(detail_tab, command=self.detail.yview)
        self.detail.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.detail.pack(fill="both", expand=True)

        self.status = tk.StringVar(value="No network access or elevated privileges.")
        ttk.Label(root, textvariable=self.status, padding=(12, 6), wraplength=1000).pack(fill="x")
        root.after(100, self.poll)
        if initial_case:
            root.after(50, lambda: self.start(initial_case))

    def close(self):
        if self.busy:
            messagebox.showinfo("Analysis running", "Wait for strict replay to finish before closing.")
        else:
            self.root.destroy()

    def choose(self):
        home = Path.home() / "ephimtrace-cases"
        path = filedialog.askdirectory(initialdir=str(home if home.exists() else Path.home()),
                                      title="Select case containing session.evid and its manifest")
        if path:
            self.start(Path(path))

    def start(self, path):
        if self.busy:
            return
        self.busy = True
        self.open_button.configure(state="disabled")
        self.graph = self.selected = None
        self.matches = self.events = []
        self.node_page = self.edge_page = 0
        self.show_nodes()
        self.show_events()
        self.draw()
        self.set_detail({})
        self.case_text.set(str(path))
        self.integrity.set("Running strict offline replay and checking original hashes…")
        self.counts.set("")
        self.focus_text.set("No entity selected")
        self.status.set("Analyzing. New outputs will be preserved in a private analysis directory.")
        def worker():
            try:
                self.results.put((True, model.open_case(path)))
            except Exception as exc:
                self.results.put((False, str(exc)))
        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        try:
            ok, value = self.results.get_nowait()
        except queue.Empty:
            pass
        else:
            self.busy = False
            self.open_button.configure(state="normal")
            if ok:
                self.graph, summary, out = value
                self.case_text.set(str(out.parent))
                loss = ("zero reported instrumented losses" if summary.get("telemetry_loss_free") is True
                        else summary.get("telemetry_capture_status", "Unknown completeness"))
                self.integrity.set(f"Persistence verified | Capture: {loss} | Input hashes unchanged during replay")
                self.counts.set(f"Records verified/replayed: {summary.get('records_verified')}/{summary.get('records_replayed')}"
                                f"  ·  Nodes: {len(self.graph.nodes)}  ·  Edges: {len(self.graph.edges)}")
                self.status.set(f"Exports: {out}  |  Graph edges are not a complete raw event log.")
                self.clear_search()
                self.set_detail(summary)
            else:
                self.integrity.set("Analysis failed — no graph loaded.")
                self.status.set("Evidence and diagnostic outputs retained.")
                messagebox.showerror("Cannot open case", value)
        self.root.after(100, self.poll)

    def clear_search(self):
        self.query.set("")
        self.kind.set("All")
        self.search()

    def search(self):
        if self.graph is None:
            return
        self.matches = self.graph.search(self.query.get(), self.kind.get())
        self.node_page = 0
        self.show_nodes()

    def node_move(self, delta):
        if 0 <= self.node_page + delta <= max(0, (len(self.matches)-1)//PAGE):
            self.node_page += delta
            self.show_nodes()

    def show_nodes(self):
        self.nodes.delete(*self.nodes.get_children())
        start = self.node_page * PAGE
        if self.graph:
            for key in self.matches[start:start+PAGE]:
                n = self.graph.nodes[key]
                self.nodes.insert("", "end", iid=key, values=(n["type"].removeprefix("NODE_"),
                                  model.label(n), model.observed_state(n)))
        self.node_range.set(f"{start+1 if self.matches else 0}–{min(start+PAGE,len(self.matches))} / {len(self.matches)}")
        if self.selected and self.nodes.exists(self.selected):
            self.nodes.selection_set(self.selected)

    def select_row(self, _):
        ids = self.nodes.selection()
        if ids and ids[0] != self.selected:
            self.focus(ids[0])

    def focus(self, key):
        if not self.graph or key not in self.graph.nodes:
            return
        self.selected = key
        n = self.graph.nodes[key]
        self.focus_text.set(model.label(n))
        self.events = self.graph.timeline(key)
        self.edge_page = 0
        self.show_events()
        self.set_detail(model.node_details(n))
        if self.nodes.exists(key):
            self.nodes.selection_set(key)
            self.nodes.see(key)
        else:
            for item in self.nodes.selection():
                self.nodes.selection_remove(item)
        self.draw()

    def edge_move(self, delta):
        if 0 <= self.edge_page + delta <= max(0,(len(self.events)-1)//PAGE):
            self.edge_page += delta
            self.show_events()

    def show_events(self):
        self.timeline.delete(*self.timeline.get_children())
        start = self.edge_page * PAGE
        if self.graph:
            for i in self.events[start:start+PAGE]:
                e = self.graph.edges[i]
                self.timeline.insert("", "end", iid=str(i),
                    values=(e["timestamp_ns"], e["type"].removeprefix("EDGE_"),
                            model.label(self.graph.nodes[e["src"]]),
                            model.label(self.graph.nodes[e["dst"]])))
        self.edge_range.set(f"{start+1 if self.events else 0}–{min(start+PAGE,len(self.events))} / {len(self.events)}")

    def select_edge(self, _):
        ids = self.timeline.selection()
        if self.graph and ids:
            self.set_detail(model.edge_details(self.graph.edges[int(ids[0])]))

    def set_detail(self, data):
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", json.dumps(data, indent=2, ensure_ascii=True))
        self.detail.configure(state="disabled")

    def draw(self):
        c = self.canvas
        c.delete("all")
        if not self.graph or not self.selected:
            self.graph_note.set("Direct observed relationships only.")
            return
        key = self.selected
        neighbors = self.graph.neighbors(key)
        self.graph_note.set(f"{len(self.events)} incident edges · showing {min(NEIGHBORS,len(neighbors))}/{len(neighbors)} neighbors"
                            " (largest edge counts first). All incident edges are in Timeline.")
        w, h = max(c.winfo_width(), 360), max(c.winfo_height(), 260)
        cx, cy = w/2, h/2
        bw = min(180, w*.28)
        bh = min(50, h/7)
        def box(x, y, n, tag):
            c.create_rectangle(x-bw/2, y-bh/2, x+bw/2, y+bh/2,
                               fill=COLORS[n["type"]], outline="#64748b", tags=tag)
            text = model.label(n)
            c.create_text(x, y, text=text if len(text)<65 else text[:62]+"…",
                          width=bw-8, font=("Sans", 9), fill="#172334", tags=tag)
        for k,(other,counts) in enumerate(neighbors[:NEIGHBORS]):
            if other == key:
                c.create_text(cx, cy+bh, text=f"{counts[2]} self-relationships", fill="#475569")
                continue
            side = -1 if k%2==0 else 1
            x = cx + side*(w*.34)
            y = h*(k//2+1)/6
            outgoing, incoming, _ = counts
            a, b = cx+side*bw/2, x-side*bw/2
            if outgoing:
                c.create_line(a, cy-5, b, y-5, arrow="last", fill="#2563a5", width=1.5)
            if incoming:
                c.create_line(b, y+5, a, cy+5, arrow="last", fill="#94631b", width=1.5)
            c.create_text((a+b)/2, (cy+y)/2-10, text=f"{outgoing} out / {incoming} in",
                          font=("Sans", 8), fill="#334155")
            tag = f"neighbor{k}"
            box(x,y,self.graph.nodes[other],tag)
            c.tag_bind(tag,"<Button-1>",lambda _, n=other:self.focus(n))
        box(cx,cy,self.graph.nodes[key],"focus")
        c.tag_bind("focus","<Button-1>",lambda _:self.set_detail(model.node_details(self.graph.nodes[key])))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("case", nargs="?", type=Path)
    args = p.parse_args()
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        sys.exit("Run the investigator as a normal account, not sudo.")
    os.umask(0o077)
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        sys.exit(f"Cannot initialize desktop display: {exc}")
    Investigator(root, args.case)
    root.mainloop()


if __name__ == "__main__":
    main()
