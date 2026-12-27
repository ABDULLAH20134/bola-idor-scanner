#!/usr/bin/env python3
"""
BOLA Scanner - Two-Request Diff Edition

Paste TWO raw HTTP requests captured in Burp Suite:
  - ATTACKER request: your own session hitting some endpoint for your
    own object (e.g. your own order, your own vehicle, your own profile)
  - VICTIM request: the same endpoint, but for someone else's object
    (their id showed up because you saw it somewhere - a shared list,
    a leaked reference, another account you control, etc.)

The tool automatically:
  1. Parses both requests (method, URL, headers, cookies, body).
  2. Finds every ID-like value in each (URL path segments, query
     params, JSON/form body fields).
  3. Matches them up by position/name and keeps only the ones that
     actually differ between the two requests - these are your
     candidate authorization checks.
  4. For each one, resends the ATTACKER's request (same session/
     cookies) but with that single value swapped to the VICTIM's
     value, and reports whether the server handed back data it
     shouldn't have.

This mirrors what Burp's Autorize/Authorize extensions do, but works
standalone. Use only against targets you are authorized to test.

Requires: pip install requests
Run: python bola_scanner_diff_gui.py
"""

import csv
import json
import re
import threading
import time
import tkinter as tk
import warnings
from dataclasses import dataclass, asdict
from tkinter import ttk, filedialog, messagebox, scrolledtext
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

import requests
from urllib3.exceptions import InsecureRequestWarning


UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
NUMERIC_RE = re.compile(r'^\d+$')
ID_NAME_HINTS = ("id", "uid", "uuid", "vin", "user", "account", "order",
                  "session", "vehicle", "profile", "ref", "token")


@dataclass
class Candidate:
    location: str
    key: str
    value: str
    confidence: str


@dataclass
class MatchedParam:
    location: str
    key: str
    attacker_value: str
    victim_value: str
    selected: bool = True


@dataclass
class Finding:
    param_location: str
    param_key: str
    victim_value: str
    status_code: int
    response_len: int
    verdict: str
    note: str


def parse_raw_request(raw: str, use_https: bool):
    raw = raw.replace("\r\n", "\n")
    lines = raw.split("\n")
    if not lines or not lines[0].strip():
        raise ValueError("Empty request")
    request_line = lines[0].strip()
    parts = request_line.split(" ")
    if len(parts) < 2:
        raise ValueError("Could not parse the request line (expected 'METHOD /path HTTP/1.1')")
    method, path = parts[0], parts[1]

    headers = {}
    body_start = len(lines)
    for i, line in enumerate(lines[1:], start=1):
        if line.strip() == "":
            body_start = i + 1
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()

    body = "\n".join(lines[body_start:]).strip()
    host = headers.get("Host") or headers.get("host") or ""
    if not host:
        raise ValueError("No Host header found - Burp's raw copy should include one")

    scheme = "https" if use_https else "http"
    url = path if path.startswith("http") else f"{scheme}://{host}{path}"
    return {"method": method.upper(), "url": url, "headers": headers, "body": body}


def _looks_like_id_value(value):
    if not isinstance(value, str):
        value = str(value)
    if UUID_RE.match(value):
        return "high"
    if NUMERIC_RE.match(value) and len(value) <= 12 and value != "0":
        return "high"
    if len(value) in range(6, 21) and any(c.isdigit() for c in value) and any(c.isalpha() for c in value):
        return "medium"
    return None


def find_candidates(url, body):
    candidates = []
    parts = urlsplit(url)
    segments = [s for s in parts.path.split("/") if s]
    for idx, seg in enumerate(segments):
        conf = _looks_like_id_value(seg)
        if conf:
            candidates.append(Candidate(f"path[{idx}]", f"path[{idx}]", seg, conf))

    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        conf = _looks_like_id_value(v)
        name_hint = any(h in k.lower() for h in ID_NAME_HINTS)
        if conf or name_hint:
            candidates.append(Candidate("query", k, v, conf or "medium"))

    if body:
        try:
            data = json.loads(body)
            _scan_json(data, candidates, prefix="body")
        except (json.JSONDecodeError, TypeError):
            for k, v in parse_qsl(body, keep_blank_values=True):
                conf = _looks_like_id_value(v)
                name_hint = any(h in k.lower() for h in ID_NAME_HINTS)
                if conf or name_hint:
                    candidates.append(Candidate("form", k, v, conf or "medium"))
    return candidates


def _scan_json(obj, candidates, prefix):
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}"
            if isinstance(v, (dict, list)):
                _scan_json(v, candidates, path)
            else:
                sval = str(v)
                conf = _looks_like_id_value(sval)
                name_hint = any(h in k.lower() for h in ID_NAME_HINTS)
                if conf or name_hint:
                    candidates.append(Candidate("json", path, sval, conf or "medium"))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _scan_json(v, candidates, f"{prefix}[{i}]")


def match_candidates(attacker_cands, victim_cands):
    """Pair up candidates from both requests by (location-type, key), keep only ones that differ."""
    victim_map = {(c.location, c.key): c.value for c in victim_cands}
    matched = []
    for ac in attacker_cands:
        key = (ac.location, ac.key)
        if key in victim_map:
            vval = victim_map[key]
            if vval != ac.value:
                matched.append(MatchedParam(ac.location, ac.key, ac.value, vval))
    return matched


def apply_substitution(parsed_request, location, key, new_value):
    url = parsed_request["url"]
    body = parsed_request["body"]

    if location.startswith("path["):
        parts = urlsplit(url)
        segments = [s for s in parts.path.split("/") if s]
        idx = int(location[5:-1])
        if idx < len(segments):
            segments[idx] = new_value
        new_path = "/" + "/".join(segments)
        url = urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))

    elif location == "query":
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        pairs = [(k, new_value if k == key else v) for k, v in pairs]
        url = urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment))

    elif location == "form":
        pairs = parse_qsl(body, keep_blank_values=True)
        pairs = [(k, new_value if k == key else v) for k, v in pairs]
        body = urlencode(pairs)

    elif location == "json":
        try:
            data = json.loads(body)
            _set_json_path(data, key.split(".", 1)[1], new_value)
            body = json.dumps(data)
        except (json.JSONDecodeError, IndexError, KeyError):
            pass

    return url, body


def _set_json_path(obj, path, new_value):
    tokens = re.findall(r'[^.\[\]]+|\[\d+\]', path)
    cur = obj
    for i, tok in enumerate(tokens):
        is_last = (i == len(tokens) - 1)
        if tok.startswith("["):
            idx = int(tok[1:-1])
            if is_last:
                cur[idx] = new_value
            else:
                cur = cur[idx]
        else:
            if is_last:
                cur[tok] = new_value
            else:
                cur = cur[tok]


def looks_like_denial(status_code, body):
    if status_code in (401, 403, 404):
        return True
    markers = ["not authorized", "forbidden", "access denied", "not found", "permission"]
    lowered = (body or "").lower()
    return any(m in lowered for m in markers)


def send_request(parsed_request, url, body, timeout, verify):
    headers = dict(parsed_request["headers"])
    headers.pop("Content-Length", None)
    headers.pop("content-length", None)
    try:
        resp = requests.request(parsed_request["method"], url, headers=headers,
                                 data=body if body else None, timeout=timeout, verify=verify)
        return resp.status_code, resp.text, None
    except requests.RequestException as e:
        return None, "", str(e)


class BolaDiffGUI:
    def __init__(self, root):
        self.root = root
        root.title("BOLA Scanner - Two-Request Diff Edition")
        root.geometry("1140x780")
        root.minsize(760, 480)
        root.configure(bg="#0e1016")

        self.attacker_req = None
        self.victim_req = None
        self.matched_params = []
        self.findings = []
        self.stop_flag = False

        self._build_style()
        self._build_scroll_container()
        self._build_layout()

    def _build_scroll_container(self):
        """Wrap all content in a scrollable canvas so the window works on any screen size -
        mouse wheel and the scrollbar both move through the full page."""
        accent_bar = tk.Frame(self.root, bg=self.palette["violet"], height=3)
        accent_bar.pack(fill="x", side="top")

        outer = tk.Frame(self.root, bg=self.palette["bg"])
        outer.pack(fill="both", expand=True)

        self.canvas = tk.Canvas(outer, bg=self.palette["bg"], highlightthickness=0)
        vscroll = ttk.Scrollbar(outer, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=vscroll.set)

        self.canvas.pack(side="left", fill="both", expand=True)
        vscroll.pack(side="right", fill="y")

        self.content = ttk.Frame(self.canvas)
        self.content_window = self.canvas.create_window((0, 0), window=self.content, anchor="nw")

        def _on_content_configure(event):
            self.canvas.configure(scrollregion=self.canvas.bbox("all"))

        def _on_canvas_configure(event):
            # keep the inner frame as wide as the visible canvas
            self.canvas.itemconfig(self.content_window, width=event.width)

        self.content.bind("<Configure>", _on_content_configure)
        self.canvas.bind("<Configure>", _on_canvas_configure)

        def _on_mousewheel(event):
            # Windows/macOS send delta in multiples of 120; Linux uses Button-4/5
            self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        def _on_mousewheel_linux_up(event):
            self.canvas.yview_scroll(-3, "units")

        def _on_mousewheel_linux_down(event):
            self.canvas.yview_scroll(3, "units")

        self.canvas.bind_all("<MouseWheel>", _on_mousewheel)
        self.canvas.bind_all("<Button-4>", _on_mousewheel_linux_up)
        self.canvas.bind_all("<Button-5>", _on_mousewheel_linux_down)

    def _build_style(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        # --- palette ---
        bg = "#0e1016"          # deep charcoal-navy background
        panel = "#161923"       # panel surface
        panel_alt = "#1c2130"   # slightly lighter panel (inputs)
        border = "#2a2f3f"
        text = "#e9ecf4"
        muted = "#8b93ac"
        violet = "#8b7bff"      # primary accent
        violet_dim = "#5b4fb8"
        cyan = "#33d6c0"        # secondary accent / success
        pink = "#ff5d8f"        # danger / hit
        amber = "#ffb648"       # warning

        self.palette = dict(bg=bg, panel=panel, panel_alt=panel_alt, border=border,
                             text=text, muted=muted, violet=violet, violet_dim=violet_dim,
                             cyan=cyan, pink=pink, amber=amber)

        self.root.configure(bg=bg)

        style.configure("TFrame", background=bg)
        style.configure("Panel.TFrame", background=panel)
        style.configure("TLabel", background=bg, foreground=text, font=("Segoe UI", 9))
        style.configure("Panel.TLabel", background=panel, foreground=text, font=("Segoe UI", 9))
        style.configure("Title.TLabel", background=bg, foreground=violet, font=("Segoe UI Semibold", 19, "bold"))
        style.configure("Sub.TLabel", background=bg, foreground=muted, font=("Segoe UI", 9))
        style.configure("Section.TLabel", background=panel, foreground=cyan,
                         font=("Segoe UI Semibold", 10, "bold"))
        style.configure("Badge.TLabel", background=violet_dim, foreground="#ffffff",
                         font=("Segoe UI", 8, "bold"))

        style.configure("TButton", background=panel_alt, foreground=violet,
                         font=("Segoe UI Semibold", 9, "bold"), borderwidth=0,
                         focusthickness=0, padding=(14, 8))
        style.map("TButton",
                   background=[("active", "#262c40"), ("disabled", panel)],
                   foreground=[("disabled", muted)])

        style.configure("Accent.TButton", background=violet, foreground="#0e1016",
                         font=("Segoe UI Semibold", 9, "bold"), borderwidth=0, padding=(16, 9))
        style.map("Accent.TButton", background=[("active", "#a094ff"), ("disabled", panel_alt)])

        style.configure("Danger.TButton", background="#2a1620", foreground=pink,
                         font=("Segoe UI Semibold", 9, "bold"), borderwidth=0, padding=(14, 8))
        style.map("Danger.TButton", background=[("active", "#3a1c2a"), ("disabled", panel)])

        style.configure("TCheckbutton", background=panel, foreground=text, font=("Segoe UI", 9))
        style.map("TCheckbutton", background=[("active", panel)])

        style.configure("TEntry", fieldbackground=panel_alt, foreground=text,
                         insertcolor=violet, bordercolor=border, lightcolor=border,
                         darkcolor=border, borderwidth=1, padding=6)
        style.map("TEntry", bordercolor=[("focus", violet)])

        style.configure("Treeview", background=panel_alt, fieldbackground=panel_alt,
                         foreground=text, rowheight=24, borderwidth=0, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", background=panel, foreground=cyan,
                         font=("Segoe UI Semibold", 9, "bold"), borderwidth=0, padding=(6, 6))
        style.map("Treeview", background=[("selected", violet_dim)],
                   foreground=[("selected", "#ffffff")])
        style.layout("Treeview", [('Treeview.treearea', {'sticky': 'nswe'})])

        style.configure("TScrollbar", background=panel_alt, troughcolor=bg,
                         bordercolor=bg, arrowcolor=muted)

        style.configure("TSeparator", background=border)

    def _build_layout(self):
        p = self.palette

        header = ttk.Frame(self.content)
        header.pack(fill="x", padx=20, pady=(18, 8))
        title_row = ttk.Frame(header)
        title_row.pack(fill="x")
        tk.Label(title_row, text="◈", bg=p["bg"], fg=p["violet"],
                 font=("Segoe UI", 20, "bold")).pack(side="left", padx=(0, 8))
        ttk.Label(title_row, text="BOLA SCANNER", style="Title.TLabel").pack(side="left")
        tk.Label(title_row, text="  TWO-REQUEST DIFF  ", bg=p["violet_dim"], fg="#ffffff",
                 font=("Segoe UI", 8, "bold")).pack(side="left", padx=10, pady=(6, 0))
        ttk.Label(header, text="Paste your own (attacker) request and a victim's request. "
                               "Every differing id-like parameter gets tested automatically.",
                  style="Sub.TLabel").pack(anchor="w", pady=(4, 0))

        self.https_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(header, text="Use HTTPS for both", variable=self.https_var).pack(anchor="w", pady=(6, 0))

        ttk.Separator(self.content, orient="horizontal").pack(fill="x", padx=20, pady=(10, 0))

        # two side-by-side raw request boxes
        req_frame = ttk.Frame(self.content)
        req_frame.pack(fill="both", padx=20, pady=(14, 6))

        atk_panel = ttk.Frame(req_frame, style="Panel.TFrame")
        atk_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        ttk.Label(atk_panel, text="⚔  ATTACKER REQUEST", style="Section.TLabel").pack(anchor="w", padx=12, pady=(12, 0))
        ttk.Label(atk_panel, text="your own session, your own object", style="Panel.TLabel",
                  foreground=self.palette["muted"]).pack(anchor="w", padx=12, pady=(0, 6))
        self.attacker_text = scrolledtext.ScrolledText(atk_panel, height=10, width=54,
                                                          bg=self.palette["panel_alt"], fg=self.palette["text"],
                                                          insertbackground=self.palette["violet"],
                                                          font=("Cascadia Code", 9), bd=0,
                                                          highlightthickness=1,
                                                          highlightbackground=self.palette["border"],
                                                          highlightcolor=self.palette["violet"])
        self.attacker_text.pack(fill="both", padx=12, pady=(0, 12), expand=True)

        vic_panel = ttk.Frame(req_frame, style="Panel.TFrame")
        vic_panel.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        ttk.Label(vic_panel, text="🛡  VICTIM REQUEST", style="Section.TLabel").pack(anchor="w", padx=12, pady=(12, 0))
        ttk.Label(vic_panel, text="same endpoint, someone else's object", style="Panel.TLabel",
                  foreground=self.palette["muted"]).pack(anchor="w", padx=12, pady=(0, 6))
        self.victim_text = scrolledtext.ScrolledText(vic_panel, height=10, width=54,
                                                        bg=self.palette["panel_alt"], fg=self.palette["text"],
                                                        insertbackground=self.palette["cyan"],
                                                        font=("Cascadia Code", 9), bd=0,
                                                        highlightthickness=1,
                                                        highlightbackground=self.palette["border"],
                                                        highlightcolor=self.palette["cyan"])
        self.victim_text.pack(fill="both", padx=12, pady=(0, 12), expand=True)

        req_frame.columnconfigure(0, weight=1)
        req_frame.columnconfigure(1, weight=1)

        parse_row = ttk.Frame(self.content)
        parse_row.pack(fill="x", padx=20, pady=6)
        ttk.Button(parse_row, text="⇄  Compare requests", style="Accent.TButton",
                   command=self.compare_requests).pack(side="left")
        self.compare_status = ttk.Label(parse_row, text="", style="Sub.TLabel")
        self.compare_status.pack(side="left", padx=14)

        # matched params table
        match_frame = ttk.Frame(self.content, style="Panel.TFrame")
        match_frame.pack(fill="both", padx=20, pady=6)
        ttk.Label(match_frame, text="◎  DIFFERING PARAMETERS  ·  double-click a row to toggle",
                  style="Section.TLabel").pack(anchor="w", padx=12, pady=(12, 6))
        cols = ("test", "location", "key", "attacker_value", "victim_value")
        self.match_tree = ttk.Treeview(match_frame, columns=cols, show="headings", height=7)
        widths = (50, 90, 190, 220, 220)
        for c, w in zip(cols, widths):
            self.match_tree.heading(c, text=c.upper())
            self.match_tree.column(c, width=w, anchor="w")
        self.match_tree.pack(fill="both", padx=12, pady=(0, 12), expand=True)
        self.match_tree.bind("<Double-1>", self._toggle_selected)

        opts = ttk.Frame(self.content, style="Panel.TFrame")
        opts.pack(fill="x", padx=20, pady=6)
        self.insecure_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(opts, text="Skip TLS verification (self-signed / local lab)",
                         variable=self.insecure_var).pack(side="left", padx=12, pady=10)
        self.verbose_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(opts, text="Verbose log", variable=self.verbose_var).pack(side="left", padx=12)

        btns = ttk.Frame(self.content)
        btns.pack(fill="x", padx=20, pady=10)
        self.run_btn = ttk.Button(btns, text="▶  Test all selected parameters", style="Accent.TButton",
                                    command=self.start_scan)
        self.run_btn.pack(side="left", padx=(0, 8))
        self.stop_btn = ttk.Button(btns, text="■  Stop", style="Danger.TButton",
                                     command=self.stop_scan, state="disabled")
        self.stop_btn.pack(side="left", padx=(0, 8))
        self.export_btn = ttk.Button(btns, text="⤓  Export CSV", command=self.export_csv, state="disabled")
        self.export_btn.pack(side="left", padx=(0, 8))
        self.status_dot = tk.Label(btns, text="●", bg=self.palette["bg"], fg=self.palette["muted"],
                                     font=("Segoe UI", 10))
        self.status_dot.pack(side="right", padx=(0, 6))
        self.status_lbl = ttk.Label(btns, text="idle", style="Sub.TLabel")
        self.status_lbl.pack(side="right")

        results = ttk.Frame(self.content, style="Panel.TFrame")
        results.pack(fill="both", expand=True, padx=20, pady=(0, 8))
        ttk.Label(results, text="▤  RESULTS", style="Section.TLabel").pack(anchor="w", padx=12, pady=(10, 6))
        result_inner = ttk.Frame(results, style="Panel.TFrame")
        result_inner.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        cols2 = ("param", "victim_value", "status", "len", "verdict")
        self.result_tree = ttk.Treeview(result_inner, columns=cols2, show="headings", height=8)
        for c, w in zip(cols2, (200, 220, 80, 80, 150)):
            self.result_tree.heading(c, text=c.upper())
            self.result_tree.column(c, width=w, anchor="w")
        self.result_tree.pack(fill="both", expand=True, side="left")
        scroll = ttk.Scrollbar(result_inner, orient="vertical", command=self.result_tree.yview)
        scroll.pack(side="right", fill="y")
        self.result_tree.configure(yscrollcommand=scroll.set)
        self.result_tree.tag_configure("hit", foreground=self.palette["pink"])
        self.result_tree.tag_configure("ok", foreground=self.palette["cyan"])
        self.result_tree.tag_configure("err", foreground=self.palette["muted"])

        log_frame = ttk.Frame(self.content, style="Panel.TFrame")
        log_frame.pack(fill="both", padx=20, pady=(0, 18))
        ttk.Label(log_frame, text="▸  LOG", style="Section.TLabel").pack(anchor="w", padx=12, pady=(10, 6))
        self.log_box = scrolledtext.ScrolledText(log_frame, height=6, bg="#0a0c12",
                                                    fg=self.palette["muted"],
                                                    insertbackground=self.palette["muted"],
                                                    font=("Cascadia Code", 9), bd=0,
                                                    highlightthickness=1,
                                                    highlightbackground=self.palette["border"])
        self.log_box.pack(fill="both", padx=12, pady=(0, 12))

    def log(self, msg):
        self.log_box.insert("end", msg + "\n")
        self.log_box.see("end")

    def compare_requests(self):
        try:
            self.attacker_req = parse_raw_request(self.attacker_text.get("1.0", "end"), self.https_var.get())
            self.victim_req = parse_raw_request(self.victim_text.get("1.0", "end"), self.https_var.get())
        except ValueError as e:
            messagebox.showerror("Parse error", str(e))
            return

        atk_cands = find_candidates(self.attacker_req["url"], self.attacker_req["body"])
        vic_cands = find_candidates(self.victim_req["url"], self.victim_req["body"])
        self.matched_params = match_candidates(atk_cands, vic_cands)

        self.match_tree.delete(*self.match_tree.get_children())
        for m in self.matched_params:
            self.match_tree.insert("", "end", values=("✓" if m.selected else " ",
                                                        m.location, m.key, m.attacker_value, m.victim_value))

        self.compare_status.config(
            text=f"Attacker: {self.attacker_req['method']} {self.attacker_req['url']}  |  "
                 f"Victim: {self.victim_req['method']} {self.victim_req['url']}  |  "
                 f"{len(self.matched_params)} differing parameter(s) found")

        if not self.matched_params:
            self.log("[!] No differing id-like parameters found between the two requests. "
                     "Make sure both requests hit the SAME endpoint/shape, just for different objects.")
        else:
            self.log(f"[+] Found {len(self.matched_params)} differing parameter(s), all selected for testing by default.")

    def _toggle_selected(self, event):
        item = self.match_tree.identify_row(event.y)
        if not item:
            return
        idx = self.match_tree.index(item)
        self.matched_params[idx].selected = not self.matched_params[idx].selected
        m = self.matched_params[idx]
        self.match_tree.item(item, values=("✓" if m.selected else " ", m.location, m.key,
                                            m.attacker_value, m.victim_value))

    def start_scan(self):
        if not self.attacker_req or not self.matched_params:
            messagebox.showerror("Nothing to test", "Click 'Compare requests' first and make sure "
                                                      "at least one differing parameter was found.")
            return
        selected = [m for m in self.matched_params if m.selected]
        if not selected:
            messagebox.showerror("Nothing selected", "Double-click at least one row to select it for testing.")
            return

        self.result_tree.delete(*self.result_tree.get_children())
        self.log_box.delete("1.0", "end")
        self.findings = []
        self.stop_flag = False
        self.run_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.export_btn.config(state="disabled")
        self.status_lbl.config(text="scanning...")
        self.status_dot.config(fg=self.palette["cyan"])

        verify = not self.insecure_var.get()
        if not verify:
            warnings.simplefilter("ignore", InsecureRequestWarning)
            self.log("[!] Certificate verification disabled - local lab use only.")

        threading.Thread(target=self._run_thread, args=(selected, verify), daemon=True).start()

    def stop_scan(self):
        self.stop_flag = True
        self.log("[*] Stop requested...")

    def _run_thread(self, selected, verify):
        verbose = self.verbose_var.get()
        self.log(f"[*] Testing {len(selected)} parameter(s), each swapped one at a time into the "
                 f"attacker's own request/session...\n")

        for m in selected:
            if self.stop_flag:
                self.log("[*] Stopped by user.")
                break

            new_url, new_body = apply_substitution(self.attacker_req, m.location, m.key, m.victim_value)
            code, body, err = send_request(self.attacker_req, new_url, new_body, 8.0, verify)

            param_label = f"{m.location}:{m.key}"

            if err:
                f = Finding(m.location, m.key, m.victim_value, -1, 0, "ERROR", err)
                self.findings.append(f)
                self._add_row(f, param_label, "err")
                if verbose:
                    self.log(f"  [ERR] {param_label} -> {err}")
                time.sleep(0.3)
                continue

            blen = len(body)
            if looks_like_denial(code, body):
                verdict, tag = "OK (denied)", "ok"
            elif code == 200 and blen > 0:
                verdict, tag = "POSSIBLE BOLA", "hit"
            else:
                verdict, tag = "UNCLEAR", "err"

            f = Finding(m.location, m.key, m.victim_value, code, blen, verdict, "")
            self.findings.append(f)
            self._add_row(f, param_label, tag)
            if verbose or verdict == "POSSIBLE BOLA":
                self.log(f"  [{'!!' if tag=='hit' else 'ok'}] {param_label} -> tried victim value "
                         f"'{m.victim_value}' -> status={code} len={blen} -> {verdict}")
            time.sleep(0.3)

        hits = [x for x in self.findings if x.verdict == "POSSIBLE BOLA"]
        self.log(f"\n[*] Done. {len(hits)} possible BOLA finding(s) out of {len(self.findings)} parameter(s) tested.")
        if hits:
            self.log("[!] Manually verify each flagged parameter in Burp before reporting - "
                     "confirm the response body genuinely contains the victim's data.")
        self.root.after(0, self._finished)

    def _add_row(self, f: Finding, param_label, tag):
        self.root.after(0, lambda: self.result_tree.insert(
            "", "end", values=(param_label, f.victim_value, f.status_code, f.response_len, f.verdict),
            tags=(tag,)))

    def _finished(self):
        self.run_btn.config(state="normal")
        self.stop_btn.config(state="disabled")
        self.export_btn.config(state="normal" if self.findings else "disabled")
        self.status_lbl.config(text="idle")
        self.status_dot.config(fg=self.palette["muted"])

    def export_csv(self):
        if not self.findings:
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv",
                                             filetypes=[("CSV files", "*.csv")],
                                             initialfile="bola_findings_diff.csv")
        if not path:
            return
        with open(path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(asdict(self.findings[0]).keys()))
            writer.writeheader()
            for finding in self.findings:
                writer.writerow(asdict(finding))
        messagebox.showinfo("Exported", f"Findings saved to:\n{path}")


def main():
    root = tk.Tk()
    BolaDiffGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()