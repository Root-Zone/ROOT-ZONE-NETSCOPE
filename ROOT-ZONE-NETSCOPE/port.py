#!/usr/bin/env python3
# CyberSuite Ultra — NeoMatrix Edition (SAFE)
# Single-file Tkinter app — improved visuals, refactor, Blue–Teal Neon styling.
# Run: python3 cybersuite_ultra_neomatrix.py

import tkinter as tk
from tkinter import ttk, scrolledtext, filedialog, messagebox
import socket, threading, time, platform, subprocess, math, random, json, os, webbrowser, csv, errno, ipaddress, logging, tempfile
# Release identity integrity check. This detects casual edits to identity.py.
import hashlib as _hashlib
import pathlib as _pathlib
import sys as _sys
_identity_path = _pathlib.Path(__file__).resolve().with_name("identity.py")
_EXPECTED_IDENTITY_SHA256 = "5f731f047dec843033f15d65cef2239498cfae62074beeaa30f42b9449124b55"
try:
    _identity_digest = _hashlib.sha256(_identity_path.read_bytes()).hexdigest()
except OSError as _identity_error:
    print("[ROOT ZONE SECURITY] Identity file is missing or unreadable.", file=_sys.stderr)
    raise SystemExit(1) from _identity_error
if _identity_digest != _EXPECTED_IDENTITY_SHA256:
    print("[ROOT ZONE SECURITY] Identity verification failed. The release identity file was modified.", file=_sys.stderr)
    print("[ROOT ZONE SECURITY] Restore the original identity.py from the official ROOT-ZONE-NETSCOPE release.", file=_sys.stderr)
    raise SystemExit(1)

from identity import PRODUCT, DEVELOPER, VERSION
from concurrent.futures import ThreadPoolExecutor
from functools import wraps
import urllib.request, urllib.parse, urllib.error

# -----------------------
# ROOT ZONE — Premium Cyber UI Design System
# -----------------------
BG = "#07111B"
SIDEBAR = "#091925"
PANEL = "#102431"
CARD = "#0D202C"
CARD_ALT = "#112A37"
BORDER = "#1C3B49"
FIELD = "#061722"

NEON_TEAL = "#35E6E0"
NEON_BLUE = "#55B9FF"
NEON_GREEN = "#35D99A"
NEON_ACCENT = "#D5F4F5"
NEUTRAL = "#D5E7EC"
MUTED = "#8AA6B1"
WARN = "#F4BD63"
BAD = "#F07178"

FONT_SANS = ("Segoe UI", 10)
FONT_BOLD = ("Bahnschrift SemiBold", 15)
FONT_DISPLAY = ("Bahnschrift SemiBold", 22)
FONT_SECTION = ("Bahnschrift SemiBold", 12)
FONT_MONO = ("Cascadia Mono", 9)
FONT_BUTTON = ("Segoe UI Semibold", 10)

HISTORY_FILE = "neomatrix_history.json"
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("rootzone")

COMMON_PORTNAMES = {
    20:"FTP-DATA",21:"FTP",22:"SSH",23:"TELNET",25:"SMTP",
    53:"DNS",69:"TFTP",80:"HTTP",110:"POP3",123:"NTP",
    139:"NETBIOS",143:"IMAP",161:"SNMP",443:"HTTPS",445:"SMB",
    3306:"MySQL",3389:"RDP",8080:"HTTP-ALT"
}
PORT_RISK = {21:6,23:8,445:9,3389:7,3306:6}

# -----------------------
# Utilities
# -----------------------
def now_ts():
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())

def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        log.exception("Cannot read history file: %s", path)
        return {}


def save_json(path, data):
    temp = None
    try:
        directory = os.path.dirname(os.path.abspath(path))
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=directory, delete=False) as f:
            temp = f.name
            json.dump(data, f, indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
    except OSError:
        log.exception("Cannot save history file: %s", path)
        if temp and os.path.exists(temp):
            os.unlink(temp)


def try_resolve(host):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None

def safe_call(fn):
    @wraps(fn)
    def wrapper(*a, **k):
        try:
            return fn(*a, **k)
        except Exception as e:
            # best-effort logging if instance exists
            try:
                app = a[0]
                if hasattr(app, "_log"): app._log(f"Exception in {fn.__name__}: {e}")
            except Exception:
                pass
            return None
    return wrapper

def system_ping(host, timeout=1.0):
    plat = platform.system().lower()
    try:
        if "windows" in plat:
            cmd = ["ping", "-n", "1", "-w", str(int(timeout*1000)), host]
        else:
            cmd = ["ping", "-c", "1", "-W", str(int(timeout)), host]
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, universal_newlines=True, timeout=timeout+1)
        return True, out
    except subprocess.CalledProcessError as e:
        return False, getattr(e, "output", "")
    except Exception as e:
        return False, str(e)

# -----------------------
# Improved Scan Engine (safe, responsive)
# -----------------------
class ScanEngine:
    """Bounded worker pool; each worker owns its sockets and reports via a queue."""
    def __init__(self, ui_queue=None):
        self._stop = threading.Event()
        self._pause = threading.Event()
        self._lock = threading.Lock()
        self.ui_queue = ui_queue
        self.results = {}

    def stop(self): self._stop.set()
    def pause(self): self._pause.set()
    def resume(self): self._pause.clear()
    def reset(self):
        self._stop.clear()
        self._pause.clear()
        self.results = {}

    def _enqueue(self, event, payload):
        if self.ui_queue is not None:
            self.ui_queue.put((event, payload))

    def scan_targets(self, targets, ports, timeout=0.35, threads=64, do_udp=False, banner=True, concurrent_targets=3, reset=True):
        if reset: self.reset()
        if not math.isfinite(timeout) or not 0 < timeout <= 60 or not 1 <= threads <= 200:
            raise ValueError("Timeout must be 0–60 seconds and threads must be 1–200")
        start = time.monotonic()
        total = len(targets) * len(ports) * (2 if do_udp else 1)
        done = 0
        self._enqueue("started", {"targets": targets})
        jobs = queue.Queue(maxsize=max(threads * 2, 2))

        def worker():
            nonlocal done
            while True:
                job = jobs.get()
                try:
                    if job is None: return
                    target, ip, port, protocol = job
                    while self._pause.is_set() and not self._stop.wait(0.05): pass
                    if self._stop.is_set(): continue
                    info = {}
                    try:
                        kind = socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
                        with socket.socket(socket.AF_INET, kind) as sock:
                            sock.settimeout(timeout)
                            if protocol == "tcp":
                                code = sock.connect_ex((ip, port))
                                if code == 0:
                                    info['tcp'] = 'open'
                                    if banner:
                                        try:
                                            sock.settimeout(min(timeout, 0.8))
                                            info['banner'] = sock.recv(512).decode(errors='replace').strip() or None
                                        except (socket.timeout, OSError): pass
                                elif code in (errno.ECONNREFUSED, 10061): info['tcp'] = 'closed'
                                elif code in (errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH, 10060, 10065, 10051): info['tcp'] = 'filtered'
                                else: info['tcp'] = 'error'
                            else:
                                sock.sendto(b"\x00", (ip, port))
                                try:
                                    data, _ = sock.recvfrom(512)
                                    info.update(udp='open', udp_banner=data.decode(errors='replace').strip() or None)
                                except socket.timeout: info['udp'] = 'open|filtered (no reply)'
                    except OSError as exc:
                        info[protocol] = 'error'
                        log.debug("Probe failed: %s", exc)
                    with self._lock:
                        self.results.setdefault(target, {}).setdefault(port, {}).update(info)
                        done += 1
                        count = done
                    self._enqueue('tcp_result', {'target': target, 'port': port, 'info': info})
                    elapsed = max(.001, time.monotonic() - start)
                    speed = count / elapsed
                    self._enqueue('progress', {'done': count, 'total': total, 'speed': speed, 'eta': (total-count)/speed})
                finally:
                    jobs.task_done()

        workers = [threading.Thread(target=worker, daemon=True) for _ in range(threads)]
        for w in workers: w.start()
        try:
            for target in targets:
                if self._stop.is_set(): break
                ip = try_resolve(target)
                if not ip:
                    self._enqueue('error', {'msg': f'Cannot resolve {target}'})
                    continue
                for port in ports:
                    if self._stop.is_set(): break
                    for protocol in (('tcp', 'udp') if do_udp else ('tcp',)):
                        while not self._stop.is_set():
                            try:
                                jobs.put((target, ip, port, protocol), timeout=.1)
                                break
                            except queue.Full: pass
        finally:
            for _ in workers: jobs.put(None)
            for w in workers: w.join()
        self._enqueue('finished', {'elapsed': time.monotonic() - start, 'results': self.results, 'stopped': self._stop.is_set()})
        return self.results

# -----------------------
# Web Analyzer (safe)
# -----------------------
class WebAnalyzer:
    COMMON_HEADERS = ["Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy"]
    ADMIN_PATHS = ["/admin", "/administrator", "/login", "/wp-admin", "/admin/login.php", "/manage"]
    UA = "CyberSuite-Ultra-NeoMatrix/1.0 (read-only)"

    def __init__(self, timeout=4):
        self.timeout = timeout

    def build_base(self, host, scheme="https"):
        return f"{scheme}://{host}"

    def fetch_head(self, url):
        try:
            req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": self.UA})
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                headers = dict(resp.headers)
                return {"status": resp.getcode(), "headers": headers}
        except urllib.error.HTTPError as e:
            try:
                return {"status": e.code, "headers": dict(e.headers or {})}
            except Exception:
                return {"status": getattr(e, "code", None), "headers": {}}
        except Exception as e:
            return {"error": str(e)}

    def fetch_get_small(self, url, max_bytes=4096):
        try:
            req = urllib.request.Request(url, method="GET", headers={"User-Agent": self.UA})
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                headers = dict(resp.headers)
                data = resp.read(max_bytes)
                return {"status": resp.getcode(), "headers": headers, "body": data.decode(errors="ignore")}
        except Exception:
            return None

    def fetch_robots(self, base_url):
        try:
            robots = urllib.parse.urljoin(base_url, "/robots.txt")
            req = urllib.request.Request(robots, method="GET", headers={"User-Agent": self.UA})
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.read(4096).decode(errors="ignore")
        except Exception:
            return None

    def check_admin_paths(self, base_url, paths=None):
        if paths is None:
            paths = self.ADMIN_PATHS
        found = []
        for p in paths:
            url = urllib.parse.urljoin(base_url, p)
            try:
                req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": self.UA})
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    if resp.status < 400:
                        found.append((p, resp.status))
            except urllib.error.HTTPError as e:
                if e.code in (200,301,302,403):
                    found.append((p, e.code))
            except Exception:
                continue
        return found

    def analyze(self, host, try_https_first=True):
        schemes = ["https", "http"] if try_https_first else ["http", "https"]
        for scheme in schemes:
            base = self.build_base(host, scheme=scheme)
            head = self.fetch_head(base)
            if head.get("error") is None and head.get("status"):
                robots = self.fetch_robots(base)
                admin = self.check_admin_paths(base)
                sec_headers = {h: {k.lower(): v for k, v in head.get("headers", {}).items()}.get(h.lower()) for h in self.COMMON_HEADERS}
                return {"scheme": scheme, "base": base, "status": head.get("status"), "headers": head.get("headers", {}), "security_headers": sec_headers, "robots": robots, "admin_paths": admin}
            small = self.fetch_get_small(base)
            if small:
                sec_headers = {h: {k.lower(): v for k, v in small.get("headers", {}).items()}.get(h.lower()) for h in self.COMMON_HEADERS}
                robots = self.fetch_robots(base)
                admin = self.check_admin_paths(base)
                return {"scheme": scheme, "base": base, "status": small.get("status"), "headers": small.get("headers", {}), "security_headers": sec_headers, "robots": robots, "admin_paths": admin}
        return {"error": "No reachable HTTP(S) service"}

# -----------------------
# Minimal AI advisor (rule-based)
# -----------------------
def ai_advisor(results, web_reports=None):
    adv = {}
    for host, recs in results.items():
        lines = []
        open_ports = [p for p, r in recs.items() if r.get("tcp") == "open" or r.get("udp") == "open"]
        if not open_ports:
            lines.append("No open ports detected in these probes; this does not establish that the host is secure.")
        else:
            lines.append(f"Open ports: {', '.join(map(str, open_ports))}. Consider limiting exposure.")
        risky = [p for p in open_ports if PORT_RISK.get(p, 0) >= 7]
        if risky:
            lines.append("High-risk ports found: " + ", ".join(map(str, risky)) + ". Prioritize patching & firewall rules.")
        if web_reports and host in web_reports and not web_reports[host].get("error"):
            sec = web_reports[host].get("security_headers", {})
            missing = [h for h, v in sec.items() if v is None]
            if missing:
                lines.append("Missing web security headers: " + ", ".join(missing) + ". Add them.")
            else:
                lines.append("Key web security headers present.")
        lines.append("General: strong auth, principle of least privilege, patch, monitor logs.")
        adv[host] = lines
    return adv

# -----------------------
# Main App: NeoMatrix UI (refactored)
# -----------------------
import queue

class NeoMatrixApp:
    def __init__(self, root):
        self.root = root
        self.root.title(f"{PRODUCT} | {VERSION}")
        self.root.configure(bg=BG)
        self.root.geometry("1200x800")

        self.history = load_json(HISTORY_FILE)
        self.ui_q = queue.Queue()
        self.scan_engine = ScanEngine(ui_queue=self.ui_q)
        self.web_analyzer = WebAnalyzer(timeout=4)
        self.latest_results = {}
        self.latest_web = {}
        self.latest_osint = {}

        self._build_ui()
        # The old canvas effects were obscured by opaque pages and wasted CPU.
        self._start_ui_loop()

        # restore history UI lists
        self._refresh_report_list()
        self._log("Ready")
        self._animate_system_status()

    # -------------------
    # UI helpers
    # -------------------
    def _animate_system_status(self):
        """Subtle living status indicator; deliberately low-frequency for low CPU use."""
        if not hasattr(self, "status_label") or not self.status_label.winfo_exists():
            return
        try:
            current = self.status_label.cget("fg")
            self.status_label.configure(fg=NEON_TEAL if current == NEON_GREEN else NEON_GREEN)
            self.root.after(1100, self._animate_system_status)
        except tk.TclError:
            return

    def _blend_hex(self, a_hex, b_hex, t):
        def h2rgb(h): return tuple(int(h[i:i+2],16) for i in (1,3,5))
        def rgb2h(r,g,b): return f"#{r:02x}{g:02x}{b:02x}"
        ra,ga,ba = h2rgb(a_hex); rb,gb,bb = h2rgb(b_hex)
        r = int(ra + (rb-ra)*t); g = int(ga + (gb-ga)*t); b = int(ba + (bb-ba)*t)
        return rgb2h(r,g,b)

    def _neon_button(self, parent, text, cmd, accent=NEON_TEAL, padx=19, pady=10):
        """High-contrast, consistent action button with distinct semantic colors."""
        dark_text = "#04131A"
        base_bg = self._blend_hex(accent, BG, 0.78)
        base_fg = accent
        hover_bg = accent
        hover_fg = dark_text
        b = tk.Button(
            parent, text=text, command=cmd,
            bg=base_bg, fg=base_fg,
            activebackground=hover_bg, activeforeground=hover_fg,
            disabledforeground="#607985", bd=0,
            padx=padx, pady=pady, relief="flat", cursor="hand2",
            font=FONT_BUTTON, highlightthickness=1,
            highlightbackground=accent, highlightcolor=accent,
            takefocus=True, borderwidth=0
        )
        b._rz_colors = (base_bg, base_fg, hover_bg, hover_fg, accent)
        b.bind("<Enter>", lambda e, w=b: self._button_state(w, True))
        b.bind("<Leave>", lambda e, w=b: self._button_state(w, False))
        b.bind("<FocusIn>", lambda e, w=b: w.config(highlightthickness=2))
        b.bind("<FocusOut>", lambda e, w=b: w.config(highlightthickness=1))
        return b

    def _button_state(self, widget, hovering):
        try:
            if str(widget["state"]) == "disabled":
                return
            base_bg, base_fg, hover_bg, hover_fg, accent = widget._rz_colors
            widget.config(bg=hover_bg if hovering else base_bg,
                          fg=hover_fg if hovering else base_fg)
        except (tk.TclError, AttributeError):
            pass

    def _panel(self, parent, padx=16, pady=14):
        """Shared cyber-surface used by every workspace page."""
        panel = tk.Frame(parent, bg=CARD, highlightthickness=1,
                         highlightbackground="#245365", padx=padx, pady=pady)
        # A restrained neon rail gives every panel the same premium visual language.
        rail = tk.Frame(panel, bg=NEON_TEAL, height=2)
        rail.place(x=0, y=0, relwidth=1)
        return panel

    def _page_heading(self, parent, title, subtitle=None, color=NEON_TEAL, compact=False):
        """Consistent immersive page header with a luminous title rail."""
        wrap = tk.Frame(parent, bg=BG, highlightthickness=1,
                        highlightbackground="#153746", padx=12, pady=(6 if compact else 10))
        wrap.pack(fill="x", padx=24, pady=((5, 7) if compact else (10, 14)))
        tk.Label(wrap, text="◈  ROOT ZONE  /  ACTIVE MODULE  ◈", bg=BG,
                 fg=MUTED, font=("Cascadia Mono", 8, "bold"), anchor="center").pack(fill="x")
        title_label = tk.Label(wrap, text=title.upper(), bg=BG, fg=color,
                 font=("Bahnschrift SemiBold", 20 if compact else 23), anchor="center")
        title_label.pack(fill="x", pady=(4, 1))
        if subtitle:
            tk.Label(wrap, text=subtitle, bg=BG, fg=NEUTRAL,
                     font=("Segoe UI Semibold", 9), anchor="center").pack(fill="x", pady=(2, 5))
        tk.Frame(wrap, bg=color, height=2).pack(fill="x", padx=110, pady=(4, 0))
        return wrap

    def _hint_strip(self, parent, title, body, example=None, accent=NEON_BLUE, compact=False):
        """Compact, readable in-app guidance with a practical example."""
        box = tk.Frame(parent, bg="#0A202D", highlightthickness=1,
                       highlightbackground=accent, padx=13, pady=(5 if compact else 8))
        box.pack(fill="x", padx=28, pady=(0, 10))
        tk.Label(box, text=f"◈  {title.upper()}", bg="#0A202D", fg=accent,
                 font=("Bahnschrift SemiBold", 9)).pack(anchor="center")
        tk.Label(box, text=body, bg="#0A202D", fg=NEUTRAL,
                 font=("Segoe UI", 9), wraplength=1100, justify="center").pack(fill="x", pady=((1, 0) if compact else (3, 1)))
        if example:
            tk.Label(box, text=f"EXAMPLE  ›  {example}", bg="#0A202D", fg=MUTED,
                     font=FONT_MONO, wraplength=1100, justify="center").pack(fill="x", pady=((1, 0) if compact else (2, 0)))
        return box

    def _style_entry(self, entry, width=None):
        """Premium input styling shared by every single-line field."""
        entry.configure(
            bg="#081C28", fg="#E7FAFC", insertbackground=NEON_TEAL,
            selectbackground="#176B78", selectforeground="#FFFFFF",
            relief="flat", bd=0, highlightthickness=2,
            highlightbackground="#244957", highlightcolor=NEON_TEAL,
            font=("Segoe UI", 11), justify="center",
            disabledbackground="#0A1720", disabledforeground=MUTED,
        )
        if width:
            entry.configure(width=width)
        # A restrained glow on focus, with a distinct hover edge.
        entry.bind("<FocusIn>", lambda _e, w=entry: w.configure(highlightbackground=NEON_TEAL, highlightthickness=2), add="+")
        entry.bind("<FocusOut>", lambda _e, w=entry: w.configure(highlightbackground="#244957", highlightthickness=2), add="+")
        entry.bind("<Enter>", lambda _e, w=entry: w.configure(highlightbackground=NEON_BLUE), add="+")
        entry.bind("<Leave>", lambda _e, w=entry: w.configure(highlightbackground=NEON_TEAL if w.focus_get() else "#244957"), add="+")
        return entry

    def _style_text(self, widget):
        widget.configure(bg=FIELD, fg=NEON_GREEN, insertbackground=NEON_TEAL,
                         selectbackground="#1D6470", selectforeground="#FFFFFF",
                         relief="flat", bd=0, highlightthickness=1,
                         highlightbackground=BORDER, highlightcolor=NEON_TEAL,
                         font=FONT_MONO, padx=10, pady=9, wrap="word")
        return widget

    def _field_label(self, parent, text, column=None, row=None, **grid):
        label = tk.Label(parent, text=text.upper(), bg=CARD, fg=MUTED,
                         font=("Segoe UI Semibold", 8))
        if row is not None:
            label.grid(row=row, column=column, **grid)
        return label

    def _pulse_widget(self, w, color="#22f7ff", steps=6, dur=300):
        try:
            base = w.cget("bg")
        except Exception:
            base = "#021317"
        def step(i=0):
            t = (1 + math.sin(i/float(steps)*math.pi))/2.0
            def h2rgb(h): return tuple(int(h[i:i+2],16) for i in (1,3,5))
            rb,gb,bb = h2rgb(base); rc,gc,bc = h2rgb(color)
            r = int(rb + (rc-rb)*t); g = int(gb + (gc-gb)*t); b = int(bb + (bc-bb)*t)
            try:
                w.config(bg=f"#{r:02x}{g:02x}{b:02x}")
            except Exception:
                pass
            if i < steps:
                w.after(int(dur/steps), lambda: step(i+1))
            else:
                try: w.config(bg=base)
                except: pass
        step(0)

    # -------------------
    # Build UI Layout
    # -------------------
    def _build_ui(self):
        self.root.configure(bg=BG)
        self.root.minsize(1040, 700)
        self.root.geometry("1360x820")
        self.root.option_add("*Font", FONT_SANS)

        # Persistent left navigation rail
        self.sidebar = tk.Frame(self.root, bg=SIDEBAR, width=224,
                                highlightthickness=0)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)

        brand = tk.Frame(self.sidebar, bg=SIDEBAR)
        brand.pack(fill="x", padx=18, pady=(25, 24))
        tk.Label(brand, text="ROOT ZONE", bg=SIDEBAR, fg=NEON_BLUE,
                 font=("Bahnschrift SemiBold", 20)).pack(anchor="center")
        tk.Label(brand, text="NETWORK INTELLIGENCE", bg=SIDEBAR, fg=NEON_TEAL,
                 font=("Segoe UI Semibold", 8)).pack(anchor="center", pady=(5, 0))
        tk.Frame(brand, bg=BORDER, height=1).pack(fill="x", pady=(18, 0))

        nav_title = tk.Label(self.sidebar, text="WORKSPACE", bg=SIDEBAR,
                             fg="#64818E", font=("Segoe UI Semibold", 8))
        nav_title.pack(anchor="w", padx=22, pady=(0, 8))
        self.menu_buttons = {}
        menu = [("◈   Dashboard", "dashboard"), ("⌁   Port Scanner", "scanner"),
                ("◎   Web Analyzer", "web"), ("⌘   OSINT", "osint"),
                ("⌖   Network", "network"), ("▣   Simulator", "sim"),
                ("▤   Reports", "reports"), ("✧   Advisor", "advisor"),
                ("ⓘ   Help", "help")]
        for txt, key in menu:
            btn = tk.Button(self.sidebar, text=txt,
                            command=lambda k=key: self.show_page(k),
                            bg=SIDEBAR, fg=NEUTRAL, activebackground="#16404D",
                            activeforeground=NEON_TEAL, font=("Segoe UI Semibold", 10),
                            anchor="w", padx=18, pady=13, bd=0, relief="flat",
                            cursor="hand2", highlightthickness=1,
                            highlightbackground=SIDEBAR, highlightcolor=NEON_TEAL)
            btn.pack(fill="x", padx=10, pady=3)
            btn.bind("<Enter>", lambda e, w=btn, k=key: w.config(
                bg=CARD_ALT, fg=NEON_TEAL) if getattr(self, "_active_page", "dashboard") != k else None)
            btn.bind("<Leave>", lambda e, w=btn, k=key: self._nav_button_reset(w, k))
            self.menu_buttons[key] = btn

        footer = tk.Frame(self.sidebar, bg=SIDEBAR)
        footer.pack(side="bottom", fill="x", padx=18, pady=18)
        tk.Frame(footer, bg=BORDER, height=1).pack(fill="x", pady=(0, 10))
        tk.Label(footer, text=f"{PRODUCT}  •  {VERSION}", bg=SIDEBAR,
                 fg=MUTED, font=FONT_MONO).pack(anchor="center")
        tk.Label(footer, text=f"Developed by {DEVELOPER}", bg=SIDEBAR,
                 fg="#54727E", font=("Segoe UI", 8)).pack(anchor="center", pady=(4, 0))

        # Main workspace and top command bar
        self.workspace = tk.Frame(self.root, bg=BG)
        self.workspace.pack(side="right", fill="both", expand=True)
        top = tk.Frame(self.workspace, bg=PANEL, height=62,
                       highlightthickness=0)
        top.pack(fill="x")
        top.pack_propagate(False)
        tk.Label(top, text="ROOT ZONE   /   NETWORK CONSOLE", bg=PANEL,
                 fg=NEON_TEAL, font=FONT_BOLD).pack(side="left", padx=26)
        self.status_label = tk.Label(top, text="●  SYSTEM READY", bg=PANEL,
                                     fg=NEON_GREEN, font=FONT_MONO)
        self.status_label.pack(side="right", padx=24)

        self.content = tk.Frame(self.workspace, bg=BG)
        self.content.pack(fill="both", expand=True)
        self.canvas = tk.Canvas(self.content, bg=BG, highlightthickness=0)
        self.canvas.place(relx=0, rely=0, relwidth=1, relheight=1)

        self.pages = {}
        self._create_dashboard()
        self._create_scanner_page()
        self._create_web_page()
        self._create_osint_page()
        self._create_network_page()
        self._create_simulator_page()
        self._create_reports_page()
        self._create_advisor_page()
        self._create_help_page()
        self.show_page("dashboard")

    def _nav_button_reset(self, widget, key):
        try:
            active = getattr(self, "_active_page", "dashboard") == key
            widget.config(bg=("#153746" if active else SIDEBAR),
                          fg=(NEON_TEAL if active else NEUTRAL))
        except tk.TclError:
            pass

    # -------------------
    # Visuals & Animations
    # -------------------
    def _init_visuals(self):
        self._particles = []
        self._spawn_particles(28)
        self._particle_anim()
        self._radar_angle = 0.0
        self._radar_anim()
        self._scan_offset = 0
        self._scan_anim()
        self._progress_angle = 0.0
        self._progress_anim()

    def _spawn_particles(self, n=20):
        w = max(800, self.content.winfo_width() or 1000)
        h = max(400, self.content.winfo_height() or 700)
        self._particles = []
        for _ in range(n):
            self._particles.append({
                "x": random.uniform(20, w-20),
                "y": random.uniform(20, h-20),
                "dx": random.uniform(-0.5,0.5),
                "dy": random.uniform(-0.15,0.15),
                "size": random.uniform(1.0,4.0),
                "life": random.uniform(4,18),
            })

    def _particle_anim(self):
        c = self.canvas
        c.delete("particles")
        w = max(800, self.content.winfo_width() or 1000)
        h = max(400, self.content.winfo_height() or 700)
        for p in self._particles:
            p["x"] += p["dx"]; p["y"] += p["dy"]; p["life"] -= 0.02
            if p["life"] <= 0 or p["x"] < 0 or p["x"] > w or p["y"] < 0 or p["y"] > h:
                p.update({"x": random.uniform(20,w-20), "y": random.uniform(20,h-20), "dx": random.uniform(-0.5,0.5), "dy": random.uniform(-0.15,0.15), "size": random.uniform(1.0,4.0), "life": random.uniform(4,18)})
            t = (p["x"]%1000)/1000.0
            color = self._blend_hex(NEON_TEAL, NEON_BLUE, t)
            s = p["size"]
            c.create_oval(p["x"], p["y"], p["x"]+s, p["y"]+s, fill=color, outline="", tags="particles")
        self.root.after(80, self._particle_anim)

    def _radar_anim(self):
        c = self.canvas
        c.delete("radar")
        cx, cy, r = 120, 540, 90
        c.create_oval(cx-r, cy-r, cx+r, cy+r, outline=self._blend_hex(NEON_TEAL, NEON_GREEN, 0.2), width=2, tags="radar")
        steps = 18
        for i in range(steps):
            a = (2*math.pi*i)/steps + self._radar_angle
            x = cx + math.cos(a)*r; y = cy + math.sin(a)*r
            color = self._blend_hex(NEON_TEAL, NEON_BLUE, i/steps)
            c.create_line(cx, cy, x, y, fill=color, tags="radar", width=1)
        sweep = self._radar_angle
        x2 = cx + math.cos(sweep)*r; y2 = cy + math.sin(sweep)*r
        c.create_line(cx, cy, x2, y2, fill=NEON_TEAL, width=3, tags="radar")
        self._radar_angle += 0.12
        if self._radar_angle > 2*math.pi: self._radar_angle -= 2*math.pi
        self.root.after(100, self._radar_anim)

    def _scan_anim(self):
        c = self.canvas
        c.delete("scanlines")
        w = max(800, self.content.winfo_width() or 1000)
        h = max(400, self.content.winfo_height() or 700)
        for i in range(6):
            y = ((self._scan_offset + i*48) % (h+60)) - 60
            color = self._blend_hex(NEON_BLUE, NEON_TEAL, i/6)
            c.create_rectangle(0, y, w, y+8, fill=color, stipple="gray25", outline="", tags="scanlines")
        self._scan_offset += 4
        self.root.after(90, self._scan_anim)

    def _progress_anim(self):
        c = self.canvas
        c.delete("progress_ring")
        w = max(900, self.content.winfo_width() or 1000)
        x = w - 140; y = 44; r = 28
        c.create_oval(x-r-2, y-r-2, x+r+2, y+r+2, fill="#021617", outline=self._blend_hex(NEON_TEAL, NEON_BLUE, 0.2), tags="progress_ring")
        steps = 20
        for i in range(steps):
            ang = self._progress_angle + (i * 2*math.pi / steps)
            x1 = x + math.cos(ang) * r * 0.6; y1 = y + math.sin(ang) * r * 0.6
            x2 = x + math.cos(ang) * r; y2 = y + math.sin(ang) * r
            color = self._blend_hex(NEON_TEAL, NEON_BLUE, i/steps)
            c.create_line(x1, y1, x2, y2, fill=color, width=2, tags="progress_ring")
        self._progress_angle += 0.18
        if self._progress_angle > 2*math.pi: self._progress_angle -= 2*math.pi
        self.root.after(70, self._progress_anim)

    # -------------------
    # Page Creation (concise)
    # -------------------
    def _create_dashboard(self):
        f = tk.Frame(self.content, bg=BG); self.pages["dashboard"] = f
        self._page_heading(f, "Command Dashboard", "LIVE NETWORK OVERVIEW  •  ROOT ZONE", NEON_TEAL)
        self._hint_strip(f, "Mission Control", "Your activity hub: review recent targets, open-port findings and saved reports. Start with a small authorized test, then inspect the detailed module output.", "Scan 127.0.0.1, then review the result in Port Scanner.", NEON_TEAL)
        cards = tk.Frame(f, bg=BG); cards.pack(fill="x", padx=26, pady=(0, 16))
        cards.grid_columnconfigure((0, 1, 2), weight=1, uniform="metric")
        self.card_hosts = self._card(cards, "RECENT HOSTS", "—")
        self.card_open = self._card(cards, "OPEN PORTS", "0")
        self.card_reports = self._card(cards, "SAVED REPORTS", str(len(self.history.get("reports", []))))
        monitor = self._panel(f, padx=16, pady=12); monitor.pack(fill="both", expand=True, padx=26, pady=(0, 18))
        tk.Label(monitor, text="ACTIVITY MONITOR", bg=CARD, fg=NEON_TEAL,
                 font=FONT_SECTION).pack(anchor="center", pady=(0, 10))
        self.activity = scrolledtext.ScrolledText(monitor, height=12)
        self._style_text(self.activity).pack(fill="both", expand=True)
        self.activity.insert("end", now_ts()+"  SYSTEM READY.\n")

    def _card(self, parent, title, value):
        c = self._panel(parent, padx=18, pady=16)
        c.grid(row=0, column=len(getattr(parent, "_rz_cards", [])), sticky="nsew", padx=7)
        if not hasattr(parent, "_rz_cards"):
            parent._rz_cards = []
        parent._rz_cards.append(c)
        tk.Label(c, text=title, bg=CARD, fg=MUTED,
                 font=("Segoe UI Semibold", 8)).pack(anchor="center")
        v = tk.Label(c, text=value, bg=CARD, fg=NEON_TEAL,
                     font=("Bahnschrift SemiBold", 22))
        v.pack(anchor="center", pady=(5, 0))
        return v

    def _create_scanner_page(self):
        f = tk.Frame(self.content, bg=BG); self.pages["scanner"] = f
        self._page_heading(f, "Port Scanner", "CONTROLLED TCP / UDP SERVICE DISCOVERY", NEON_BLUE, compact=True)
        self._hint_strip(f, "Scan Profiles & Examples", "Use a narrow range for a quick check. Increase the range only when needed. UDP results may remain open|filtered when no definitive reply is received.", "127.0.0.1  •  ports 22,80,443  •  timeout 0.5s  •  32 threads", NEON_BLUE, compact=True)
        form = self._panel(f, padx=18, pady=7); form.pack(fill="x", padx=24, pady=(0, 6))
        tk.Label(form, text="SCAN TARGETS", bg=CARD, fg=MUTED,
                 font=("Segoe UI Semibold", 8)).pack(anchor="center", pady=(0, 3))
        self.targets_text = scrolledtext.ScrolledText(form, height=2, width=80)
        self._style_text(self.targets_text).pack(fill="x", padx=12, ipady=0)
        self.targets_text.insert("1.0", "127.0.0.1")

        fields = tk.Frame(form, bg=CARD); fields.pack(anchor="center", pady=(6, 1))
        for col, weight in enumerate((3, 1, 1, 1, 1, 1)):
            fields.grid_columnconfigure(col, weight=weight)
        tk.Label(fields, text="PORT RANGE", bg=CARD, fg=MUTED, font=("Segoe UI Semibold", 8)).grid(row=0,column=0,padx=7,pady=(0,5))
        tk.Label(fields, text="TIMEOUT (S)", bg=CARD, fg=MUTED, font=("Segoe UI Semibold", 8)).grid(row=0,column=1,padx=7,pady=(0,5))
        tk.Label(fields, text="THREADS", bg=CARD, fg=MUTED, font=("Segoe UI Semibold", 8)).grid(row=0,column=2,padx=7,pady=(0,5))
        self.ports_entry = self._style_entry(tk.Entry(fields, width=28)); self.ports_entry.grid(row=1,column=0,padx=7); self.ports_entry.insert(0,"1-1024")
        self.timeout_entry = self._style_entry(tk.Entry(fields, width=10)); self.timeout_entry.grid(row=1,column=1,padx=7); self.timeout_entry.insert(0,"0.35")
        self.threads_entry = self._style_entry(tk.Entry(fields, width=9)); self.threads_entry.grid(row=1,column=2,padx=7); self.threads_entry.insert(0,"64")
        tk.Label(fields, text="QUICK PROFILE", bg=CARD, fg=MUTED, font=("Segoe UI Semibold", 8)).grid(row=0,column=3,padx=(12,5),pady=(0,5))
        self.scan_profile = tk.StringVar(value="Balanced")
        profile_box = ttk.Combobox(fields, textvariable=self.scan_profile, values=("Quick", "Balanced", "Thorough"),
                                   state="readonly", width=12)
        profile_box.grid(row=1,column=3,padx=(12,5))
        profile_box.bind("<<ComboboxSelected>>", self._apply_scan_profile)
        opts = tk.Frame(fields, bg=CARD); opts.grid(row=1,column=4,columnspan=2,padx=(5, 0))
        self.udp_var = tk.BooleanVar(value=False)
        self.banner_var = tk.BooleanVar(value=True)
        for text, var in (("UDP SCAN", self.udp_var), ("BANNER GRAB", self.banner_var)):
            tk.Checkbutton(opts, text=text, variable=var, bg=CARD, fg=NEUTRAL,
                           activebackground=CARD, activeforeground=NEON_TEAL,
                           selectcolor=FIELD, font=("Segoe UI Semibold", 9),
                           highlightthickness=0, bd=0).pack(side="left", padx=9)

        ctrl = tk.Frame(f, bg=BG); ctrl.pack(anchor="center", pady=(0, 5))
        self.btn_start = self._neon_button(ctrl, "▶  START SCAN", self.start_scan, accent=NEON_GREEN); self.btn_start.pack(side="left", padx=6)
        self.btn_pause = self._neon_button(ctrl, "Ⅱ  PAUSE / RESUME", self.pause_scan, accent=NEON_BLUE); self.btn_pause.pack(side="left", padx=6); self.btn_pause.config(state="disabled")
        self.btn_stop = self._neon_button(ctrl, "■  STOP", self.stop_scan, accent=BAD); self.btn_stop.pack(side="left", padx=6); self.btn_stop.config(state="disabled")
        self.btn_report = self._neon_button(ctrl, "⇩  EXPORT REPORT", self.export_report, accent=NEON_TEAL); self.btn_report.pack(side="left", padx=6)

        status_panel = self._panel(f, padx=14, pady=5); status_panel.pack(fill="x", padx=24, pady=(0, 6))
        self.scan_status = tk.Label(status_panel, text="READY TO SCAN", bg=CARD, fg=NEON_GREEN, font=FONT_SECTION)
        self.scan_status.pack(anchor="center")
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("RZ.Horizontal.TProgressbar", troughcolor=FIELD, background=NEON_TEAL,
                        bordercolor=BORDER, lightcolor=NEON_TEAL, darkcolor=NEON_TEAL,
                        thickness=13)
        self.scan_progress = ttk.Progressbar(status_panel, length=760, mode="determinate", style="RZ.Horizontal.TProgressbar")
        self.scan_progress.pack(pady=(4, 0), anchor="center", fill="x", padx=70)

        bottom = tk.Frame(f, bg=BG); bottom.pack(fill="both", expand=True, padx=24, pady=(0, 5))
        bottom.pack_propagate(False)
        bottom.grid_columnconfigure(0, weight=4); bottom.grid_columnconfigure(1, weight=2); bottom.grid_rowconfigure(0, weight=1)
        log_panel = self._panel(bottom, padx=12, pady=7); log_panel.grid(row=0,column=0,sticky="nsew",padx=(0,8))
        tk.Label(log_panel, text="LIVE SCAN OUTPUT", bg=CARD, fg=NEON_TEAL, font=FONT_SECTION).pack(anchor="center", pady=(0,8))
        self.scan_log = scrolledtext.ScrolledText(log_panel)
        self._style_text(self.scan_log).pack(fill="both", expand=True)
        self.scan_log.insert("end", now_ts()+"  Scanner ready.\n")
        heat_panel = self._panel(bottom, padx=10, pady=7); heat_panel.grid(row=0,column=1,sticky="nsew",padx=(8,0))
        tk.Label(heat_panel, text="PORT HEATMAP", bg=CARD, fg=NEON_TEAL, font=FONT_SECTION).pack(anchor="center")
        self.heat_canvas = tk.Canvas(heat_panel, width=320, height=220, bg=FIELD, highlightthickness=1, highlightbackground=BORDER)
        self.heat_canvas.pack(fill="both", expand=True, pady=(9, 0))
        self.heat_canvas.create_text(160,150, text="AWAITING SCAN DATA\n\nRun a scan to map port exposure", fill=MUTED, font=FONT_SECTION, justify="center")
        self.heat_canvas.bind("<Motion>", self._heat_hover)
        self.heat_canvas.bind("<Leave>", self._heat_leave)
        self.heat_canvas.bind("<Configure>", self._heatmap_resize)

    def _create_web_page(self):
        f = tk.Frame(self.content, bg=BG); self.pages["web"] = f
        self._page_heading(f, "Web Analyzer", "HTTP RESPONSE & BASIC WEB EXPOSURE REVIEW", NEON_BLUE)
        self._hint_strip(f, "Web Inspection", "Enter a domain or full URL. The analyzer checks reachable HTTP metadata and selected public paths; a timeout is not proof that a service is absent.", "https://example.com", NEON_BLUE)
        panel = self._panel(f, padx=22, pady=20); panel.pack(fill="x", padx=45, pady=(0, 14))
        tk.Label(panel, text="TARGET HOST OR URL", bg=CARD, fg=MUTED, font=("Segoe UI Semibold", 8)).pack(anchor="center", pady=(0,8))
        row = tk.Frame(panel, bg=CARD); row.pack(anchor="center")
        self.web_entry = self._style_entry(tk.Entry(row, width=48)); self.web_entry.pack(side="left", padx=8); self.web_entry.insert(0,"example.com")
        self.web_https = tk.BooleanVar(value=True)
        tk.Checkbutton(row, text="TRY HTTPS", variable=self.web_https, bg=CARD, fg=NEUTRAL, activebackground=CARD,
                       activeforeground=NEON_TEAL, selectcolor=FIELD, font=FONT_SANS, bd=0).pack(side="left", padx=8)
        self._neon_button(row, "ANALYZE", self.run_web, accent=NEON_BLUE).pack(side="left", padx=8)
        output = self._panel(f, padx=12, pady=10); output.pack(fill="both", expand=True, padx=45, pady=(0,18))
        tk.Label(output, text="ANALYSIS OUTPUT", bg=CARD, fg=NEON_TEAL, font=FONT_SECTION).pack(anchor="center", pady=(0,8))
        self.web_output = scrolledtext.ScrolledText(output); self._style_text(self.web_output).pack(fill="both", expand=True); self.web_output.insert("end","Web analyzer ready.\n")

    def _create_osint_page(self):
        f = tk.Frame(self.content, bg=BG); self.pages["osint"] = f
        self._page_heading(f, "OSINT Tools", "DOMAIN & IP INFORMATION LOOKUP", NEON_TEAL)
        self._hint_strip(f, "Public Intelligence", "WHOIS, DNS and subdomain lookups use publicly available information. Results can vary by registrar, resolver and network policy.", "example.com  •  DNS LOOKUP, then WHOIS", NEON_TEAL)
        panel = self._panel(f, padx=20, pady=18); panel.pack(fill="x", padx=35, pady=(0,14))
        tk.Label(panel, text="DOMAIN / IP ADDRESS", bg=CARD, fg=MUTED, font=("Segoe UI Semibold", 8)).pack(anchor="center", pady=(0,8))
        row = tk.Frame(panel, bg=CARD); row.pack(anchor="center")
        self.os_entry = self._style_entry(tk.Entry(row, width=42)); self.os_entry.pack(side="left", padx=7); self.os_entry.insert(0,"example.com")
        self._neon_button(row, "WHOIS", self.run_whois, accent=NEON_BLUE).pack(side="left", padx=5)
        self._neon_button(row, "DNS LOOKUP", self.run_dns, accent=NEON_TEAL).pack(side="left", padx=5)
        self._neon_button(row, "SUBDOMAIN", self.run_subdomain, accent=NEON_GREEN).pack(side="left", padx=5)
        output = self._panel(f, padx=12, pady=10); output.pack(fill="both", expand=True, padx=35, pady=(0,18))
        tk.Label(output, text="INTELLIGENCE RESULTS", bg=CARD, fg=NEON_TEAL, font=FONT_SECTION).pack(anchor="center", pady=(0,8))
        self.os_output = scrolledtext.ScrolledText(output); self._style_text(self.os_output).pack(fill="both", expand=True); self.os_output.insert("end","OSINT ready.\n")

    def _create_network_page(self):
        f = tk.Frame(self.content, bg=BG); self.pages["network"] = f
        self._page_heading(f, "Network Tools", "REACHABILITY & CONNECTIVITY DIAGNOSTICS", NEON_TEAL)
        self._hint_strip(f, "Reachability Lab", "Check a single host, CIDR block or supported address range. A failed ping can mean ICMP is filtered; it does not necessarily mean the host is offline.", "192.168.1.1-20  •  only on your own network", NEON_TEAL)
        panel = self._panel(f, padx=20, pady=18); panel.pack(fill="x", padx=35, pady=(0,14))
        tk.Label(panel, text="PING SWEEP TARGET  •  HOST / CIDR / RANGE", bg=CARD, fg=MUTED, font=("Segoe UI Semibold", 8)).pack(anchor="center", pady=(0,8))
        row = tk.Frame(panel, bg=CARD); row.pack(anchor="center")
        self.ping_entry = self._style_entry(tk.Entry(row, width=48)); self.ping_entry.pack(side="left", padx=8); self.ping_entry.insert(0,"192.168.1.1-254")
        self._neon_button(row, "START PING SWEEP", self.run_ping_sweep, accent=NEON_GREEN).pack(side="left", padx=8)
        output = self._panel(f, padx=12, pady=10); output.pack(fill="both", expand=True, padx=35, pady=(0,18))
        tk.Label(output, text="NETWORK DIAGNOSTICS", bg=CARD, fg=NEON_TEAL, font=FONT_SECTION).pack(anchor="center", pady=(0,8))
        self.net_output = scrolledtext.ScrolledText(output); self._style_text(self.net_output).pack(fill="both", expand=True); self.net_output.insert("end","Network tools ready.\n")

    def _create_simulator_page(self):
        f = tk.Frame(self.content, bg=BG); self.pages["sim"] = f
        self._page_heading(f, "Localhost Simulator", "SAFE LOCAL TRAINING ENVIRONMENT", NEON_GREEN)
        self._hint_strip(f, "Practice Without a Remote Target", "The simulator tests local loopback services only, so you can learn how open and closed ports appear without scanning another system.", "22,80,3306", NEON_GREEN)
        panel = self._panel(f, padx=20, pady=20); panel.pack(fill="x", padx=35, pady=(0,14))
        tk.Label(panel, text="Simulates local service reachability for training.", bg=CARD, fg=MUTED, font=FONT_SANS).pack(anchor="center", pady=(0,12))
        row = tk.Frame(panel, bg=CARD); row.pack(anchor="center")
        tk.Label(row, text="PORTS", bg=CARD, fg=MUTED, font=("Segoe UI Semibold", 8)).pack(side="left", padx=8)
        self.sim_ports = self._style_entry(tk.Entry(row, width=38)); self.sim_ports.pack(side="left", padx=8); self.sim_ports.insert(0,"22,80,3306")
        self._neon_button(row, "RUN SIMULATOR", self.run_simulator, accent=NEON_GREEN).pack(side="left", padx=8)
        output = self._panel(f, padx=12, pady=10); output.pack(fill="both", expand=True, padx=35, pady=(0,18))
        tk.Label(output, text="SIMULATION OUTPUT", bg=CARD, fg=NEON_TEAL, font=FONT_SECTION).pack(anchor="center", pady=(0,8))
        self.sim_output = scrolledtext.ScrolledText(output); self._style_text(self.sim_output).pack(fill="both", expand=True); self.sim_output.insert("end","Simulator ready.\n")

    def _create_reports_page(self):
        f = tk.Frame(self.content, bg=BG); self.pages["reports"] = f
        self._page_heading(f, "Reports Center", "SAVED SCAN REPORTS & EXPORTS", NEON_BLUE)
        self._hint_strip(f, "Evidence Archive", "Export the latest completed scan as a standalone HTML report. Reports describe observations at scan time, not a permanent security verdict.", "Complete a scan → Generate Last-Scan HTML Report", NEON_BLUE)
        panel = self._panel(f, padx=18, pady=16); panel.pack(fill="x", padx=35, pady=(0,14))
        self._neon_button(panel, "⇩  GENERATE LAST-SCAN HTML REPORT", self.export_report, accent=NEON_TEAL).pack(anchor="center")
        output = self._panel(f, padx=12, pady=10); output.pack(fill="both", expand=True, padx=35, pady=(0,18))
        tk.Label(output, text="REPORT HISTORY", bg=CARD, fg=NEON_TEAL, font=FONT_SECTION).pack(anchor="center", pady=(0,8))
        self.report_listbox = tk.Listbox(output, bg=FIELD, fg=NEUTRAL, height=8, relief="flat", bd=0,
                                         highlightthickness=1, highlightbackground="#245365",
                                         selectbackground="#176B78", selectforeground="#FFFFFF",
                                         activestyle="none", font=("Cascadia Mono", 10),
                                         selectborderwidth=0)
        self.report_listbox.pack(fill="both", expand=True)

    def _create_advisor_page(self):
        f = tk.Frame(self.content, bg=BG); self.pages["advisor"] = f
        self._page_heading(f, "Security Advisor", "RULE-BASED FINDINGS & RECOMMENDATIONS", NEON_TEAL)
        self._hint_strip(f, "Understand the Findings", "Recommendations are rule-based guidance derived from observed results. Validate important findings with the service owner and an authorized security review.", "Review exposed services → prioritize unnecessary or outdated services", NEON_TEAL)
        output = self._panel(f, padx=14, pady=12); output.pack(fill="both", expand=True, padx=35, pady=(0,18))
        tk.Label(output, text="ADVISOR ANALYSIS", bg=CARD, fg=NEON_TEAL, font=FONT_SECTION).pack(anchor="center", pady=(0,8))
        self.advisor_box = scrolledtext.ScrolledText(output); self._style_text(self.advisor_box).pack(fill="both", expand=True); self.advisor_box.insert("end","Advisor ready.\n")

    def _create_help_page(self):
        """Immersive, responsive cyber knowledge center; informational only."""
        f = tk.Frame(self.content, bg=BG)
        self.pages["help"] = f

        # The whole page scrolls vertically on smaller windows, so no card text is clipped.
        shell = tk.Frame(f, bg=BG)
        shell.pack(fill="both", expand=True, padx=22, pady=(2, 10))
        canvas = tk.Canvas(shell, bg=BG, bd=0, highlightthickness=0)
        scrollbar = ttk.Scrollbar(shell, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        body = tk.Frame(canvas, bg=BG)
        body_window = canvas.create_window((0, 0), window=body, anchor="nw")

        def sync_scrollregion(_event=None):
            canvas.configure(scrollregion=canvas.bbox("all"))
            canvas.itemconfigure(body_window, width=canvas.winfo_width())
        body.bind("<Configure>", sync_scrollregion)
        canvas.bind("<Configure>", sync_scrollregion)
        def help_mousewheel(event):
            widget = event.widget
            while widget is not None:
                if widget is canvas or widget is body:
                    canvas.yview_scroll(int(-event.delta / 120), "units")
                    return
                widget = getattr(widget, "master", None)
        canvas.bind_all("<MouseWheel>", help_mousewheel)

        # Animated cyber header: restrained glow pulse and moving scan beam.
        hero = tk.Frame(body, bg="#092432", highlightthickness=1,
                        highlightbackground="#1B7180", padx=18, pady=17)
        hero.pack(fill="x", padx=20, pady=(8, 15))
        tk.Label(hero, text="◈  ROOT ZONE // KNOWLEDGE CORE  ◈", bg="#092432",
                 fg=NEON_TEAL, font=("Cascadia Mono", 10, "bold")).pack(anchor="center")
        hero_title = tk.Label(hero, text="SCAN SMART.  READ DEEPER.  STAY IN CONTROL.",
                              bg="#092432", fg="#72F4F0",
                              font=("Bahnschrift SemiBold", 19), justify="center", wraplength=1100)
        hero_title.pack(fill="x", pady=(7, 5))
        hero_sub = tk.Label(hero,
            text="An interactive field guide to workflows, network signals and reliable interpretation.",
            bg="#092432", fg=NEUTRAL, font=("Segoe UI", 10), justify="center", wraplength=1100)
        hero_sub.pack(fill="x")
        beam = tk.Frame(hero, bg=NEON_TEAL, height=2)
        beam.pack(fill="x", padx=30, pady=(13, 0))

        # Compact status chips establish hierarchy before the guide cards.
        chips = tk.Frame(body, bg=BG)
        chips.pack(fill="x", padx=22, pady=(0, 13))
        for label, value, color in (("01", "PREPARE", NEON_GREEN),
                                    ("02", "OBSERVE", NEON_BLUE),
                                    ("03", "VERIFY", NEON_TEAL),
                                    ("04", "PROTECT", WARN)):
            chip = tk.Frame(chips, bg=CARD_ALT, highlightthickness=1, highlightbackground=BORDER, padx=10, pady=7)
            chip.pack(side="left", expand=True, fill="x", padx=5)
            tk.Label(chip, text=label, bg=CARD_ALT, fg=color,
                     font=("Cascadia Mono", 9, "bold")).pack(anchor="center")
            tk.Label(chip, text=value, bg=CARD_ALT, fg=NEUTRAL,
                     font=("Bahnschrift SemiBold", 10)).pack(anchor="center", pady=(2, 0))

        grid = tk.Frame(body, bg=BG)
        grid.pack(fill="x", padx=16, pady=(0, 14))
        grid.grid_columnconfigure(0, weight=1, uniform="knowledge")
        grid.grid_columnconfigure(1, weight=1, uniform="knowledge")

        def make_card(row, col, number, code, title, accent, intro, bullets):
            card = tk.Frame(grid, bg="#0B202D", highlightthickness=1,
                            highlightbackground=accent, padx=0, pady=0)
            card.grid(row=row, column=col, sticky="nsew", padx=7, pady=7)
            tk.Frame(card, bg=accent, height=4).pack(fill="x")
            inner = tk.Frame(card, bg="#0B202D", padx=17, pady=13)
            inner.pack(fill="both", expand=True)
            top = tk.Frame(inner, bg="#0B202D")
            top.pack(fill="x")
            tk.Label(top, text=number, bg="#123140", fg=accent,
                     font=("Cascadia Mono", 10, "bold"), padx=9, pady=5).pack(side="left")
            tk.Label(top, text=code, bg="#0B202D", fg=accent,
                     font=("Cascadia Mono", 9, "bold")).pack(side="right", padx=(5, 0))
            tk.Label(inner, text=title, bg="#0B202D", fg="#E8FAFF",
                     font=("Bahnschrift SemiBold", 16), justify="center", anchor="center",
                     wraplength=560).pack(fill="x", pady=(10, 4))
            tk.Label(inner, text=intro, bg="#0B202D", fg=NEUTRAL,
                     font=("Segoe UI", 9), justify="center", anchor="center",
                     wraplength=560).pack(fill="x", pady=(0, 10))
            tk.Frame(inner, bg=accent, height=1).pack(fill="x", pady=(0, 9))
            for item in bullets:
                line = tk.Frame(inner, bg="#0B202D")
                line.pack(fill="x", pady=4)
                tk.Label(line, text="◆", bg="#0B202D", fg=accent,
                         font=("Segoe UI", 8), width=2).pack(side="left", anchor="n")
                txt = tk.Label(line, text=item, bg="#0B202D", fg="#AFC8D2",
                               font=("Segoe UI", 9), justify="left", anchor="w", wraplength=520)
                txt.pack(side="left", fill="x", expand=True)
                # Recalculate wrapping as the window changes size.
                def resize_text(event, label=txt):
                    label.configure(wraplength=max(180, event.width - 35))
                line.bind("<Configure>", resize_text)
            return card

        make_card(0, 0, "01", "// QUICK START", "Your first scan", NEON_GREEN,
            "Build a clean, repeatable scan workflow from the first input to the final report.", [
                "Enter a hostname or IP address you own or are explicitly authorized to assess.",
                "Choose a focused port list or a reasonable range for the task.",
                "Start the scan and monitor progress and results as they arrive.",
                "Save or export the report after the scan has completed."
            ])
        make_card(0, 1, "02", "// SIGNAL DECODER", "Understand the results", NEON_BLUE,
            "A port state describes what this scanner observed from its current network position.", [
                "OPEN — a connection was accepted on the tested protocol.",
                "CLOSED — the host responded, but no service accepted the connection.",
                "FILTERED — filtering or lack of response prevented a clear conclusion.",
                "UDP may remain OPEN|FILTERED when no definitive response is received."
            ])
        make_card(1, 0, "03", "// TOOLKIT", "Choose the right instrument", NEON_TEAL,
            "Each workspace answers a different diagnostic question. Use the result in context.", [
                "Port Scanner — checks selected TCP/UDP ports for reachable services.",
                "Web Analyzer — gathers basic information from a supplied web address.",
                "Network Tools — checks reachability; a failed ping does not prove a host is down.",
                "Simulator — demonstrates local service checks for training."
            ])
        make_card(1, 1, "04", "// RESPONSIBLE USE", "Accuracy is part of security", WARN,
            "Treat findings as evidence to investigate, not as an automatic security verdict.", [
                "Scan only systems you own or have explicit permission to test.",
                "Firewalls, NAT, rate limits and network conditions can affect observations.",
                "An open port does not, by itself, prove that a vulnerability exists.",
                "Repeat important checks and verify findings with the service owner."
            ])

        # A full-width commandment strip and branded signature close the experience.
        note = tk.Frame(body, bg="#102B35", highlightthickness=1,
                        highlightbackground="#28616A", padx=16, pady=12)
        note.pack(fill="x", padx=23, pady=(0, 12))
        tk.Label(note, text="FIELD PRINCIPLE  //  OBSERVE → CORRELATE → VERIFY",
                 bg="#102B35", fg=NEON_TEAL,
                 font=("Cascadia Mono", 10, "bold"), justify="center").pack(fill="x")
        tk.Label(note, text="A scan is a snapshot, not the whole story. Validate important findings before acting.",
                 bg="#102B35", fg=NEUTRAL, font=FONT_SANS,
                 justify="center", wraplength=1050).pack(fill="x", pady=(5, 0))
        footer = tk.Frame(body, bg=BG)
        footer.pack(fill="x", padx=25, pady=(0, 12))
        tk.Label(footer, text=f"{PRODUCT}  •  {VERSION}  •  KNOWLEDGE CORE",
                 bg=BG, fg=MUTED, font=FONT_MONO).pack(anchor="center")
        tk.Label(footer, text=f"DEVELOPED BY {DEVELOPER}  //  ROOT ZONE",
                 bg=BG, fg=NEON_TEAL, font=("Bahnschrift SemiBold", 10)).pack(anchor="center", pady=(4, 0))

        # Gentle glow pulse. Scheduled callback exits cleanly when the page is destroyed.
        pulse = {"bright": False, "job": None}
        def animate_hero():
            if not hero.winfo_exists():
                return
            pulse["bright"] = not pulse["bright"]
            hero_title.configure(fg="#A0FFF8" if pulse["bright"] else "#65DDEB")
            beam.configure(bg="#67FFF0" if pulse["bright"] else "#168D9B")
            pulse["job"] = hero.after(850, animate_hero)
        hero.after(850, animate_hero)

    # -------------------
    # Page control
    # -------------------
    def show_page(self, key):
        self._active_page = key
        for p in self.pages.values():
            p.place_forget()
        page = self.pages.get(key)
        if page:
            page.place(relx=0.03, rely=0.04, relwidth=0.94, relheight=0.92)
        for k, w in self.menu_buttons.items():
            self._nav_button_reset(w, k)

    # -------------------
    # Scan orchestration
    # -------------------
    def _apply_scan_profile(self, _event=None):
        """Apply transparent, conservative presets; users can still edit every value."""
        profiles = {
            "Quick": ("1-256", "0.25", "32"),
            "Balanced": ("1-1024", "0.35", "64"),
            "Thorough": ("1-4096", "0.60", "96"),
        }
        values = profiles.get(self.scan_profile.get())
        if not values:
            return
        for widget, value in zip((self.ports_entry, self.timeout_entry, self.threads_entry), values):
            widget.delete(0, "end")
            widget.insert(0, value)
        self._log(f"Scan profile selected: {self.scan_profile.get()} ({values[0]} ports)")

    def _parse_targets(self, raw):
        parts = [p.strip() for p in raw.replace(",", "\n").splitlines() if p.strip()]
        return list(dict.fromkeys(parts))

    def _parse_ports(self, s):
        raw = (s or "").strip()
        if not raw:
            return []
        parts = [p.strip() for p in raw.replace(";", ",").split(",")]
        if any(not part for part in parts):
            return []
        ports = set()
        for part in parts:
            try:
                if "-" in part:
                    if part.count("-") != 1:
                        return []
                    first, last = (int(v.strip()) for v in part.split("-", 1))
                    if not (1 <= first <= last <= 65535):
                        return []
                    if last - first > 65534:
                        return []
                    ports.update(range(first, last + 1))
                else:
                    value = int(part)
                    if not 1 <= value <= 65535:
                        return []
                    ports.add(value)
            except (TypeError, ValueError):
                return []
        return sorted(ports)

    def start_scan(self):
        targets = self._parse_targets(self.targets_text.get("1.0","end"))
        if not targets:
            messagebox.showerror("No targets","Enter at least one target."); return
        if any(t.startswith("-") or any(c.isspace() for c in t) for t in targets):
            messagebox.showerror("Invalid target", "Targets must be hostnames or IPv4 addresses without whitespace."); return
        ports = self._parse_ports(self.ports_entry.get().strip())
        if not ports:
            messagebox.showerror("Invalid ports","Enter valid ports or ranges."); return
        try:
            timeout = float(self.timeout_entry.get()); threads = int(self.threads_entry.get())
        except Exception:
            messagebox.showerror("Invalid","Check timeout/threads."); return

        # conservative limits
        if not math.isfinite(timeout) or not 0 < timeout <= 60 or not 1 <= threads <= 200:
            messagebox.showerror("Invalid", "Timeout must be greater than 0 and at most 60; threads must be 1–200."); return
        do_udp = bool(self.udp_var.get()); banner = bool(self.banner_var.get())

        # UI state
        self.btn_start.config(state="disabled"); self.btn_pause.config(state="normal"); self.btn_stop.config(state="normal")
        self.scan_log.insert("end", now_ts()+" Starting scan...\n"); self.scan_log.see("end")
        self.scan_status.config(text="Scanning...")
        self.scan_progress['value'] = 0

        self.scan_engine.reset()
        threading.Thread(target=self._scan_thread, args=(targets, ports, timeout, threads, do_udp, banner), daemon=True).start()

    def _scan_thread(self, targets, ports, timeout, threads, do_udp, banner):
        try:
            results = self.scan_engine.scan_targets(targets, ports, timeout=timeout, threads=threads, do_udp=do_udp, banner=banner, reset=False)
            self.ui_q.put(("scan_complete", {"results": results, "targets": targets, "ports_count": len(ports)}))
        except Exception as exc:
            log.exception("Scan failed")
            self.ui_q.put(("scan_failure", {"error": str(exc)}))

    def pause_scan(self):
        if self.scan_engine._pause.is_set():
            self.scan_engine.resume()
            self.btn_pause.config(text="⏸ Pause")
            self.scan_status.config(text="Scanning...")
        else:
            self.scan_engine.pause()
            self.btn_pause.config(text="▶ Resume")
            self.scan_status.config(text="Paused")

    def stop_scan(self):
        self.scan_engine.stop(); self.scan_log.insert("end", now_ts()+" Stop requested.\n"); self.scan_log.see("end")
        self.scan_status.config(text="Stopping...")

    # -------------------
    # UI queue loop (safe cross-thread)
    # -------------------
    def _start_ui_loop(self):
        def loop():
            try:
                while True:
                    ev, payload = self.ui_q.get_nowait()
                    self._handle_engine_event(ev, payload)
            except queue.Empty:
                pass
            except Exception:
                log.exception("UI event failed")
            self.root.after(120, loop)
        loop()

    @safe_call
    def _handle_engine_event(self, ev, payload):
        if ev == "call":
            payload()
        elif ev in ("scan_complete", "scan_failure"):
            self.btn_start.config(state="normal"); self.btn_pause.config(state="disabled", text="⏸ Pause"); self.btn_stop.config(state="disabled")
            self.scan_status.config(text="Ready" if ev == "scan_complete" else "Error")
            if ev == "scan_failure":
                self.scan_log.insert("end", "Scan error: " + payload["error"] + "\n")
            else:
                self.latest_results = payload['results']
                self.card_hosts.config(text=", ".join(list(self.latest_results)[:3]) or "—")
                self.card_open.config(text=str(sum(r.get('tcp') == 'open' for ports in self.latest_results.values() for r in ports.values())))
                self._draw_heatmap(self.latest_results); self._generate_advice()
                for host, records in self.latest_results.items():
                    if any(records.get(p, {}).get('tcp') == 'open' for p in (80, 443, 8080)):
                        threading.Thread(target=self._auto_web, args=(host,), daemon=True).start()
                hist = self.history.setdefault('scans', [])
                hist.insert(0, {'time': now_ts(), 'targets': payload['targets'], 'ports_count': payload['ports_count']})
                self.history['scans'] = hist[:80]; save_json(HISTORY_FILE, self.history)
        elif ev == "tcp_result":
            tgt = payload["target"]; port = payload["port"]; info = payload["info"]
            line = f"{now_ts()} [{tgt}] Port {port} TCP={info.get('tcp')} UDP={info.get('udp')}"
            if info.get("banner"): line += f" banner={info.get('banner')[:120]}"
            self.scan_log.insert("end", line+"\n"); self.scan_log.see("end")
        elif ev == "progress":
            done = payload.get("done"); total = payload.get("total"); speed = payload.get("speed"); eta = payload.get("eta")
            pct = int((done/total)*100) if total else 0
            self.scan_progress['value'] = pct
            if eta:
                self.scan_status.config(text=f"Progress: {done}/{total} | {speed:.1f} p/s | ETA {eta:.1f}s")
            else:
                self.scan_status.config(text=f"Progress: {done}/{total} | {speed:.1f} p/s")
        elif ev == "target_done":
            self.scan_log.insert("end", now_ts() + f" Target {payload.get('target')} done (IP {payload.get('ip')})\n"); self.scan_log.see("end")
        elif ev == "error":
            self.scan_log.insert("end", now_ts() + " ERROR: " + str(payload.get("msg")) + "\n"); self.scan_log.see("end")
        elif ev == "started":
            self.scan_log.insert("end", now_ts() + " Engine started\n"); self.scan_log.see("end")
        elif ev == "finished":
            self.scan_log.insert("end", now_ts() + f" Engine finished in {payload.get('elapsed'):.1f}s\n"); self.scan_log.see("end")

    # -------------------
    # Heatmap & hover
    # -------------------
    def _draw_heatmap(self, results):
        """Draw a responsive, high-contrast port exposure map."""
        c = self.heat_canvas
        self._heatmap_results = results or {}
        c.delete("all")
        w = max(260, c.winfo_width())
        h = max(220, c.winfo_height())
        if not results:
            c.create_text(w/2, h/2, text="NO SCAN DATA\n\nRun a scan to visualize port exposure",
                          fill=MUTED, font=FONT_SECTION, justify="center")
            self._heatmap_meta = None
            return

        ports_all = {p for recs in results.values() for p in recs.keys()}
        if not ports_all:
            c.create_text(w/2, h/2, text="NO PORT DATA", fill=MUTED, font=FONT_SECTION)
            self._heatmap_meta = None
            return

        max_port = max(ports_all)
        buckets = min(36, max(1, int(math.sqrt(max_port)) // 2))
        span = max(1, int(math.ceil(max_port / buckets)))
        cols = min(6, max(3, (w - 28) // 82))
        gap = 7
        cell_w = (w - 28 - gap * (cols - 1)) / cols
        top = 48
        cell_h = min(57, max(43, (h - top - 30 - gap * 2) / max(1, math.ceil(buckets / cols))))

        c.create_text(w/2, 17, text="PORT EXPOSURE OVERVIEW", fill=NEUTRAL,
                      font=("Bahnschrift SemiBold", 10))
        # Compact legend with both color and text, so meaning never depends on color alone.
        legend = ((NEON_GREEN, "OPEN"), (WARN, "FILTERED"), ("#18313D", "NO RESPONSE"))
        lx = max(12, (w - 250) / 2)
        for color, label in legend:
            c.create_oval(lx, 31, lx+8, 39, fill=color, outline="")
            c.create_text(lx+13, 35, text=label, anchor="w", fill=MUTED,
                          font=("Segoe UI Semibold", 7))
            lx += 86

        meta_buckets = []
        for b in range(buckets):
            start = b * span + 1
            end = min((b + 1) * span, max_port)
            open_count = filtered_count = 0
            max_severity = 0
            for port in range(start, end + 1):
                for recs in results.values():
                    rec = recs.get(port)
                    if not rec:
                        continue
                    if rec.get("tcp") == "open" or rec.get("udp") == "open":
                        open_count += 1
                        max_severity = max(max_severity, PORT_RISK.get(port, 1))
                    elif rec.get("tcp") == "filtered":
                        filtered_count += 1
            if open_count:
                fill = self._blend_hex(NEON_GREEN, BAD, min(1.0, max_severity / 9.0))
                label = "OPEN"
            elif filtered_count:
                fill = "#735A2B"
                label = "FILTERED"
            else:
                fill = "#142B36"
                label = "CLEAR"
            row, col = divmod(b, cols)
            x1 = 14 + col * (cell_w + gap)
            y1 = top + row * (cell_h + gap)
            x2, y2 = x1 + cell_w, y1 + cell_h
            c.create_rectangle(x1, y1, x2, y2, fill=fill, outline=BORDER, width=1)
            c.create_text((x1+x2)/2, y1+13, text=f"{start:,} – {end:,}",
                          fill="#FFFFFF", font=("Cascadia Mono", 8, "bold"))
            c.create_text((x1+x2)/2, y1+cell_h-12,
                          text=f"{open_count} OPEN  ·  {label}",
                          fill="#F4FBFC" if open_count else "#C1D2D8",
                          font=("Segoe UI Semibold", 7))
            meta_buckets.append({"start": start, "end": end, "open": open_count,
                                 "filtered": filtered_count, "label": label,
                                 "x1": x1, "y1": y1, "x2": x2, "y2": y2})

        self._heatmap_meta = {"buckets": meta_buckets, "results": results}

    def _heatmap_resize(self, _event=None):
        if getattr(self, "_heatmap_results", None):
            self._draw_heatmap(self._heatmap_results)

    def _heat_hover(self, evt):
        meta = getattr(self, "_heatmap_meta", None)
        if not meta:
            return
        for bucket in meta["buckets"]:
            if bucket["x1"] <= evt.x <= bucket["x2"] and bucket["y1"] <= evt.y <= bucket["y2"]:
                start, end = bucket["start"], bucket["end"]
                summary = []
                for host, recs in meta["results"].items():
                    for port in range(start, end + 1):
                        rec = recs.get(port)
                        if rec and (rec.get("tcp") == "open" or rec.get("udp") == "open"):
                            proto = "TCP" if rec.get("tcp") == "open" else "UDP"
                            summary.append(f"{host}:{port}/{proto}")
                detail = ", ".join(summary[:4])
                if len(summary) > 4:
                    detail += f"  +{len(summary)-4} more"
                self.scan_status.config(text=f"PORTS {start}-{end}  |  {bucket['open']} OPEN  |  {bucket['filtered']} FILTERED" + (f"  |  {detail}" if detail else ""))
                return

    def _heat_leave(self, _event=None):
        if hasattr(self, "scan_status") and not getattr(self, "scan_running", False):
            self.scan_status.config(text="SCAN COMPLETE — HOVER OVER A CELL FOR DETAILS")

    # -------------------
    # Web automation & advisor
    # -------------------
    def _auto_web(self, host):
        try:
            rep = self.web_analyzer.analyze(host, try_https_first=True)
            def update():
                self.latest_web[host] = rep
                self._generate_advice()
            self.ui_q.put(("call", update))
        except Exception:
            log.exception("Automatic web analysis failed")

    def _generate_advice(self):
        adv = ai_advisor(self.latest_results, self.latest_web)
        try:
            self.advisor_box.delete("1.0","end")
            if not adv:
                self.advisor_box.insert("end","No advice yet. Run scans to generate suggestions.")
                return
            for host, lines in adv.items():
                self.advisor_box.insert("end", f"=== {host} ===\n")
                for l in lines: self.advisor_box.insert("end", f"- {l}\n")
                self.advisor_box.insert("end", "\n")
        except Exception:
            pass

    # -------------------
    # OSINT & network helpers
    # -------------------
    def run_web(self):
        tgt = self.web_entry.get().strip()
        if not tgt: messagebox.showerror("No target","Enter domain or IP"); return
        self.web_output.delete("1.0","end"); self.web_output.insert("end", now_ts()+" Analyzing...\n")
        threading.Thread(target=self._web_thread, args=(tgt, bool(self.web_https.get())), daemon=True).start()

    def _web_thread(self, tgt, https):
        rep = self.web_analyzer.analyze(tgt, try_https_first=https)
        self.ui_q.put(("call", lambda: self._show_web(tgt, rep)))

    def _show_web(self, tgt, rep):
        self.latest_web[tgt] = rep
        self.web_output.delete("1.0","end")
        if rep.get("error"):
            self.web_output.insert("end", f"Error: {rep.get('error')}\n"); return
        self.web_output.insert("end", f"Base URL: {rep.get('base')} (scheme: {rep.get('scheme')})\n")
        self.web_output.insert("end", f"HTTP Status: {rep.get('status')}\n\nSecurity Headers:\n")
        for k,v in rep.get("security_headers", {}).items(): self.web_output.insert("end", f"  {k}: {v}\n")
        self.web_output.insert("end", "\nrobots.txt (truncated):\n")
        if rep.get("robots"): self.web_output.insert("end", rep["robots"][:1000]+"\n")
        else: self.web_output.insert("end", "(none)\n")
        self.web_output.insert("end", "\nAdmin/Login hints:\n")
        for p,s in rep.get("admin_paths", []): self.web_output.insert("end", f"  {p}  HTTP {s}\n")

    def run_whois(self):
        tgt = self.os_entry.get().strip()
        if not tgt or any(c.isspace() for c in tgt): messagebox.showerror("Invalid target","Enter a domain without whitespace"); return
        self.os_output.delete("1.0","end"); self.os_output.insert("end", now_ts()+" WHOIS...\n")
        threading.Thread(target=self._whois_thread, args=(tgt,), daemon=True).start()

    def _whois_thread(self, tgt, server="whois.iana.org", timeout=6):
        try:
            data = b""
            with socket.create_connection((server,43), timeout=timeout) as s:
                s.sendall((tgt+"\r\n").encode())
                while len(data) < 65536:
                    chunk = s.recv(min(4096, 65536 - len(data)))
                    if not chunk: break
                    data += chunk
            text = data.decode(errors="ignore")
        except Exception as e:
            text = f"WHOIS error: {e}"
        self.ui_q.put(("call", lambda: self._show_osint(tgt, text)))

    def _show_osint(self, tgt, text):
        self.latest_osint[tgt] = text
        self.os_output.delete("1.0","end"); self.os_output.insert("end", text[:4000] + ("\n\n(Truncated)\n" if len(text)>4000 else ""))

    def run_dns(self):
        tgt = self.os_entry.get().strip()
        if not tgt: messagebox.showerror("No target","Enter domain"); return
        self.os_output.delete("1.0", "end"); self.os_output.insert("end", "Resolving...\n")
        threading.Thread(target=self._dns_thread, args=(tgt,), daemon=True).start()

    def _dns_thread(self, tgt):
        out = []
        try:
            info = socket.getaddrinfo(tgt, None)
            ips = sorted({i[4][0] for i in info})
            out.append("Resolved IPs: " + str(ips))
        except Exception as e:
            out.append("DNS error: " + str(e))
        try:
            rdns = socket.gethostbyaddr(tgt)
            out.append("Reverse DNS: " + str(rdns))
        except Exception:
            pass
        text = "\n".join(out)
        self.ui_q.put(("call", lambda: self._show_osint(tgt, text)))

    def run_subdomain(self):
        tgt = self.os_entry.get().strip()
        if not tgt: messagebox.showerror("No target","Enter domain"); return
        if not messagebox.askyesno("Proceed?", "Subdomain discovery performs DNS queries. Only on authorized domains. Continue?"): return
        self.os_output.delete("1.0","end"); self.os_output.insert("end", now_ts()+" Discovering...\n")
        threading.Thread(target=self._sub_thread, args=(tgt,), daemon=True).start()

    def _sub_thread(self, tgt, words=None):
        if words is None: words = ["www","mail","admin","dev","test","api","staging","vpn","secure","git","blog"]
        found=[]
        for w in words:
            sub = f"{w}.{tgt}"
            try:
                ip = socket.gethostbyname(sub); found.append((sub, ip))
            except Exception: continue
        text = "\n".join(f"{sub} -> {ip}" for sub, ip in found) if found else "(none found from built-in list)"
        self.ui_q.put(("call", lambda: self._show_osint(tgt, text)))

    def run_ping_sweep(self):
        spec = self.ping_entry.get().strip()
        if not spec: messagebox.showerror("No input","Provide IP range or host"); return
        self.net_output.delete("1.0","end"); self.net_output.insert("end", now_ts()+" Starting ping sweep...\n")
        threading.Thread(target=self._ping_thread, args=(spec,), daemon=True).start()

    def _ping_thread(self, spec):
        try:
            if "/" in spec:
                network = ipaddress.ip_network(spec, strict=False)
                if network.num_addresses > 256: raise ValueError("CIDR limited to 256 addresses")
                targets = [str(ip) for ip in network.hosts()]
            elif "-" in spec:
                start, end = spec.rsplit("-", 1)
                ip = ipaddress.IPv4Address(start)
                last = int(end)
                if not int(str(ip).split('.')[-1]) <= last <= 255: raise ValueError("Invalid range")
                targets = [str(ipaddress.IPv4Address(int(ip) + i)) for i in range(last - int(str(ip).split('.')[-1]) + 1)]
            else:
                if spec.startswith('-') or any(c.isspace() for c in spec): raise ValueError("Invalid host")
                targets = [spec]
            alive = []
            lines = []
            for target in targets:
                ok, _ = system_ping(target, timeout=1)
                lines.append(f"{target} -> {'alive' if ok else 'no response'}")
                if ok: alive.append(target)
            def show():
                self.net_output.insert("end", "\n".join(lines) + "\n")
                self.latest_osint['ping_sweep'] = alive
                self._log(f"Ping sweep complete: {len(alive)} alive")
            self.ui_q.put(("call", show))
        except ValueError as exc:
            self.ui_q.put(("call", lambda error=str(exc): self.net_output.insert("end", "Error: " + error + "\n")))

    def run_simulator(self):
        txt = self.sim_ports.get().strip()
        if not txt: messagebox.showerror("No input","Enter ports"); return
        try:
            ports = [int(p.strip()) for p in txt.split(",") if p.strip()]
        except Exception:
            messagebox.showerror("Invalid","Ports must be integers"); return
        if any(not 1 <= port <= 65535 for port in ports):
            messagebox.showerror("Invalid", "Ports must be between 1 and 65535"); return
        self.sim_output.delete("1.0","end"); self.sim_output.insert("end", now_ts()+" Running simulator...\n")
        threading.Thread(target=self._sim_thread, args=(ports,), daemon=True).start()

    def _sim_thread(self, ports, attempts=5):
        lines = []
        for port in ports:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    sock.settimeout(.6)
                    reachable = sock.connect_ex(("127.0.0.1", port)) == 0
                lines.append(f"Port {port}: {'reachable' if reachable else 'not reachable'} (TCP localhost)")
            except OSError as exc:
                lines.append(f"Port {port}: error: {exc}")
        self.ui_q.put(("call", lambda: self.sim_output.insert("end", "\n".join(lines) + "\n")))

    # -------------------
    # Exports & reporting
    # -------------------
    def export_report(self):
        if not self.latest_results:
            messagebox.showinfo("No data","Run a scan first."); return
        fname = filedialog.asksaveasfilename(defaultextension=".html", filetypes=[("HTML","*.html")], title="Export HTML report")
        if not fname: return
        res = self._generate_html_report(self.latest_results, self.latest_web, self.latest_osint, filename=fname)
        if res:
            self.history.setdefault("reports", []).insert(0, {"time": now_ts(), "file": fname})
            save_json(HISTORY_FILE, self.history)
            self._refresh_report_list()
            self.card_reports.config(text=str(len(self.history.get("reports", []))))
            messagebox.showinfo("Saved", f"Report saved to {fname}")
            try: webbrowser.open("file://" + os.path.abspath(fname))
            except: pass
        else:
            messagebox.showerror("Error","Failed to create report.")

    def _generate_html_report(self, results, web_reports=None, osint_data=None, filename="neomatrix_report.html"):
        """Write a self-contained, escaped HTML report from the supplied scan data."""
        import html

        esc = lambda value: html.escape(str(value if value is not None else "—"), quote=True)
        web_reports = web_reports or {}
        osint_data = osint_data or {}
        try:
            parts = [
                "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
                "<meta name='viewport' content='width=device-width, initial-scale=1'>",
                "<meta name='color-scheme' content='dark'>",
                "<title>ROOT ZONE | Network Assessment Report</title>",
                f"""<style>
                :root{{--bg:{BG};--panel:{PANEL};--text:{NEUTRAL};--muted:{MUTED};--accent:{NEON_TEAL};--blue:{NEON_BLUE};}}
                *{{box-sizing:border-box}} body{{margin:0;padding:28px;background:var(--bg);color:var(--text);
                font:14px/1.6 'Segoe UI',Arial,sans-serif}} main{{max-width:1100px;margin:auto}}
                header,.card{{background:var(--panel);border:1px solid #17404a;border-radius:12px;padding:20px;margin:16px 0}}
                h1,h2{{color:var(--accent);margin-top:0}} h3{{color:var(--blue)}} .muted{{color:var(--muted)}}
                table{{width:100%;border-collapse:collapse;overflow-wrap:anywhere}} th,td{{padding:9px;text-align:left;
                border-bottom:1px solid #24505a}} th{{color:var(--accent)}} pre{{white-space:pre-wrap;overflow-wrap:anywhere;
                background:#06151c;padding:12px;border-radius:8px}} .badge{{color:var(--accent);font-weight:600}}
                footer{{padding:20px 4px;color:var(--muted);text-align:center}}
                @media(max-width:650px){{body{{padding:12px}}header,.card{{padding:14px}}table{{font-size:12px}}}}
                </style></head><body><main>""",
                "<header><h1>ROOT ZONE / Network Assessment</h1>",
                f"<div class='muted'>Generated: {esc(now_ts())}</div>",
                f"<div class='badge'>Developed by {esc(DEVELOPER)} · Version {esc(VERSION)}</div></header>",
                "<section class='card'><h2>Port Scan Results</h2>"
            ]
            if not results:
                parts.append("<p class='muted'>No port scan results were recorded.</p>")
            for host, ports in results.items():
                parts.append(f"<h3>{esc(host)}</h3><table><thead><tr><th>Port</th><th>Service</th><th>TCP</th><th>UDP</th><th>Banner</th></tr></thead><tbody>")
                for number in sorted(ports):
                    record = ports[number]
                    parts.append(
                        "<tr>"
                        f"<td>{esc(number)}</td><td>{esc(COMMON_PORTNAMES.get(number, 'Unknown'))}</td>"
                        f"<td>{esc(record.get('tcp'))}</td><td>{esc(record.get('udp'))}</td>"
                        f"<td>{esc((record.get('banner') or '')[:300])}</td></tr>"
                    )
                parts.append("</tbody></table>")
            parts.append("</section><section class='card'><h2>Web Analysis</h2>")
            if not web_reports:
                parts.append("<p class='muted'>No web analysis data supplied.</p>")
            for host, report in web_reports.items():
                parts.append(f"<h3>{esc(host)}</h3>")
                if not isinstance(report, dict):
                    parts.append(f"<pre>{esc(report)}</pre>")
                    continue
                parts.append(f"<p>Base: {esc(report.get('base'))} · HTTP status: {esc(report.get('status'))}</p>")
                if report.get("error"):
                    parts.append(f"<p>{esc(report['error'])}</p>")
                headers = report.get("security_headers") or {}
                if headers:
                    parts.append("<table><thead><tr><th>Security Header</th><th>Value</th></tr></thead><tbody>")
                    for name, value in headers.items():
                        parts.append(f"<tr><td>{esc(name)}</td><td>{esc(value)}</td></tr>")
                    parts.append("</tbody></table>")
                paths = report.get("admin_paths") or []
                if paths:
                    parts.append("<p>Common path responses:</p><ul>")
                    for path, status in paths:
                        parts.append(f"<li>{esc(path)} — HTTP {esc(status)}</li>")
                    parts.append("</ul>")
                if report.get("robots"):
                    parts.append(f"<h4>robots.txt (truncated)</h4><pre>{esc(str(report['robots'])[:4096])}</pre>")
            parts.append("</section><section class='card'><h2>Additional Diagnostics</h2>")
            if not osint_data:
                parts.append("<p class='muted'>No additional diagnostics data supplied.</p>")
            for name, value in osint_data.items():
                parts.append(f"<h3>{esc(name)}</h3><pre>{esc(value)[:8000]}</pre>")
            parts.append(
                "</section><footer>ROOT ZONE · Developed by "
                + esc(DEVELOPER)
                + "</footer></main></body></html>"
            )
            with open(filename, "w", encoding="utf-8", newline="") as report_file:
                report_file.write("".join(parts))
            return filename
        except (OSError, TypeError, ValueError):
            log.exception("Failed to generate HTML report: %s", filename)
            return None

    def _refresh_report_list(self):
        self.report_listbox.delete(0,"end")
        for r in self.history.get("reports", []):
            self.report_listbox.insert("end", f"{r.get('time')} — {r.get('file')}")

    # -------------------
    # Logging convenience
    # -------------------
    def _log(self, text):
        self.activity.insert("end", f"{now_ts()} {text}\n"); self.activity.see("end")

# -----------------------
# Entrypoint
# -----------------------
def main():
    root = tk.Tk()
    app = NeoMatrixApp(root)
    try:
        root.update_idletasks()
        w = root.winfo_width(); h = root.winfo_height()
        x = (root.winfo_screenwidth() // 2) - (w // 2)
        y = (root.winfo_screenheight() // 2) - (h // 2)
        root.geometry(f"+{x}+{y}")
    except Exception:
        pass
    root.mainloop()

if __name__ == "__main__":
    main()
