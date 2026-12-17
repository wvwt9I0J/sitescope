import importlib.util
import json
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk


BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_PATH = BASE_DIR / "config.json"
ENGINE_EXE = BASE_DIR / "bin" / ("sitescope-engine.exe" if os.name == "nt" else "sitescope-engine")
PLUGINS_DIR = BASE_DIR / "plugins"


# Dark theme palette
BG_MAIN = "#0f172a"
BG_CARD = "#1e293b"
BG_INPUT = "#0b1220"
FG_TEXT = "#e2e8f0"
FG_MUTED = "#94a3b8"
ACCENT = "#38bdf8"
ACCENT_OK = "#22c55e"
ACCENT_WARN = "#f59e0b"
ACCENT_ERR = "#ef4444"


def load_config() -> dict:
    default_cfg = {
        "app_name": "SiteScope",
        "version": "1.0.0",
        "output": {
            "json_dir": "belgeler/.json",
            "text_dir": "belgeler/metin belgesi",
        },
        "scraper": {
            "enabled": True,
            "max_pages": 5,
            "request_delay_ms": 600,
            "proxy_url": "",
        },
        "audit": {"enabled": True},
        "port_check": {
            "enabled": False,
            "ports": "21,22,25,53,80,110,143,443,465,587,993,995,1433,3306,3389,5432,6379,8000,8080,8443",
        },
        "local_secret_scan": {"enabled": False},
        "resource_guard": {"max_cpu_percent": 75, "max_ram_percent": 85},
        "plugins": {"directory": "plugins", "auto_run_after_scan": False},
    }
    if CONFIG_PATH.exists():
        try:
            with CONFIG_PATH.open("r", encoding="utf-8") as f:
                data = json.load(f)
                default_cfg.update(data)
        except Exception:
            pass
    return default_cfg


class SiteScopeApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.cfg = load_config()
        self.proc: subprocess.Popen | None = None
        self.event_queue: queue.Queue = queue.Queue()
        self.latest_report: dict | None = None
        self.latest_json_path: str = ""
        self.latest_text_path: str = ""
        self.telemetry_running = True

        self.root.title(f"{self.cfg.get('app_name', 'SiteScope')} v{self.cfg.get('version', '1.0.0')} — Masaüstü Kontrol Paneli")
        self.root.geometry("1180x760")
        self.root.minsize(980, 660)
        self.root.configure(bg=BG_MAIN)

        self._setup_styles()
        self._build_ui()
        self._refresh_plugins()

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(120, self._poll_events)
        self._start_telemetry_loop()

    def _setup_styles(self):
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure(".", background=BG_MAIN, foreground=FG_TEXT, font=("Segoe UI", 9))
        style.configure("Card.TFrame", background=BG_CARD)
        style.configure("Card.TLabel", background=BG_CARD, foreground=FG_TEXT)
        style.configure("Muted.TLabel", background=BG_CARD, foreground=FG_MUTED)
        style.configure("Title.TLabel", background=BG_MAIN, foreground=ACCENT, font=("Segoe UI", 15, "bold"))
        style.configure("Subtitle.TLabel", background=BG_MAIN, foreground=FG_MUTED, font=("Segoe UI", 9))
        style.configure("TNotebook", background=BG_MAIN, borderwidth=0)
        style.configure("TNotebook.Tab", background=BG_CARD, foreground=FG_MUTED, padding=(12, 6))
        style.map("TNotebook.Tab", background=[("selected", "#334155")], foreground=[("selected", FG_TEXT)])
        style.configure("Treeview", background=BG_INPUT, foreground=FG_TEXT, fieldbackground=BG_INPUT, rowheight=24)
        style.configure("Treeview.Heading", background="#334155", foreground=FG_TEXT, font=("Segoe UI", 9, "bold"))
        style.configure("Card.TCheckbutton", background=BG_CARD, foreground=FG_TEXT)
        style.configure("Accent.TButton", background="#0284c7", foreground="#ffffff", font=("Segoe UI", 9, "bold"), padding=(12, 6))
        style.map("Accent.TButton", background=[("active", "#0369a1")])
        style.configure("Danger.TButton", background="#b91c1c", foreground="#ffffff", font=("Segoe UI", 9, "bold"), padding=(12, 6))
        style.map("Danger.TButton", background=[("active", "#991b1b")])
        style.configure("Secondary.TButton", background="#334155", foreground=FG_TEXT, padding=(10, 5))
        style.map("Secondary.TButton", background=[("active", "#475569")])

    def _build_ui(self):
        # 1. Header + Hardware Telemetry Bar
        header = tk.Frame(self.root, bg=BG_MAIN, padx=14, pady=10)
        header.pack(fill=tk.X)

        title_box = tk.Frame(header, bg=BG_MAIN)
        title_box.pack(side=tk.LEFT)
        ttk.Label(title_box, text="SiteScope", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            title_box,
            text="Modüler Web Veri Kazıma, Pasif Güvenlik Denetimi ve Yerel Sızıntı Önleme Paneli",
            style="Subtitle.TLabel",
        ).pack(anchor="w")

        tele_card = tk.Frame(header, bg=BG_CARD, padx=12, pady=8, highlightbackground="#334155", highlightthickness=1)
        tele_card.pack(side=tk.RIGHT)
        self.tele_var = tk.StringVar(value="CPU: --%  |  RAM: --%  |  Sıcaklık: Ölçülüyor...  |  Koruma: Hazır")
        tk.Label(tele_card, textvariable=self.tele_var, bg=BG_CARD, fg=ACCENT_OK, font=("Consolas", 9, "bold")).pack()

        # 2. Target & Controls Card
        ctrl = tk.Frame(self.root, bg=BG_CARD, padx=14, pady=12, highlightbackground="#334155", highlightthickness=1)
        ctrl.pack(fill=tk.X, padx=14, pady=(0, 8))

        row1 = tk.Frame(ctrl, bg=BG_CARD)
        row1.pack(fill=tk.X)
        tk.Label(row1, text="Hedef Web Sitesi URL:", bg=BG_CARD, fg=FG_TEXT, font=("Segoe UI", 9, "bold")).pack(side=tk.LEFT, padx=(0, 8))
        self.url_var = tk.StringVar()
        self.url_entry = tk.Entry(
            row1, textvariable=self.url_var, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT,
            relief=tk.FLAT, font=("Consolas", 10), highlightthickness=1, highlightbackground="#475569"
        )
        self.url_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, ipady=5, padx=(0, 8))
        self.url_entry.bind("<Return>", lambda _e: self.start_scan())

        self.start_btn = ttk.Button(row1, text="Başlat", style="Accent.TButton", command=self.start_scan)
        self.start_btn.pack(side=tk.LEFT, padx=(0, 6))
        self.stop_btn = ttk.Button(row1, text="Durdur", style="Danger.TButton", command=self.stop_scan, state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT)

        # Row 2: Modules + Local Path
        row2 = tk.Frame(ctrl, bg=BG_CARD)
        row2.pack(fill=tk.X, pady=(10, 0))

        self.var_scrape = tk.BooleanVar(value=self.cfg.get("scraper", {}).get("enabled", True))
        self.var_audit = tk.BooleanVar(value=self.cfg.get("audit", {}).get("enabled", True))
        self.var_ports = tk.BooleanVar(value=self.cfg.get("port_check", {}).get("enabled", False))
        self.var_secret = tk.BooleanVar(value=self.cfg.get("local_secret_scan", {}).get("enabled", False))

        ttk.Checkbutton(row2, text="Web Kazıma (robots.txt)", variable=self.var_scrape, style="Card.TCheckbutton").pack(side=tk.LEFT, padx=(0, 12))
        ttk.Checkbutton(row2, text="Pasif Denetim (DNS/TLS/Başlık)", variable=self.var_audit, style="Card.TCheckbutton").pack(side=tk.LEFT, padx=(0, 12))
        ttk.Checkbutton(row2, text="Açık Portlar (Nmap - izinli hedef)", variable=self.var_ports, style="Card.TCheckbutton").pack(side=tk.LEFT, padx=(0, 12))
        ttk.Checkbutton(row2, text="Yerel Sızıntı Tarama", variable=self.var_secret, style="Card.TCheckbutton").pack(side=tk.LEFT, padx=(0, 8))

        self.local_dir_var = tk.StringVar()
        self.local_entry = tk.Entry(
            row2, textvariable=self.local_dir_var, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT,
            relief=tk.FLAT, font=("Consolas", 9), width=26, highlightthickness=1, highlightbackground="#475569"
        )
        self.local_entry.pack(side=tk.LEFT, ipady=3, padx=(0, 6))
        ttk.Button(row2, text="Klasör Seç", style="Secondary.TButton", command=self._choose_local_dir).pack(side=tk.LEFT)

        # Row 3: Safe Parameters & Optional Standard Proxy
        row3 = tk.Frame(ctrl, bg=BG_CARD)
        row3.pack(fill=tk.X, pady=(10, 0))

        self.max_pages_var = tk.StringVar(value=str(self.cfg.get("scraper", {}).get("max_pages", 5)))
        self.delay_var = tk.StringVar(value=str(self.cfg.get("scraper", {}).get("request_delay_ms", 600)))
        self.max_cpu_var = tk.StringVar(value=str(int(self.cfg.get("resource_guard", {}).get("max_cpu_percent", 75))))
        self.ports_var = tk.StringVar(value=self.cfg.get("port_check", {}).get("ports", "80,443,22,8080,8443"))
        self.proxy_var = tk.StringVar(value=self.cfg.get("scraper", {}).get("proxy_url", ""))

        self._add_labeled_input(row3, "Maks. Sayfa:", self.max_pages_var, 4)
        self._add_labeled_input(row3, "Gecikme (ms):", self.delay_var, 5)
        self._add_labeled_input(row3, "CPU (%):", self.max_cpu_var, 4)
        self._add_labeled_input(row3, "Nmap Portları:", self.ports_var, 24)
        self._add_labeled_input(row3, "HTTP Proxy:", self.proxy_var, 18)

        ttk.Button(row3, text="Ayarları Kaydet", style="Secondary.TButton", command=self._save_config).pack(side=tk.RIGHT)

        # 3. Tabs Notebook
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill=tk.BOTH, expand=True, padx=14, pady=(0, 8))

        # Tab 1: Live Command Console
        tab_console = tk.Frame(self.nb, bg=BG_MAIN, padx=6, pady=6)
        self.nb.add(tab_console, text="  Canlı Komut Satırı  ")
        self.console = scrolledtext.ScrolledText(
            tab_console, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9),
            relief=tk.FLAT, wrap=tk.WORD, state=tk.DISABLED
        )
        self.console.pack(fill=tk.BOTH, expand=True)
        self.console.tag_config("info", foreground="#cbd5e1")
        self.console.tag_config("ok", foreground=ACCENT_OK)
        self.console.tag_config("warn", foreground=ACCENT_WARN)
        self.console.tag_config("error", foreground=ACCENT_ERR)
        self.console.tag_config("accent", foreground=ACCENT)

        # Tab 2: Passive Audit & Summary
        tab_audit = tk.Frame(self.nb, bg=BG_MAIN, padx=6, pady=6)
        self.nb.add(tab_audit, text="  Güvenlik Özeti & DNS/TLS  ")
        self.audit_text = scrolledtext.ScrolledText(
            tab_audit, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9),
            relief=tk.FLAT, wrap=tk.WORD, state=tk.DISABLED
        )
        self.audit_text.pack(fill=tk.BOTH, expand=True)

        # Tab 3: Scraped Pages
        tab_scrape = tk.Frame(self.nb, bg=BG_MAIN, padx=6, pady=6)
        self.nb.add(tab_scrape, text="  Kazınan Veriler  ")
        paned = tk.PanedWindow(tab_scrape, orient=tk.VERTICAL, bg=BG_MAIN, sashwidth=6)
        paned.pack(fill=tk.BOTH, expand=True)

        cols = ("url", "status", "ms", "words", "title")
        self.pages_tree = ttk.Treeview(paned, columns=cols, show="headings", height=9)
        self.pages_tree.heading("url", text="Sayfa URL")
        self.pages_tree.heading("status", text="HTTP")
        self.pages_tree.heading("ms", text="Süre (ms)")
        self.pages_tree.heading("words", text="Kelime")
        self.pages_tree.heading("title", text="Başlık")
        self.pages_tree.column("url", width=340)
        self.pages_tree.column("status", width=60, anchor="center")
        self.pages_tree.column("ms", width=80, anchor="center")
        self.pages_tree.column("words", width=70, anchor="center")
        self.pages_tree.column("title", width=320)
        self.pages_tree.bind("<<TreeviewSelect>>", self._on_page_select)
        paned.add(self.pages_tree)

        self.page_detail = scrolledtext.ScrolledText(
            paned, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9),
            relief=tk.FLAT, wrap=tk.WORD, state=tk.DISABLED
        )
        paned.add(self.page_detail)

        # Tab 4: Open Ports (Nmap)
        tab_ports = tk.Frame(self.nb, bg=BG_MAIN, padx=6, pady=6)
        self.nb.add(tab_ports, text="  Açık Portlar (Nmap)  ")
        ports_paned = tk.PanedWindow(tab_ports, orient=tk.VERTICAL, bg=BG_MAIN, sashwidth=6)
        ports_paned.pack(fill=tk.BOTH, expand=True)

        pcols = ("port", "proto", "state", "service", "risk", "note")
        self.ports_tree = ttk.Treeview(ports_paned, columns=pcols, show="headings", height=10)
        for cid, label, w, anc in [
            ("port", "Port", 70, "center"),
            ("proto", "Protokol", 75, "center"),
            ("state", "Durum", 75, "center"),
            ("service", "Servis", 130, "w"),
            ("risk", "Risk", 80, "center"),
            ("note", "Savunma Notu", 540, "w"),
        ]:
            self.ports_tree.heading(cid, text=label)
            self.ports_tree.column(cid, width=w, anchor=anc)
        ports_paned.add(self.ports_tree)

        self.ports_summary = scrolledtext.ScrolledText(
            ports_paned, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9),
            relief=tk.FLAT, wrap=tk.WORD, state=tk.DISABLED
        )
        ports_paned.add(self.ports_summary)

        # Tab 5: Local Secret Scan
        tab_secret = tk.Frame(self.nb, bg=BG_MAIN, padx=6, pady=6)
        self.nb.add(tab_secret, text="  Yerel Sızıntı Tarama  ")
        scols = ("severity", "rule", "file", "line", "sample", "advice")
        self.secret_tree = ttk.Treeview(tab_secret, columns=scols, show="headings")
        for cid, label, w in [
            ("severity", "Seviye", 75),
            ("rule", "Kural", 200),
            ("file", "Dosya", 190),
            ("line", "Satır", 55),
            ("sample", "Maskeli Örnek", 170),
            ("advice", "Öneri", 340),
        ]:
            self.secret_tree.heading(cid, text=label)
            self.secret_tree.column(cid, width=w)
        self.secret_tree.pack(fill=tk.BOTH, expand=True)

        # Tab 5: Modular Plugins
        tab_plugins = tk.Frame(self.nb, bg=BG_MAIN, padx=8, pady=8)
        self.nb.add(tab_plugins, text="  Modüler Eklentiler (Plugins)  ")
        pbar = tk.Frame(tab_plugins, bg=BG_MAIN)
        pbar.pack(fill=tk.X, pady=(0, 8))
        tk.Label(pbar, text="Son JSON raporu üzerinde çalıştırılacak Python eklentisi:", bg=BG_MAIN, fg=FG_TEXT).pack(side=tk.LEFT, padx=(0, 8))
        self.plugin_var = tk.StringVar()
        self.plugin_combo = ttk.Combobox(pbar, textvariable=self.plugin_var, state="readonly", width=34)
        self.plugin_combo.pack(side=tk.LEFT, padx=(0, 8))
        ttk.Button(pbar, text="Eklentiyi Çalıştır", style="Accent.TButton", command=self._run_selected_plugin).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(pbar, text="Listeyi Yenile", style="Secondary.TButton", command=self._refresh_plugins).pack(side=tk.LEFT)

        self.plugin_output = scrolledtext.ScrolledText(
            tab_plugins, bg=BG_INPUT, fg=FG_TEXT, font=("Consolas", 9),
            relief=tk.FLAT, wrap=tk.WORD, state=tk.DISABLED
        )
        self.plugin_output.pack(fill=tk.BOTH, expand=True)

        # 4. Bottom Status & Output Folder Shortcuts
        footer = tk.Frame(self.root, bg=BG_CARD, padx=14, pady=8, highlightbackground="#334155", highlightthickness=1)
        footer.pack(fill=tk.X, padx=14, pady=(0, 12))

        self.progress = ttk.Progressbar(footer, length=240, mode="determinate", maximum=100)
        self.progress.pack(side=tk.LEFT, padx=(0, 10))
        self.status_var = tk.StringVar(value="Hazır — URL girip Enter'a basın veya Başlat'a tıklayın.")
        tk.Label(footer, textvariable=self.status_var, bg=BG_CARD, fg=FG_MUTED, font=("Segoe UI", 9)).pack(side=tk.LEFT, fill=tk.X, expand=True, anchor="w")

        ttk.Button(footer, text="JSON Klasörü", style="Secondary.TButton", command=lambda: self._open_output_dir("json_dir")).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(footer, text="Metin Belgeleri", style="Secondary.TButton", command=lambda: self._open_output_dir("text_dir")).pack(side=tk.RIGHT)

        self._append_console("SiteScope masaüstü paneli hazır. Go motoru: " + str(ENGINE_EXE), "accent")

    def _add_labeled_input(self, parent, label: str, var: tk.StringVar, width: int):
        tk.Label(parent, text=label, bg=BG_CARD, fg=FG_MUTED).pack(side=tk.LEFT, padx=(0, 4))
        e = tk.Entry(
            parent, textvariable=var, bg=BG_INPUT, fg=FG_TEXT, insertbackground=FG_TEXT,
            relief=tk.FLAT, width=width, font=("Consolas", 9), highlightthickness=1, highlightbackground="#475569"
        )
        e.pack(side=tk.LEFT, ipady=2, padx=(0, 12))

    def _choose_local_dir(self):
        chosen = filedialog.askdirectory(title="Yerel kaynak kod klasörü seçin")
        if chosen:
            self.local_dir_var.set(chosen)
            self.var_secret.set(True)

    def _save_config(self):
        try:
            self.cfg.setdefault("scraper", {})["enabled"] = self.var_scrape.get()
            self.cfg["scraper"]["max_pages"] = max(1, min(50, int(self.max_pages_var.get() or 5)))
            self.cfg["scraper"]["request_delay_ms"] = max(300, int(self.delay_var.get() or 600))
            self.cfg["scraper"]["proxy_url"] = self.proxy_var.get().strip()
            self.cfg.setdefault("audit", {})["enabled"] = self.var_audit.get()
            self.cfg.setdefault("port_check", {})["enabled"] = self.var_ports.get()
            self.cfg["port_check"]["ports"] = self.ports_var.get().strip()
            self.cfg.setdefault("local_secret_scan", {})["enabled"] = self.var_secret.get()
            self.cfg.setdefault("resource_guard", {})["max_cpu_percent"] = max(20, min(95, int(self.max_cpu_var.get() or 75)))

            with CONFIG_PATH.open("w", encoding="utf-8") as f:
                json.dump(self.cfg, f, indent=2, ensure_ascii=False)
            self._append_console("Ayarlar config.json dosyasına kaydedildi.", "ok")
        except Exception as exc:
            messagebox.showerror("Ayar Hatası", f"Ayarlar kaydedilemedi: {exc}")

    def _append_console(self, msg: str, tag: str = "info"):
        self.console.configure(state=tk.NORMAL)
        self.console.insert(tk.END, msg + "\n", tag)
        self.console.see(tk.END)
        self.console.configure(state=tk.DISABLED)

    def _set_text_widget(self, widget: scrolledtext.ScrolledText, content: str):
        widget.configure(state=tk.NORMAL)
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, content)
        widget.configure(state=tk.DISABLED)

    def start_scan(self):
        if self.proc is not None and self.proc.poll() is None:
            messagebox.showinfo("Çalışıyor", "Zaten aktif bir tarama var.")
            return

        if not ENGINE_EXE.exists():
            messagebox.showerror("Motor Bulunamadı", f"Go motoru derlenmemiş: {ENGINE_EXE}\nLütfen baslat.bat ile çalıştırın veya Go motorunu derleyin.")
            return

        url_val = self.url_var.get().strip()
        local_val = self.local_dir_var.get().strip()
        if not url_val and not (self.var_secret.get() and local_val):
            messagebox.showwarning("Eksik Bilgi", "Lütfen bir web sitesi URL'si girin veya yerel kod taraması için klasör seçin.")
            return

        cmd = [
            str(ENGINE_EXE),
            "-config", str(CONFIG_PATH),
            "-base-dir", str(BASE_DIR),
            "-json-stream",
            f"-scrape={'true' if self.var_scrape.get() else 'false'}",
            f"-audit={'true' if self.var_audit.get() else 'false'}",
            f"-portcheck={'true' if self.var_ports.get() else 'false'}",
            f"-secretscan={'true' if self.var_secret.get() else 'false'}",
        ]
        if url_val:
            cmd += ["-url", url_val]
        if self.ports_var.get().strip():
            cmd += ["-ports", self.ports_var.get().strip()]
        if local_val:
            cmd += ["-local", local_val]
        if self.max_pages_var.get().strip().isdigit():
            cmd += ["-max-pages", self.max_pages_var.get().strip()]
        if self.delay_var.get().strip().isdigit():
            cmd += ["-delay", self.delay_var.get().strip()]
        if self.max_cpu_var.get().strip().isdigit():
            cmd += ["-max-cpu", self.max_cpu_var.get().strip()]
        if self.proxy_var.get().strip():
            cmd += ["-proxy", self.proxy_var.get().strip()]

        self.progress["value"] = 0
        self.status_var.set("Tarama çalışıyor...")
        self.start_btn.configure(state=tk.DISABLED)
        self.stop_btn.configure(state=tk.NORMAL)
        self._append_console("=" * 72, "accent")
        self._append_console(f"Yeni görev başlatıldı -> URL: {url_val or '(yok)'} | Yerel: {local_val or '(yok)'}", "accent")

        def worker():
            try:
                creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                self.proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=creationflags,
                )
                assert self.proc.stdout is not None
                for raw_line in self.proc.stdout:
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                        self.event_queue.put(("event", ev))
                    except json.JSONDecodeError:
                        self.event_queue.put(("raw", line))
                rc = self.proc.wait()
                self.event_queue.put(("done", rc))
            except Exception as exc:
                self.event_queue.put(("err", str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def stop_scan(self):
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self._append_console("Durdurma sinyali gönderildi...", "warn")
            except Exception as exc:
                self._append_console(f"Durdurma hatası: {exc}", "error")

    def _poll_events(self):
        try:
            while True:
                kind, payload = self.event_queue.get_nowait()
                if kind == "telemetry":
                    self._update_telemetry(payload)
                elif kind == "raw":
                    self._append_console(payload, "info")
                elif kind == "err":
                    self._append_console(f"Motor çalıştırma hatası: {payload}", "error")
                    self._finish_ui_state("Hata oluştu")
                elif kind == "done":
                    self._finish_ui_state(f"Tamamlandı (çıkış kodu: {payload})")
                elif kind == "event":
                    self._handle_engine_event(payload)
        except queue.Empty:
            pass
        self.root.after(100, self._poll_events)

    def _handle_engine_event(self, ev: dict):
        ev_type = ev.get("type", "log")
        level = ev.get("level", "info")
        mod = ev.get("module", "engine")
        ts = ev.get("timestamp", "")
        msg = ev.get("message", "")

        if ev_type == "telemetry" and isinstance(ev.get("data"), dict):
            self._update_telemetry(ev["data"])
            return

        if ev_type == "progress":
            pct = ev.get("data", {}).get("percent", 0)
            self.progress["value"] = pct
            self.status_var.set(f"%{pct} — {msg}")
            self._append_console(f"[{ts}] [{mod}] %{pct} {msg}", "info")
            return

        if ev_type == "report_ready" and isinstance(ev.get("data"), dict):
            self.latest_report = ev["data"]
            out_files = self.latest_report.get("output_files", {})
            self.latest_json_path = out_files.get("json_path", "")
            self.latest_text_path = out_files.get("text_path", "")
            self._populate_report_views(self.latest_report)
            self._append_console(f"[{ts}] [rapor] Rapor panelde güncellendi.", "ok")
            return

        tag = level if level in ("info", "ok", "warn", "error") else "info"
        self._append_console(f"[{ts}] [{mod}/{level}] {msg}", tag)

    def _finish_ui_state(self, status_text: str):
        self.start_btn.configure(state=tk.NORMAL)
        self.stop_btn.configure(state=tk.DISABLED)
        self.status_var.set(status_text)

    def _update_telemetry(self, data: dict):
        cpu = data.get("cpu_percent", 0.0)
        ram = data.get("ram_used_percent", 0.0)
        ram_used = data.get("ram_used_mb", 0)
        ram_total = data.get("ram_total_mb", 0)
        temp_txt = data.get("temp_status", "--")
        guard = data.get("guard_triggered_count", 0)
        guard_label = "Aktif" if guard > 0 else "Normal"
        self.tele_var.set(f"CPU: {cpu:.1f}%  |  RAM: {ram:.1f}% ({ram_used}/{ram_total} MB)  |  Sıcaklık: {temp_txt}  |  Koruma: {guard_label}")

    def _populate_report_views(self, report: dict):
        # Populate Scraped Pages tree
        for item in self.pages_tree.get_children():
            self.pages_tree.delete(item)
        scrape = report.get("scrape") or {}
        pages = scrape.get("pages") or []
        for idx, p in enumerate(pages):
            self.pages_tree.insert(
                "", tk.END, iid=str(idx),
                values=(p.get("url", ""), p.get("status_code", ""), p.get("response_time_ms", ""), p.get("word_count", 0), p.get("title", ""))
            )
        if pages:
            self.pages_tree.selection_set("0")
            self._render_page_detail(pages[0])
        else:
            self._set_text_widget(self.page_detail, "Kazınan sayfa verisi bulunmuyor.")

        # Populate Audit text tab
        audit_lines = []
        meta = report.get("meta") or {}
        audit_lines.append(f"Hedef URL  : {meta.get('target_url', '-')}")
        audit_lines.append(f"Süre       : {meta.get('duration_ms', 0)} ms")
        audit_lines.append(f"JSON Çıktı : {self.latest_json_path}")
        audit_lines.append(f"TXT Çıktı  : {self.latest_text_path}")
        audit_lines.append("=" * 72)

        audit = report.get("audit")
        if audit:
            audit_lines.append(f"GENEL GÜVENLİK PUANI: {audit.get('security_score', 0)} / 100  (Not: {audit.get('grade', '-')})")
            audit_lines.append(f"security.txt        : {'Mevcut' if audit.get('security_txt_found') else 'Bulunamadı'}")
            audit_lines.append("")

            dns = audit.get("dns")
            if dns:
                audit_lines.append("[Pasif DNS]")
                audit_lines.append(f"  IPv4   : {', '.join(dns.get('ipv4') or []) or 'Yok'}")
                audit_lines.append(f"  IPv6   : {', '.join(dns.get('ipv6') or []) or 'Yok'}")
                audit_lines.append(f"  NS     : {', '.join(dns.get('nameservers') or []) or 'Yok'}")
                audit_lines.append(f"  MX     : {', '.join(dns.get('mx_records') or []) or 'Yok'}")
                audit_lines.append(f"  SPF    : {'Var' if dns.get('has_spf') else 'Yok'} | DMARC: {'Var' if dns.get('has_dmarc') else 'Yok'}")
                audit_lines.append("")

            tls_info = audit.get("tls")
            if tls_info:
                audit_lines.append("[SSL/TLS Sertifika]")
                if tls_info.get("enabled"):
                    audit_lines.append(f"  Sürüm  : {tls_info.get('version')} ({tls_info.get('cipher_suite')})")
                    audit_lines.append(f"  Sahibi : {tls_info.get('subject_cn')} | Veren: {tls_info.get('issuer')}")
                    audit_lines.append(f"  Kalan  : {tls_info.get('days_remaining')} gün | Doğrulama: {'Evet' if tls_info.get('verified_chain') else 'Hayır'}")
                else:
                    audit_lines.append(f"  Durum  : Etkin Değil ({tls_info.get('note', '')})")
                audit_lines.append("")

            hdrs = audit.get("headers")
            if hdrs:
                audit_lines.append("[HTTP Güvenlik Başlıkları]")
                for chk in hdrs.get("checks") or []:
                    audit_lines.append(f"  - {chk.get('header', ''):28s} [{chk.get('status', '').upper():7s}] {chk.get('value_preview') or 'Eksik'}")
                audit_lines.append("")

            recs = audit.get("recommendations") or []
            if recs:
                audit_lines.append("[Savunma Önerileri]")
                for i, rec in enumerate(recs, 1):
                    audit_lines.append(f"  {i}. {rec}")
        else:
            audit_lines.append("Pasif güvenlik denetimi bu çalışmada etkinleştirilmedi.")
        self._set_text_widget(self.audit_text, "\n".join(audit_lines))

        # Populate Open Ports (Nmap) tab
        for item in self.ports_tree.get_children():
            self.ports_tree.delete(item)
        pcheck = report.get("port_check")
        if pcheck:
            for op in pcheck.get("open_ports") or []:
                self.ports_tree.insert(
                    "", tk.END,
                    values=(
                        op.get("port", ""),
                        op.get("protocol", ""),
                        op.get("state", ""),
                        op.get("service", ""),
                        op.get("risk_level", ""),
                        op.get("defense_note", ""),
                    ),
                )
            plines = [
                f"Araç / Yöntem     : {pcheck.get('tool', 'Nmap')}",
                f"Hedef / IP        : {pcheck.get('host', '-')} ({pcheck.get('resolved_ip', '-')})",
                f"Kontrol Edilenler : {pcheck.get('ports_checked', '-')}",
                f"Açık Port Sayısı  : {pcheck.get('open_ports_count', 0)} ({pcheck.get('duration_ms', 0)} ms)",
                f"Kapsam Notu       : {pcheck.get('scope_notice', '')}",
            ]
            recs = pcheck.get("recommendations") or []
            if recs:
                plines.append("")
                plines.append("[Port Savunma Önerileri]")
                for i, rec in enumerate(recs, 1):
                    plines.append(f"  {i}. {rec}")
            self._set_text_widget(self.ports_summary, "\n".join(plines))
        else:
            self._set_text_widget(
                self.ports_summary,
                "Nmap açık port kontrolü bu taramada etkinleştirilmedi.\nEtkinleştirmek için üstteki 'Açık Portlar (Nmap - izinli hedef)' kutusunu işaretleyin."
            )

        # Populate Local Secret Scan tree
        for item in self.secret_tree.get_children():
            self.secret_tree.delete(item)
        lscan = report.get("local_secret_scan") or {}
        for f in lscan.get("findings") or []:
            self.secret_tree.insert(
                "", tk.END,
                values=(
                    f.get("severity", ""),
                    f.get("rule_name", ""),
                    f.get("file", ""),
                    f.get("line", ""),
                    f.get("masked_sample", ""),
                    f.get("advice", ""),
                ),
            )

    def _on_page_select(self, _event):
        sel = self.pages_tree.selection()
        if not sel or not self.latest_report:
            return
        idx = int(sel[0])
        pages = (self.latest_report.get("scrape") or {}).get("pages") or []
        if 0 <= idx < len(pages):
            self._render_page_detail(pages[idx])

    def _render_page_detail(self, page: dict):
        lines = [
            f"URL           : {page.get('url', '')}",
            f"Başlık        : {page.get('title', '')}",
            f"Açıklama      : {page.get('description', '')}",
            f"Canonical     : {page.get('canonical_url', '')}",
            f"Dil / Boyut   : {page.get('language', '-')} | {page.get('byte_size', 0)} bayt | {page.get('word_count', 0)} kelime",
            f"Görsel/JSONLD : {page.get('image_count', 0)} görsel | {page.get('json_ld_count', 0)} JSON-LD",
            "",
            "[Başlıklar]",
        ]
        for h in (page.get("headings") or [])[:15]:
            lines.append(f"  [{h.get('level')}] {h.get('text')}")
        lines.append("")
        lines.append("[Metin Özeti]")
        lines.append(page.get("text_preview") or "(Özet yok)")
        lines.append("")
        lines.append(f"[Dahili Bağlantılar ({len(page.get('internal_links') or [])})]")
        for lnk in (page.get("internal_links") or [])[:20]:
            lines.append("  - " + lnk)
        self._set_text_widget(self.page_detail, "\n".join(lines))

    def _refresh_plugins(self):
        PLUGINS_DIR.mkdir(exist_ok=True)
        files = sorted(p.name for p in PLUGINS_DIR.glob("*.py") if not p.name.startswith("_"))
        self.plugin_combo["values"] = files
        if files and self.plugin_var.get() not in files:
            self.plugin_var.set(files[0])

    def _run_selected_plugin(self):
        name = self.plugin_var.get().strip()
        if not name:
            messagebox.showinfo("Eklenti", "plugins klasöründe seçili bir Python eklentisi yok.")
            return
        if not self.latest_report:
            messagebox.showwarning("Rapor Yok", "Önce bir tarama çalıştırın ki eklenti son JSON raporu üzerinde çalışabilsin.")
            return

        plugin_path = PLUGINS_DIR / name
        try:
            spec = importlib.util.spec_from_file_location("sitescope_plugin", plugin_path)
            if spec is None or spec.loader is None:
                raise RuntimeError("Eklenti yüklenemedi")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if not hasattr(mod, "process_report"):
                raise AttributeError("Eklentide 'process_report(report, json_path)' fonksiyonu tanımlı olmalıdır.")
            result = mod.process_report(self.latest_report, self.latest_json_path)
            self._set_text_widget(self.plugin_output, str(result))
            self._append_console(f"Eklenti çalıştırıldı: {name}", "ok")
        except Exception as exc:
            self._set_text_widget(self.plugin_output, f"Eklenti hatası: {exc}")
            self._append_console(f"Eklenti hatası ({name}): {exc}", "error")

    def _open_output_dir(self, cfg_key: str):
        rel = self.cfg.get("output", {}).get(cfg_key, "belgeler")
        target = (BASE_DIR / rel).resolve()
        target.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            os.startfile(str(target))
        else:
            subprocess.Popen(["xdg-open", str(target)])

    def _start_telemetry_loop(self):
        def loop():
            import time
            while self.telemetry_running:
                if ENGINE_EXE.exists():
                    try:
                        creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
                        out = subprocess.check_output(
                            [str(ENGINE_EXE), "-config", str(CONFIG_PATH), "-telemetry-once"],
                            text=True,
                            timeout=4,
                            creationflags=creationflags,
                        )
                        data = json.loads(out.strip())
                        self.event_queue.put(("telemetry", data))
                    except Exception:
                        pass
                time.sleep(3.5)

        threading.Thread(target=loop, daemon=True).start()

    def _on_close(self):
        self.telemetry_running = False
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.terminate()
            except Exception:
                pass
        self.root.destroy()


def main():
    root = tk.Tk()
    SiteScopeApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
