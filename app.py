import os
import json
import time
import queue
import threading
import subprocess
import sys
import ctypes
import urllib.request
import urllib.parse
from pathlib import Path
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog

APP_NAME = "ProxyLaunch"
CONFIG_PATH = Path(os.environ.get("APPDATA", str(Path.home()))) / "ProxyLaunch" / "config.json"
COMMON_HTTP_PROXY_PORTS = (7890, 7891, 8080, 10809, 10810, 12334)
TUN_MARKERS = ("openvpn", "tap", "tun", "wintun", "wireguard", "ikev2", "l2tp", "sstp", "pptp")


def resource_path(relative_path):
    """Find a bundled asset both from source and from a PyInstaller build."""
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return base / relative_path


def load_vazirmatn():
    """Register bundled Vazirmatn fonts privately for this process on Windows."""
    if os.name != "nt":
        return "Segoe UI"
    try:
        add_font = ctypes.windll.gdi32.AddFontResourceExW
        for name in ("Vazirmatn-Regular.ttf", "Vazirmatn-Bold.ttf"):
            font_path = resource_path(Path("assets") / name)
            if font_path.is_file():
                add_font(str(font_path), 0x10, None)  # FR_PRIVATE
        return "Vazirmatn"
    except Exception:
        return "Segoe UI"


def default_profile():
    return {
        "target_exe": "",
        "proxy_url": "",
        "isolate_profile": False,
        "spoof_timezone": True,
        "locale": "en-GB",
    }


def _normalise_profile(prof):
    base = default_profile()
    if isinstance(prof, dict):
        base.update({k: prof.get(k, base[k]) for k in base})
        base["isolate_profile"] = bool(base["isolate_profile"])
        base["spoof_timezone"] = bool(base["spoof_timezone"])
        base["locale"] = str(base["locale"] or "en-GB")
    return base


def load_config():
    defaults = {
        "geo_url": "https://ipapi.co/json/",
        "ip_url": "https://api.ipify.org",
        "active_profile": "Default",
        "profiles": {"Default": default_profile()},
    }
    stored = {}
    try:
        stored = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        defaults.update(stored)
    except Exception:
        pass
    if "profiles" not in stored or not isinstance(defaults.get("profiles"), dict):
        migrated = default_profile()
        migrated["target_exe"] = str(stored.get("target_exe", ""))
        migrated["proxy_url"] = str(stored.get("proxy_url", ""))
        defaults["profiles"] = {"Default": migrated}
    if not defaults["profiles"]:
        defaults["profiles"] = {"Default": default_profile()}
    defaults["profiles"] = {name: _normalise_profile(prof)
                            for name, prof in defaults["profiles"].items()}
    if defaults.get("active_profile") not in defaults["profiles"]:
        defaults["active_profile"] = next(iter(defaults["profiles"]))
    return defaults


def save_config(cfg):
    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2), encoding="utf-8")


def ps(script):
    p = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        capture_output=True, text=True, timeout=20,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
    )
    if p.returncode:
        raise RuntimeError((p.stderr or p.stdout or "PowerShell failed").strip())
    return p.stdout.strip()


def get_active_vpns():
    raw = ps(r"""
        $found = @()
        $pattern = 'VPN|WireGuard|Wintun|OpenVPN|TAP|TUN|IKEv2|L2TP|PPTP|SSTP'

        foreach ($allUsers in @($false, $true)) {
            try {
                if ($allUsers) { $profiles = Get-VpnConnection -AllUserConnection -ErrorAction Stop }
                else { $profiles = Get-VpnConnection -ErrorAction Stop }
                foreach ($p in $profiles) {
                    if ($p.ConnectionStatus -ne 'Connected') { continue }
                    $adapter = Get-NetAdapter -Name $p.Name -IncludeHidden -ErrorAction SilentlyContinue |
                        Select-Object -First 1
                    $found += [PSCustomObject]@{
                        Name = $p.Name
                        InterfaceAlias = if ($adapter) { $adapter.Name } else { $p.Name }
                        InterfaceIndex = if ($adapter) { $adapter.ifIndex } else { $null }
                        InterfaceDescription = if ($adapter) { $adapter.InterfaceDescription } else { '' }
                        TunnelType = [string]$p.TunnelType
                        ServerAddress = [string]$p.ServerAddress
                        Source = 'Windows VPN profile'
                    }
                }
            } catch { }
        }

        try {
            $adapters = Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {
                $_.Status -eq 'Up' -and ($_.Name -match $pattern -or $_.InterfaceDescription -match $pattern)
            }
            foreach ($a in $adapters) {
                $found += [PSCustomObject]@{
                    Name = $a.Name
                    InterfaceAlias = $a.Name
                    InterfaceIndex = $a.ifIndex
                    InterfaceDescription = $a.InterfaceDescription
                    TunnelType = ''
                    ServerAddress = ''
                    Source = 'Active virtual adapter'
                }
            }
        } catch { }

        $found | Group-Object InterfaceIndex,InterfaceAlias | ForEach-Object { $_.Group | Select-Object -First 1 } |
            ConvertTo-Json -Compress
    """)
    if not raw or raw == "null":
        return []
    data = json.loads(raw)
    return data if isinstance(data, list) else [data]


def is_tun_vpn(vpns):
    """True if at least one active VPN is a TUN-style tunnel that routes all OS traffic."""
    for v in vpns:
        source = (v.get("Source") or "").lower()
        tunnel = (v.get("TunnelType") or "").lower()
        desc = (v.get("InterfaceDescription") or "").lower()
        name = (v.get("Name") or "").lower()
        blob = " ".join((source, tunnel, desc, name))
        if "virtual adapter" in source or tunnel or any(m in blob for m in TUN_MARKERS):
            return True
    return False


def get_route():
    raw = ps(
        "$r=Find-NetRoute -RemoteIPAddress '1.1.1.1' | "
        "Select-Object -First 1 InterfaceAlias,InterfaceIndex,IPAddress,NextHop; "
        "$r | ConvertTo-Json -Compress"
    )
    return json.loads(raw)


def get_dns(interface_alias):
    safe = interface_alias.replace("'", "''")
    raw = ps(
        f"Get-DnsClientServerAddress -AddressFamily IPv4 | "
        f"Where-Object {{$_.InterfaceAlias -eq '{safe}'}} | "
        "Select-Object -ExpandProperty ServerAddresses | ConvertTo-Json -Compress"
    )
    if not raw:
        return []
    val = json.loads(raw)
    return val if isinstance(val, list) else [val]


def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "ProxyLaunch/1.0"})
    with urllib.request.urlopen(req, timeout=12) as r:
        return json.loads(r.read(65536).decode("utf-8", errors="replace"))


def fetch_text(url):
    req = urllib.request.Request(url, headers={"User-Agent": "ProxyLaunch/1.0"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.read(256).decode("utf-8", errors="replace").strip()


def normalise_proxy(value):
    value = value.strip()
    if not value:
        return ""
    if "://" not in value:
        value = "http://" + value
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or not parsed.port:
        raise ValueError("آدرس پراکسی باید مانند http://127.0.0.1:7890 باشد.")
    return value.rstrip("/")


def fetch_text_via_proxy(url, proxy_url):
    handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    opener = urllib.request.build_opener(handler)
    req = urllib.request.Request(url, headers={"User-Agent": "ProxyLaunch/1.0"})
    with opener.open(req, timeout=5) as response:
        return response.read(256).decode("utf-8", errors="replace").strip()


def fetch_json_via_proxy(url, proxy_url):
    handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    opener = urllib.request.build_opener(handler)
    req = urllib.request.Request(url, headers={"User-Agent": "ProxyLaunch/1.0"})
    with opener.open(req, timeout=12) as response:
        return json.loads(response.read(65536).decode("utf-8", errors="replace"))


def find_http_proxy():
    for port in COMMON_HTTP_PROXY_PORTS:
        candidate = f"http://127.0.0.1:{port}"
        try:
            ip = fetch_text_via_proxy("https://api.ipify.org", candidate)
            if ip:
                return candidate, ip
        except Exception:
            continue
    return "", ""


def is_electron_app(exe_path):
    try:
        p = Path(exe_path).resolve().parent
    except Exception:
        return False
    probes = [
        "resources/app.asar",
        "resources/app",
        "resources/default_app.asar",
        "resources/electron.asar",
        "chrome_100_percent.pak",
        "resources.pak",
    ]
    return any((p / probe).exists() for probe in probes)


def is_vscode_family(exe_path):
    try:
        p = Path(exe_path).resolve().parent
    except Exception:
        return False
    return ((p / "resources" / "app" / "product.json").exists()
            or (p / "resources" / "app" / "package.json").exists())


def build_electron_args(proxy_url, locale, isolate_profile, user_data_dir, vscode_family):
    args = []
    if vscode_family:
        args.append(f"--locale={locale.split('-')[0]}")
    args += [f"--lang={locale}", f"--accept-lang={locale}"]
    if proxy_url:
        args += [
            f"--proxy-server={proxy_url}",
            "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE ::1",
        ]
    args += [
        "--disable-quic",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-domain-reliability",
    ]
    if isolate_profile and user_data_dir:
        args.append(f"--user-data-dir={user_data_dir}")
    return args


def build_env(tz_name, locale, proxy_url):
    env = os.environ.copy()
    if tz_name:
        env["TZ"] = tz_name
    lang = locale.replace("-", "_")
    env["LANG"] = f"{lang}.UTF-8"
    env["LC_ALL"] = f"{lang}.UTF-8"
    env["LC_TIME"] = f"{lang}.UTF-8"
    env["LANGUAGE"] = f"{lang}:{locale.split('-')[0]}"
    if proxy_url:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                  "http_proxy", "https_proxy", "all_proxy"):
            env[k] = proxy_url
        env["NO_PROXY"] = "localhost,127.0.0.1,::1"
        env["no_proxy"] = env["NO_PROXY"]
    return env


class ProxyLaunchApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.cfg = load_config()
        self.q = queue.Queue()
        self.target_timezone = None
        self.profile_var = tk.StringVar(value=self.cfg["active_profile"])
        self.loaded_profile = self.cfg["active_profile"]
        self.ui_font = load_vazirmatn()
        self.status_var = tk.StringVar(value="آماده برای انتخاب یا اجرای پروفایل")
        self.title(APP_NAME)
        self.geometry("820x720")
        self.minsize(740, 660)
        self.configure(bg="#101827")
        self.style()
        self.build()
        self.tick()
        self.after(150, self.poll)
        self.log("آماده. ProxyLaunch فقط متغیرهای محیطی و آرگومان‌های فرایند انتخاب‌شده را تغییر می‌دهد.")
        self.log("سیاست اجرا: هشدار VPN مانع اجرای برنامه نمی‌شود.")

    def style(self):
        s = ttk.Style(self)
        try:
            s.theme_use("clam")
        except Exception:
            pass
        s.configure("TFrame", background="#101827")
        s.configure("Card.TFrame", background="#1b2940")
        s.configure("TLabel", background="#101827", foreground="#e8eef8", font=(self.ui_font, 10))
        s.configure("Title.TLabel", font=(self.ui_font, 22, "bold"), foreground="#ffffff")
        s.configure("Sub.TLabel", foreground="#a9bad2", font=(self.ui_font, 10))
        s.configure("Value.TLabel", background="#1b2940", foreground="#ffffff",
                    font=(self.ui_font, 11, "bold"))
        s.configure("TButton", font=(self.ui_font, 10, "bold"), padding=8)
        s.configure("Accent.TButton", background="#1d8cf8", foreground="#ffffff",
                    font=(self.ui_font, 10, "bold"), padding=9)
        s.map("Accent.TButton", background=[("active", "#46a5ff")])
        s.configure("TEntry", padding=6)
        s.configure("Card.TCheckbutton", background="#1b2940", foreground="#e8eef8", font=(self.ui_font, 10))
        s.map("Card.TCheckbutton", background=[("active", "#1b2940")])

    def build(self):
        root = ttk.Frame(self, padding=18)
        root.pack(fill="both", expand=True)
        hero = ttk.Frame(root)
        hero.pack(fill="x")
        ttk.Label(hero, text="ProxyLaunch", style="Title.TLabel").pack(side="left", anchor="w")
        ttk.Button(hero, text="راهنما", command=self.show_help).pack(side="right")
        ttk.Label(root, text="اجرای ایزولهٔ برنامه‌ها با پراکسی محلی یا وی‌پی‌ان تونلی",
                  style="Sub.TLabel").pack(anchor="w", pady=(3, 7))
        status = ttk.Label(root, textvariable=self.status_var, style="Sub.TLabel",
                           foreground="#7dd3fc")
        status.pack(anchor="w", pady=(0, 14))

        row1 = ttk.Frame(root); row1.pack(fill="x")
        self.clock = self.card(row1, "زمان مقصد", "—", 0)
        self.vpn = self.card(row1, "VPN", "بررسی نشده", 1)
        self.ip = self.card(row1, "آی‌پی عمومی", "بررسی نشده", 2)

        row2 = ttk.Frame(root); row2.pack(fill="x", pady=(10, 0))
        self.city = self.card(row2, "موقعیت تقریبی IP", "بررسی نشده", 0)
        self.route = self.card(row2, "مسیر آزمایشی", "بررسی نشده", 1)
        self.ipv6 = self.card(row2, "IPv6", "بررسی نشده", 2)

        settings = ttk.Frame(root, style="Card.TFrame", padding=12)
        settings.pack(fill="x", pady=13)
        ttk.Label(settings, text="تنظیمات پروفایل", background="#1b2940",
                  foreground="white", font=("Segoe UI", 11, "bold")
                  ).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 8))

        ttk.Label(settings, text="پروفایل:", background="#1b2940").grid(row=1, column=0, sticky="w")
        self.profile_box = ttk.Combobox(settings, textvariable=self.profile_var, state="readonly")
        self.profile_box.grid(row=1, column=1, sticky="ew", padx=8)
        self.profile_box.bind("<<ComboboxSelected>>", self.change_profile)
        ttk.Button(settings, text="پروفایل جدید", command=self.new_profile).grid(row=1, column=2)

        ttk.Label(settings, text="برنامهٔ مقصد:", background="#1b2940"
                  ).grid(row=2, column=0, sticky="w", pady=(8, 0))
        self.exe_var = tk.StringVar()
        ttk.Entry(settings, textvariable=self.exe_var).grid(row=2, column=1, sticky="ew",
                                                            padx=8, pady=(8, 0))
        ttk.Button(settings, text="انتخاب فایل", command=self.browse).grid(row=2, column=2, pady=(8, 0))

        ttk.Label(settings, text="پراکسی HTTP (اختیاری):", background="#1b2940"
                  ).grid(row=3, column=0, sticky="w", pady=(8, 0))
        self.proxy_var = tk.StringVar()
        ttk.Entry(settings, textvariable=self.proxy_var).grid(row=3, column=1, sticky="ew",
                                                              padx=8, pady=(8, 0))
        ttk.Button(settings, text="تشخیص خودکار", command=self.detect_proxy
                   ).grid(row=3, column=2, pady=(8, 0))

        opts = ttk.Frame(settings, style="Card.TFrame")
        opts.grid(row=4, column=0, columnspan=3, sticky="ew", pady=(10, 0))
        self.isolate_var = tk.BooleanVar(value=False)
        self.spoof_tz_var = tk.BooleanVar(value=True)
        self.locale_var = tk.StringVar(value="en-GB")
        ttk.Checkbutton(opts, text="پروفایل جدا برای Electron",
                        variable=self.isolate_var, style="Card.TCheckbutton").pack(side="left")
        ttk.Checkbutton(opts, text="تنظیم TZ برای فرایند",
                        variable=self.spoof_tz_var, style="Card.TCheckbutton").pack(side="left", padx=(14, 0))
        ttk.Label(opts, text="  زبان برنامه:", background="#1b2940").pack(side="left")
        ttk.Entry(opts, textvariable=self.locale_var, width=8).pack(side="left", padx=6)

        ttk.Label(settings,
                  text="با وی‌پی‌ان تونلی، پراکسی HTTP لازم نیست. پروفایل جدا فقط برای Electron است؛ گزینهٔ زبان ممکن است در همهٔ برنامه‌ها اعمال نشود.",
                  background="#1b2940", foreground="#a9bad2"
                  ).grid(row=5, column=1, columnspan=2, sticky="w", padx=8, pady=(8, 0))

        settings.columnconfigure(1, weight=1)
        self.refresh_profile_list()
        self.load_profile()

        buttons = ttk.Frame(root); buttons.pack(fill="x")
        ttk.Button(buttons, text="بررسی اتصال و موقعیت آی‌پی", command=self.refresh).pack(side="left")
        ttk.Button(buttons, text="ذخیره تنظیمات", command=self.save).pack(side="left", padx=8)
        ttk.Button(buttons, text="اجرای برنامه با تنظیمات بالا", command=self.launch,
                   style="Accent.TButton").pack(side="right")

        ttk.Label(root, text="گزارش جزئیات", style="Sub.TLabel").pack(anchor="w", pady=(12, 5))
        self.logbox = tk.Text(root, height=12, bg="#0b1220", fg="#dce7f7", insertbackground="white",
                              relief="flat", wrap="word", font=(self.ui_font, 9), padx=10, pady=8)
        self.logbox.pack(fill="both", expand=True)
        self.logbox.configure(state="disabled")

    def card(self, parent, title, value, col):
        f = ttk.Frame(parent, style="Card.TFrame", padding=11)
        f.grid(row=0, column=col, sticky="nsew", padx=(0 if col == 0 else 7, 0))
        ttk.Label(f, text=title, background="#1b2940", foreground="#a9bad2").pack(anchor="w")
        v = ttk.Label(f, text=value, style="Value.TLabel", wraplength=200)
        v.pack(anchor="w", pady=(7, 0))
        parent.columnconfigure(col, weight=1)
        return v

    def log(self, msg):
        self.status_var.set(msg)
        self.logbox.configure(state="normal")
        self.logbox.insert("end", f"[{time.strftime('%H:%M:%S')}] {msg}\n")
        self.logbox.see("end")
        self.logbox.configure(state="disabled")

    def show_help(self):
        guide = tk.Toplevel(self)
        guide.title("راهنمای سریع ProxyLaunch")
        guide.configure(bg="#101827")
        guide.resizable(False, False)
        guide.transient(self)
        guide.grab_set()
        frame = ttk.Frame(guide, padding=20)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="راهنمای سریع", style="Title.TLabel").pack(anchor="e")
        text = (
            "۱. یک «پروفایل جدید» بسازید و فایل اجرایی برنامه را انتخاب کنید.\n\n"
            "۲. اگر از Clash یا v2rayN استفاده می‌کنید، نشانی پراکسی محلی را وارد کنید "
            "یا «تشخیص خودکار» را بزنید. برای وی‌پی‌ان تونلی، پراکسی لازم نیست.\n\n"
            "۳. «بررسی اتصال» را اجرا کنید تا آی‌پی خروجی، کشور و منطقه‌زمانی بررسی شود.\n\n"
            "۴. برای برنامه‌های Electron، «پروفایل جدا» را فعال کنید تا داده‌های آن برنامه جدا بمانند.\n\n"
            "۵. «اجرای برنامه» را بزنید. تنظیمات فقط برای همان فرایند اعمال می‌شوند؛ "
            "تنظیمات سراسری ویندوز تغییر نمی‌کند."
        )
        ttk.Label(frame, text=text, justify="right", anchor="e", wraplength=550,
                  style="Sub.TLabel").pack(anchor="e", pady=(12, 16))
        ttk.Button(frame, text="متوجه شدم", command=guide.destroy, style="Accent.TButton").pack(anchor="e")

    def tick(self):
        try:
            zone = ZoneInfo(self.target_timezone) if self.target_timezone else datetime.now().astimezone().tzinfo
            now = datetime.now(zone)
            self.clock.configure(text=now.strftime("%d %b %Y  %H:%M:%S %Z"))
        except ZoneInfoNotFoundError:
            self.clock.configure(text="Timezone database missing")
        self.after(1000, self.tick)

    def browse(self):
        p = filedialog.askopenfilename(title="انتخاب برنامهٔ ویندوز",
                                       filetypes=[("Applications", "*.exe"), ("All files", "*.*")])
        if p:
            self.exe_var.set(p)

    def save(self):
        profile = self.profile_var.get()
        self.cfg["profiles"][profile] = {
            "target_exe": self.exe_var.get().strip(),
            "proxy_url": self.proxy_var.get().strip(),
            "isolate_profile": bool(self.isolate_var.get()),
            "spoof_timezone": bool(self.spoof_tz_var.get()),
            "locale": (self.locale_var.get().strip() or "en-GB"),
        }
        self.cfg["active_profile"] = profile
        save_config(self.cfg)
        self.log("تنظیمات ذخیره شد.")

    def refresh_profile_list(self):
        self.profile_box["values"] = list(self.cfg["profiles"].keys())

    def load_profile(self):
        profile = _normalise_profile(self.cfg["profiles"].get(self.profile_var.get(), {}))
        self.exe_var.set(profile["target_exe"])
        self.proxy_var.set(profile["proxy_url"])
        self.isolate_var.set(profile["isolate_profile"])
        self.spoof_tz_var.set(profile["spoof_timezone"])
        self.locale_var.set(profile["locale"])
        self.loaded_profile = self.profile_var.get()

    def change_profile(self, _event=None):
        self.cfg["profiles"][self.loaded_profile] = {
            "target_exe": self.exe_var.get().strip(),
            "proxy_url": self.proxy_var.get().strip(),
            "isolate_profile": bool(self.isolate_var.get()),
            "spoof_timezone": bool(self.spoof_tz_var.get()),
            "locale": (self.locale_var.get().strip() or "en-GB"),
        }
        self.cfg["active_profile"] = self.profile_var.get()
        self.load_profile()
        save_config(self.cfg)
        self.log(f"پروفایل فعال: {self.profile_var.get()}")

    def new_profile(self):
        name = simpledialog.askstring("پروفایل جدید", "نام پروفایل را وارد کنید:", parent=self)
        if not name:
            return
        name = name.strip()
        if not name:
            return
        if name in self.cfg["profiles"]:
            messagebox.showerror("پروفایل تکراری", "پروفایلی با این نام وجود دارد.")
            return
        self.cfg["profiles"][name] = default_profile()
        self.profile_var.set(name)
        self.refresh_profile_list()
        self.load_profile()
        self.save()
        self.log(f"پروفایل جدید ساخته شد: {name}")

    def detect_proxy(self):
        self.log("در حال جست‌وجوی پراکسی HTTP محلی...")

        def worker():
            proxy, ip = find_http_proxy()
            self.q.put(("proxy", proxy, ip))
        threading.Thread(target=worker, daemon=True).start()

    def refresh(self):
        self.save()
        self.log("در حال بررسی VPN، مسیر، DNS، IP و موقعیت تقریبی...")
        threading.Thread(target=self.worker, args=(self.proxy_var.get(),), daemon=True).start()

    def worker(self, proxy_value):
        try:
            vpns = get_active_vpns()
            route = get_route()
            dns = get_dns(vpns[0]["InterfaceAlias"]) if vpns else []
            direct_ip = fetch_text(self.cfg["ip_url"])
            direct_geo = fetch_json(self.cfg["geo_url"])
            proxy = normalise_proxy(proxy_value)
            if proxy:
                ip = fetch_text_via_proxy(self.cfg["ip_url"], proxy)
                geo = fetch_json_via_proxy(self.cfg["geo_url"], proxy)
            else:
                ip, geo = direct_ip, direct_geo
            try:
                ipv6 = fetch_text("https://api6.ipify.org")
            except Exception:
                ipv6 = "در دسترس نیست یا پاسخ نداد"
            self.q.put(("ok", vpns, route, dns, ip, geo, ipv6, direct_ip, bool(proxy)))
        except Exception as e:
            self.q.put(("err", str(e)))

    def poll(self):
        try:
            while True:
                item = self.q.get_nowait()
                if item[0] == "proxy":
                    _, proxy, ip = item
                    if proxy:
                        self.proxy_var.set(proxy)
                        self.save()
                        self.log(f"پراکسی تأیید شد: {proxy} | IP خروجی پراکسی: {ip}")
                    else:
                        self.log("پراکسی HTTP در پورت‌های رایج یافت نشد. اگر VPN تو از نوع TUN است، نیازی به پراکسی HTTP نیست.")
                    continue
                if item[0] == "err":
                    self.log("خطا در بررسی: " + item[1])
                    self.log("ممکن است API موقعیت‌یابی یا دسترسی PowerShell پاسخ نداده باشد.")
                    continue
                _, vpns, route, dns, ip, geo, ipv6, direct_ip, using_proxy = item
                tun = is_tun_vpn(vpns)
                vpn_names = ", ".join(vpn.get("Name", "Unknown") for vpn in vpns)
                vpn_indexes = {vpn.get("InterfaceIndex") for vpn in vpns
                               if vpn.get("InterfaceIndex") is not None}
                city = geo.get("city") or "نامشخص"
                region = geo.get("region") or ""
                country = geo.get("country_name") or geo.get("country") or "نامشخص"
                timezone = geo.get("timezone") or "نامشخص"
                if timezone != "نامشخص":
                    try:
                        ZoneInfo(timezone)
                        self.target_timezone = timezone
                    except ZoneInfoNotFoundError:
                        self.target_timezone = None
                vpn_status = "VPN فعال یافت نشد"
                if vpns:
                    vpn_status = f"Connected · {vpn_names}"
                    if tun:
                        vpn_status += " · TUN"
                self.vpn.configure(text=vpn_status)
                self.ip.configure(text=ip)
                self.city.configure(text=f"{city}, {region} · {country}")
                self.route.configure(text=route.get("InterfaceAlias", "Unknown"))
                self.ipv6.configure(text=ipv6)
                if vpns:
                    for vpn in vpns:
                        detail = " · ".join(filter(None, [vpn.get("TunnelType"), vpn.get("Source")]))
                        self.log(f"VPN: {vpn.get('Name')}" + (f" | {detail}" if detail else ""))
                        if vpn.get("ServerAddress"):
                            self.log(f"VPN server: {vpn.get('ServerAddress')}")
                else:
                    self.log("VPN فعال شناسایی نشد.")
                self.log(f"Route to 1.1.1.1: {route.get('InterfaceAlias')} | source {route.get('IPAddress')}")
                self.log("VPN DNS: " + (", ".join(dns) if dns else "یافت نشد"))
                self.log(f"Public IP: {ip}")
                if using_proxy:
                    self.log(f"Direct public IP: {direct_ip} | Proxy exit IP: {ip}")
                self.log(f"مقصد IP (تقریبی): {city}, {region}, {country} | timezone: {timezone}")
                self.log(f"IPv6 check: {ipv6}")
                if not vpns:
                    self.log("هشدار: VPN متصل گزارش نشده است.")
                elif vpn_indexes and route.get("InterfaceIndex") not in vpn_indexes:
                    self.log("هشدار: مسیر آزمایشی از رابط VPN فعال عبور نمی‌کند.")
                elif tun:
                    self.log("TUN VPN فعال است؛ ترافیک کل سیستم از تونل VPN عبور می‌کند، پس پراکسی HTTP لازم نیست.")
                self.log("توجه: IP geolocation تقریبی است؛ IPv6 check و DNS list آزمون جامع leak نیستند.")
        except queue.Empty:
            pass
        self.after(150, self.poll)

    def launch(self):
        self.save()
        self.launch_program(self.exe_var.get().strip(), "برنامهٔ انتخاب‌شده")

    def launch_program(self, exe, app_name):
        if not exe or not Path(exe).is_file():
            messagebox.showerror("مسیر برنامه", f"مسیر معتبر {app_name}.exe را انتخاب کن.")
            return
        try:
            profile = _normalise_profile(self.cfg["profiles"].get(self.profile_var.get(), {}))
            isolate = profile["isolate_profile"]
            spoof_tz = profile["spoof_timezone"]
            locale = profile["locale"]

            vpns = get_active_vpns()
            route = get_route()
            tun = is_tun_vpn(vpns)
            vpn_indexes = {v.get("InterfaceIndex") for v in vpns
                           if v.get("InterfaceIndex") is not None}
            route_through_vpn = bool(vpn_indexes) and route.get("InterfaceIndex") in vpn_indexes
            vpn_covers_traffic = tun and route_through_vpn

            proxy = normalise_proxy(profile.get("proxy_url", ""))

            warnings = []
            if not vpns:
                warnings.append("VPN فعال شناسایی نشد.")
            elif vpn_indexes and not route_through_vpn:
                warnings.append("مسیر آزمایشی از رابط VPN فعال عبور نمی‌کند.")
            if warnings:
                wt = " | ".join(warnings)
                self.log("هشدار شبکه: " + wt)
                messagebox.showwarning(
                    "هشدار وضعیت شبکه",
                    wt + f"\n\nطبق تنظیم انتخابی تو، {app_name} با وجود هشدار اجرا می‌شود."
                )

            if proxy:
                try:
                    proxy_ip = fetch_text_via_proxy(self.cfg["ip_url"], proxy)
                    self.log(f"پراکسی HTTP تأیید شد: {proxy} | خروجی: {proxy_ip}")
                except Exception as exc:
                    messagebox.showerror("پراکسی در دسترس نیست", f"پراکسی واردشده پاسخ نداد:\n{exc}")
                    return
            elif vpn_covers_traffic:
                self.log("TUN VPN فعال و مسیر از آن عبور می‌کند؛ پراکسی HTTP لازم نیست.")
            else:
                self.log("هشدار: نه TUN VPN فعال است و نه پراکسی HTTP ست شده؛ ترافیک اپ ممکن است از IP واقعی سیستم برود.")

            electron = is_electron_app(exe)
            vscode_family = is_vscode_family(exe) if electron else False
            if electron:
                self.log(f"Electron app detected{' (VS Code family)' if vscode_family else ''}.")

            tz_name = None
            try:
                geo = fetch_json_via_proxy(self.cfg["geo_url"], proxy) if proxy else fetch_json(self.cfg["geo_url"])
                tz_name = geo.get("timezone")
                if tz_name:
                    ZoneInfo(tz_name)
            except Exception as exc:
                self.log(f"تشخیص منطقه‌زمانی ناموفق: {exc}")

            env = build_env(tz_name if spoof_tz else None, locale, proxy)

            args = []
            user_data_dir = ""
            if isolate:
                profile_name = self.profile_var.get()
                safe = "".join(c for c in profile_name if c.isalnum() or c in "-_") or "App"
                base = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "ProxyLaunch" / "profiles"
                user_data_dir = str(base / safe)
            if electron:
                if isolate:
                    Path(user_data_dir).mkdir(parents=True, exist_ok=True)
                args = build_electron_args(proxy, locale, isolate, user_data_dir, vscode_family)
                self.log("Electron args: " + " ".join(args))
            elif isolate:
                self.log("پروفایل جدا فقط برای Electron پشتیبانی می‌شود؛ برنامه بدون user-data-dir اجرا خواهد شد.")

            command = [exe] + args

            subprocess.Popen(command, cwd=str(Path(exe).parent), env=env)
            if spoof_tz and tz_name:
                self.log(f"TZ env روی {tz_name} تنظیم شد. این مقدار روی Node/main process اثر دارد.")
                if electron:
                    self.log("هشدار: Chromium/Electron renderer روی ویندوز Timezone را از OS می‌خواند، نه از TZ env.")
            self.log(f"درخواست اجرای {app_name} ارسال شد. ساعت ویندوز تغییر نمی‌کند.")
        except Exception as e:
            messagebox.showerror("خطا", str(e))


if __name__ == "__main__":
    ProxyLaunchApp().mainloop()
