import os
import json
import time
import queue
import threading
import subprocess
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

def load_config():
    defaults = {
        "geo_url": "https://ipapi.co/json/",
        "ip_url": "https://api.ipify.org",
        "active_profile": "Default",
        "profiles": {"Default": {"target_exe": "", "proxy_url": ""}},
    }
    stored = {}
    try:
        stored = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        defaults.update(stored)
    except Exception:
        pass
    # Migrate the original single-profile configuration without losing it.
    if "profiles" not in stored or not isinstance(defaults.get("profiles"), dict):
        defaults["profiles"] = {"Default": {
            "target_exe": defaults.get("target_exe", ""),
            "proxy_url": defaults.get("proxy_url", ""),
        }}
    if not defaults["profiles"]:
        defaults["profiles"] = {"Default": {"target_exe": "", "proxy_url": ""}}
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
    """Return active VPN interfaces without depending on a saved profile name.

    Get-VpnConnection only sees profiles created by the Windows VPN client.  A
    number of providers instead create a RAS phone-book entry or a virtual
    adapter (for example WireGuard, OpenVPN, TAP or IKEv2), so both sources are
    inspected.  Individual PowerShell provider failures are intentionally
    ignored here: an unavailable VPN provider must not prevent the remaining
    network checks from running.
    """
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
    """Return a usable HTTP proxy URL, or an empty string.

    This launcher intentionally supports HTTP proxies only.  SOCKS needs an
    extra dependency and is therefore left to the VPN client or an explicit
    HTTP/mixed listener.
    """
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
    """Fetch a JSON endpoint through an explicitly configured HTTP proxy."""
    handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
    opener = urllib.request.build_opener(handler)
    req = urllib.request.Request(url, headers={"User-Agent": "ProxyLaunch/1.0"})
    with opener.open(req, timeout=12) as response:
        return json.loads(response.read(65536).decode("utf-8", errors="replace"))

def find_http_proxy():
    """Probe common loopback HTTP/mixed proxy listeners with real traffic."""
    for port in COMMON_HTTP_PROXY_PORTS:
        candidate = f"http://127.0.0.1:{port}"
        try:
            ip = fetch_text_via_proxy("https://api.ipify.org", candidate)
            if ip:
                return candidate, ip
        except Exception:
            continue
    return "", ""

class ProxyLaunchApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.cfg = load_config()
        self.q = queue.Queue()
        self.target_timezone = None
        self.profile_var = tk.StringVar(value=self.cfg["active_profile"])
        self.loaded_profile = self.cfg["active_profile"]
        self.title(APP_NAME)
        self.geometry("760x650")
        self.minsize(690, 590)
        self.configure(bg="#101827")
        self.style()
        self.build()
        self.tick()
        self.after(150, self.poll)
        self.log("آماده. ProxyLaunch فقط متغیرهای محیطی فرایند انتخاب‌شده را تغییر می‌دهد.")
        self.log("سیاست اجرا: هشدار VPN مانع اجرای برنامه نمی‌شود.")

    def style(self):
        s = ttk.Style(self)
        try: s.theme_use("clam")
        except Exception: pass
        s.configure("TFrame", background="#101827")
        s.configure("Card.TFrame", background="#1b2940")
        s.configure("TLabel", background="#101827", foreground="#e8eef8", font=("Segoe UI", 10))
        s.configure("Title.TLabel", font=("Segoe UI", 19, "bold"), foreground="#ffffff")
        s.configure("Sub.TLabel", foreground="#a9bad2")
        s.configure("Value.TLabel", background="#1b2940", foreground="#ffffff", font=("Segoe UI", 11, "bold"))
        s.configure("TButton", font=("Segoe UI", 10, "bold"), padding=8)
        s.configure("TEntry", padding=6)

    def build(self):
        root = ttk.Frame(self, padding=18); root.pack(fill="both", expand=True)
        ttk.Label(root, text="ProxyLaunch", style="Title.TLabel").pack(anchor="w")
        ttk.Label(root, text="Launch any Windows app through a local HTTP proxy",
                  style="Sub.TLabel").pack(anchor="w", pady=(3,14))
        row1 = ttk.Frame(root); row1.pack(fill="x")
        self.clock = self.card(row1, "زمان مقصد", "—", 0)
        self.vpn = self.card(row1, "VPN", "بررسی نشده", 1)
        self.ip = self.card(row1, "Public IP", "بررسی نشده", 2)
        row2 = ttk.Frame(root); row2.pack(fill="x", pady=(10,0))
        self.city = self.card(row2, "موقعیت تقریبی IP", "بررسی نشده", 0)
        self.route = self.card(row2, "مسیر آزمایشی", "بررسی نشده", 1)
        self.ipv6 = self.card(row2, "IPv6", "بررسی نشده", 2)

        settings = ttk.Frame(root, style="Card.TFrame", padding=12)
        settings.pack(fill="x", pady=13)
        ttk.Label(settings, text="تنظیمات پروفایل", background="#1b2940", foreground="white",
                  font=("Segoe UI", 11, "bold")).grid(row=0,column=0,columnspan=3,sticky="w",pady=(0,8))
        ttk.Label(settings, text="پروفایل:", background="#1b2940").grid(row=1,column=0,sticky="w")
        self.profile_box = ttk.Combobox(settings, textvariable=self.profile_var, state="readonly")
        self.profile_box.grid(row=1,column=1,sticky="ew",padx=8)
        self.profile_box.bind("<<ComboboxSelected>>", self.change_profile)
        ttk.Button(settings,text="پروفایل جدید",command=self.new_profile).grid(row=1,column=2)
        ttk.Label(settings,text="برنامهٔ مقصد:",background="#1b2940").grid(row=2,column=0,sticky="w",pady=(8,0))
        self.exe_var = tk.StringVar()
        ttk.Entry(settings,textvariable=self.exe_var).grid(row=2,column=1,sticky="ew",padx=8,pady=(8,0))
        ttk.Button(settings,text="انتخاب فایل",command=self.browse).grid(row=2,column=2,pady=(8,0))
        ttk.Label(settings,text="HTTP proxy:",background="#1b2940").grid(row=3,column=0,sticky="w",pady=(8,0))
        self.proxy_var = tk.StringVar()
        ttk.Entry(settings,textvariable=self.proxy_var).grid(row=3,column=1,sticky="ew",padx=8,pady=(8,0))
        ttk.Button(settings,text="تشخیص خودکار",command=self.detect_proxy).grid(row=3,column=2,pady=(8,0))
        ttk.Label(settings,text="فقط برای برنامهٔ اجراشده اعمال می‌شود؛ نمونه: http://127.0.0.1:7890",
                  background="#1b2940",foreground="#a9bad2").grid(row=4,column=1,sticky="w",padx=8,pady=(3,0))
        settings.columnconfigure(1,weight=1)
        self.refresh_profile_list()
        self.load_profile()

        buttons=ttk.Frame(root); buttons.pack(fill="x")
        ttk.Button(buttons,text="بررسی اتصال و موقعیت IP",command=self.refresh).pack(side="left")
        ttk.Button(buttons,text="ذخیره تنظیمات",command=self.save).pack(side="left",padx=8)
        ttk.Button(buttons,text="اجرای برنامه با پراکسی",command=self.launch).pack(side="right")

        ttk.Label(root,text="گزارش جزئیات",style="Sub.TLabel").pack(anchor="w",pady=(12,5))
        self.logbox=tk.Text(root,height=12,bg="#0b1220",fg="#dce7f7",insertbackground="white",
                            relief="flat",wrap="word",font=("Consolas",9),padx=10,pady=8)
        self.logbox.pack(fill="both",expand=True); self.logbox.configure(state="disabled")

    def card(self,parent,title,value,col):
        f=ttk.Frame(parent,style="Card.TFrame",padding=11)
        f.grid(row=0,column=col,sticky="nsew",padx=(0 if col==0 else 7,0))
        ttk.Label(f,text=title,background="#1b2940",foreground="#a9bad2").pack(anchor="w")
        v=ttk.Label(f,text=value,style="Value.TLabel",wraplength=190)
        v.pack(anchor="w",pady=(7,0))
        parent.columnconfigure(col,weight=1)
        return v

    def log(self,msg):
        self.logbox.configure(state="normal")
        self.logbox.insert("end",f"[{time.strftime('%H:%M:%S')}] {msg}\n")
        self.logbox.see("end"); self.logbox.configure(state="disabled")

    def tick(self):
        try:
            zone = ZoneInfo(self.target_timezone) if self.target_timezone else datetime.now().astimezone().tzinfo
            now=datetime.now(zone)
            self.clock.configure(text=now.strftime("%d %b %Y  %H:%M:%S %Z"))
        except ZoneInfoNotFoundError:
            self.clock.configure(text="Timezone database missing")
        self.after(1000,self.tick)

    def browse(self):
        p=filedialog.askopenfilename(title="انتخاب برنامهٔ ویندوز",
            filetypes=[("Applications","*.exe"),("All files","*.*")])
        if p: self.exe_var.set(p)

    def save(self):
        profile = self.profile_var.get()
        self.cfg["profiles"][profile] = {
            "target_exe": self.exe_var.get().strip(),
            "proxy_url": self.proxy_var.get().strip(),
        }
        self.cfg["active_profile"] = profile
        save_config(self.cfg); self.log("تنظیمات ذخیره شد.")

    def refresh_profile_list(self):
        self.profile_box["values"] = list(self.cfg["profiles"].keys())

    def load_profile(self):
        profile = self.cfg["profiles"].get(self.profile_var.get(), {})
        self.exe_var.set(profile.get("target_exe", ""))
        self.proxy_var.set(profile.get("proxy_url", ""))
        self.loaded_profile = self.profile_var.get()

    def change_profile(self, _event=None):
        self.cfg["profiles"][self.loaded_profile] = {
            "target_exe": self.exe_var.get().strip(),
            "proxy_url": self.proxy_var.get().strip(),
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
        self.cfg["profiles"][name] = {"target_exe": "", "proxy_url": ""}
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
            vpns=get_active_vpns()
            route=get_route()
            dns=get_dns(vpns[0]["InterfaceAlias"]) if vpns else []
            direct_ip=fetch_text(self.cfg["ip_url"])
            direct_geo=fetch_json(self.cfg["geo_url"])
            proxy = normalise_proxy(proxy_value)
            if proxy:
                ip=fetch_text_via_proxy(self.cfg["ip_url"], proxy)
                geo=fetch_json_via_proxy(self.cfg["geo_url"], proxy)
            else:
                ip, geo = direct_ip, direct_geo
            try: ipv6=fetch_text("https://api6.ipify.org")
            except Exception: ipv6="در دسترس نیست یا پاسخ نداد"
            self.q.put(("ok",vpns,route,dns,ip,geo,ipv6,direct_ip,bool(proxy)))
        except Exception as e:
            self.q.put(("err",str(e)))

    def poll(self):
        try:
            while True:
                item=self.q.get_nowait()
                if item[0] == "proxy":
                    _, proxy, ip = item
                    if proxy:
                        self.proxy_var.set(proxy)
                        self.save()
                        self.log(f"پراکسی تأیید شد: {proxy} | IP خروجی پراکسی: {ip}")
                    else:
                        self.log("پراکسی HTTP در پورت‌های رایج یافت نشد. آدرس HTTP/mixed کلاینت VPN را دستی وارد کن.")
                    continue
                if item[0]=="err":
                    self.log("خطا در بررسی: "+item[1])
                    self.log("ممکن است API موقعیت‌یابی یا دسترسی PowerShell پاسخ نداده باشد.")
                    continue
                _,vpns,route,dns,ip,geo,ipv6,direct_ip,using_proxy=item
                vpn_names = ", ".join(vpn.get("Name", "Unknown") for vpn in vpns)
                vpn_indexes = {vpn.get("InterfaceIndex") for vpn in vpns if vpn.get("InterfaceIndex") is not None}
                city=geo.get("city") or "نامشخص"
                region=geo.get("region") or ""
                country=geo.get("country_name") or geo.get("country") or "نامشخص"
                timezone=geo.get("timezone") or "نامشخص"
                if timezone != "نامشخص":
                    try:
                        ZoneInfo(timezone)
                        self.target_timezone = timezone
                    except ZoneInfoNotFoundError:
                        self.target_timezone = None
                self.vpn.configure(text=(f"Connected · {vpn_names}" if vpns else "VPN فعال یافت نشد"))
                self.ip.configure(text=ip)
                self.city.configure(text=f"{city}, {region} · {country}")
                self.route.configure(text=route.get("InterfaceAlias","Unknown"))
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
                self.log("VPN DNS: "+(", ".join(dns) if dns else "یافت نشد"))
                self.log(f"Public IP: {ip}")
                if using_proxy:
                    self.log(f"Direct public IP: {direct_ip} | Proxy exit IP: {ip}")
                self.log(f"مقصد IP (تقریبی): {city}, {region}, {country} | timezone: {timezone}")
                self.log(f"IPv6 check: {ipv6}")
                if not vpns: self.log("هشدار: VPN متصل گزارش نشده است.")
                elif vpn_indexes and route.get("InterfaceIndex") not in vpn_indexes:
                    self.log("هشدار: مسیر آزمایشی از رابط VPN فعال عبور نمی‌کند.")
                self.log("توجه: IP geolocation تقریبی است؛ IPv6 check و DNS list آزمون جامع leak نیستند.")
        except queue.Empty: pass
        self.after(150,self.poll)

    def launch(self):
        self.save()
        self.launch_program(self.exe_var.get().strip(), "برنامهٔ انتخاب‌شده")

    def launch_program(self, exe, app_name):
        if not exe or not Path(exe).is_file():
            messagebox.showerror("مسیر برنامه",f"مسیر معتبر {app_name}.exe را انتخاب کن."); return
        try:
            vpns=get_active_vpns()
            route=get_route()
            # Warning-only policy: never block the selected application.
            warnings = []
            vpn_indexes = {vpn.get("InterfaceIndex") for vpn in vpns if vpn.get("InterfaceIndex") is not None}
            if not vpns:
                warnings.append("VPN فعال شناسایی نشد.")
            elif vpn_indexes and route.get("InterfaceIndex") not in vpn_indexes:
                warnings.append("مسیر آزمایشی از رابط VPN فعال عبور نمی‌کند.")
            if warnings:
                warning_text = "\\n".join(warnings)
                self.log("هشدار شبکه: " + " | ".join(warnings))
                messagebox.showwarning(
                    "هشدار وضعیت شبکه",
                    warning_text + f"\\n\\nطبق تنظیم انتخابی تو، {app_name} با وجود هشدار اجرا می‌شود."
                )
            env=os.environ.copy()
            proxy = normalise_proxy(self.proxy_var.get())
            command = [exe]
            if proxy:
                try:
                    proxy_ip = fetch_text_via_proxy("https://api.ipify.org", proxy)
                except Exception as exc:
                    messagebox.showerror("پراکسی در دسترس نیست", f"پراکسی واردشده پاسخ نداد:\n{exc}")
                    return
                env["HTTP_PROXY"] = proxy
                env["HTTPS_PROXY"] = proxy
                env["ALL_PROXY"] = proxy
                env["http_proxy"] = proxy
                env["https_proxy"] = proxy
                env["all_proxy"] = proxy
                env["NO_PROXY"] = "localhost,127.0.0.1,::1"
                env["no_proxy"] = env["NO_PROXY"]
                self.log(f"{app_name} با پراکسی تأییدشده اجرا می‌شود: {proxy} | خروجی: {proxy_ip}")
            else:
                self.log(f"هشدار: {app_name} بدون پراکسی صریح اجرا می‌شود؛ فقط تنظیمات معمول شبکهٔ ویندوز را خواهد دید.")
            try:
                geo = fetch_json_via_proxy(self.cfg["geo_url"], proxy) if proxy else fetch_json(self.cfg["geo_url"])
                timezone = geo.get("timezone")
                if timezone:
                    ZoneInfo(timezone)
                    self.target_timezone = timezone
                    env["TZ"] = timezone
                    city = geo.get("city") or "نامشخص"
                    country = geo.get("country_name") or geo.get("country") or "نامشخص"
                    self.log(f"منطقه‌زمانی فرایند از IP خروجی تنظیم شد: {timezone} ({city}, {country})")
            except Exception as exc:
                self.log(f"تشخیص منطقه‌زمانی خروجی ناموفق بود؛ تنظیم ساعت فرایند اعمال نشد: {exc}")
            subprocess.Popen(command,cwd=str(Path(exe).parent),env=env)
            self.log(f"درخواست اجرای {app_name} ارسال شد. ساعت ویندوز تغییر نمی‌کند؛ TZ فقط به فرایند جدید داده می‌شود.")
        except Exception as e:
            messagebox.showerror("خطا",str(e))

if __name__=="__main__":
    ProxyLaunchApp().mainloop()
