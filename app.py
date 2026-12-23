"""JOVQO 电脑管家 v1.0.4 — 本地检测服务（零遥测，数据不出本机）。
Windows: PowerShell CIM 读取硬件/驱动/启动项；Linux/macOS: /proc 与系统文件尽力读取，
读不到明示 unavailable，绝不编造。删除/重置类操作必须 confirm=true 且只碰白名单。"""
from __future__ import annotations
import json, os, platform, shutil, socket, subprocess, sys, tempfile, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

VERSION = "1.0.4"
ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"; DATA.mkdir(exist_ok=True)
IS_WIN = os.name == "nt"
UNAVAIL = "无法读取"

def run(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           encoding="utf-8", errors="replace")
        return r.stdout.strip()
    except Exception:
        return ""

def ps_json(script, timeout=25):
    if not IS_WIN: return None
    out = run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], timeout)
    try: return json.loads(out) if out else None
    except Exception: return None

def mem_info():
    if IS_WIN:
        d = ps_json("$o=Get-CimInstance Win32_OperatingSystem;@{total=[int64]$o.TotalVisibleMemorySize*1024;free=[int64]$o.FreePhysicalMemory*1024}|ConvertTo-Json")
        if d: return {"total": d["total"], "used": d["total"] - d["free"]}
    try:
        kv = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            k, v = line.split(":", 1); kv[k] = int(v.split()[0]) * 1024
        return {"total": kv["MemTotal"], "used": kv["MemTotal"] - kv.get("MemAvailable", kv["MemFree"])}
    except Exception:
        return {"total": 0, "used": 0}

def cpu_name():
    if IS_WIN:
        d = ps_json("(Get-CimInstance Win32_Processor|Select-Object -First 1).Name|ConvertTo-Json")
        if d: return str(d)
    try:
        for line in Path("/proc/cpuinfo").read_text(errors="replace").splitlines():
            if line.startswith("model name"): return line.split(":", 1)[1].strip()
    except Exception: pass
    return platform.processor() or UNAVAIL

def cpu_load():
    try: return round(min(100.0, os.getloadavg()[0] / max(1, os.cpu_count() or 1) * 100), 1)
    except Exception: return None

def disks():
    out = []
    roots = [f"{c}:\\" for c in "CDEFGH"] if IS_WIN else ["/", str(Path.home())]
    seen = set()
    for r in roots:
        try:
            u = shutil.disk_usage(r)
            key = (u.total, u.used)
            if key in seen: continue
            seen.add(key)
            out.append({"mount": r, "total": u.total, "used": u.used, "free": u.free,
                        "percent": round(u.used / u.total * 100, 1) if u.total else 0})
        except Exception: continue
    return out

def hardware():
    h = {"os": f"{platform.system()} {platform.release()}", "os_version": platform.version(),
         "hostname": socket.gethostname(), "arch": platform.machine(),
         "cpu": cpu_name(), "cpu_cores": os.cpu_count(), "cpu_load": cpu_load(),
         "memory": mem_info(), "disks": disks(),
         "board": UNAVAIL, "gpu": UNAVAIL, "display": UNAVAIL, "battery": UNAVAIL,
         "network_adapter": UNAVAIL, "temperature": UNAVAIL, "uptime_sec": None}
    try: h["uptime_sec"] = int(float(Path("/proc/uptime").read_text().split()[0]))
    except Exception: pass
    if IS_WIN:
        d = ps_json("""@{board=(Get-CimInstance Win32_BaseBoard|Select-Object -First 1).Product;
        gpu=(Get-CimInstance Win32_VideoController|Select-Object -First 1).Name;
        bat=(Get-CimInstance Win32_Battery|Select-Object -First 1).EstimatedChargeRemaining;
        boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')}|ConvertTo-Json""")
        if d:
            h["board"] = d.get("board") or UNAVAIL; h["gpu"] = d.get("gpu") or UNAVAIL
            h["battery"] = (f"{d['bat']}%" if d.get("bat") is not None else UNAVAIL)
    else:
        for p, key in [("/sys/devices/virtual/dmi/id/board_name", "board"),
                       ("/sys/class/power_supply/BAT0/capacity", "battery")]:
            try:
                v = Path(p).read_text().strip()
                h[key] = v + "%" if key == "battery" else v
            except Exception: pass
        # 温度：读 thermal_zone，读不到明示
        try:
            temps = [int(Path(f"/sys/class/thermal/thermal_zone{i}/temp").read_text()) / 1000
                     for i in range(8) if Path(f"/sys/class/thermal/thermal_zone{i}/temp").exists()]
            if temps: h["temperature"] = f"{max(temps):.0f}°C"
        except Exception: pass
    return h

JUNK_DIRS = []
def junk_dirs():
    dirs = [Path(tempfile.gettempdir())]
    if IS_WIN:
        for env in ("TEMP", "TMP"):
            if os.environ.get(env): dirs.append(Path(os.environ[env]))
        local = os.environ.get("LOCALAPPDATA", "")
        if local: dirs += [Path(local) / "Temp", Path(local) / "Microsoft/Windows/INetCache"]
    seen, out = set(), []
    for d in dirs:
        s = str(d)
        if s not in seen and d.exists(): seen.add(s); out.append(d)
    return out

def dir_size(p: Path, limit_files=20000):
    total = count = 0
    try:
        for root, _, files in os.walk(p):
            for f in files:
                count += 1
                if count > limit_files: return total, count, True
                try: total += (Path(root) / f).stat().st_size
                except Exception: pass
    except Exception: pass
    return total, count, False

def junk():
    cats = []
    for d in junk_dirs():
        size, count, capped = dir_size(d)
        cats.append({"name": str(d), "size": size, "files": count, "capped": capped})
    return {"categories": cats, "total": sum(c["size"] for c in cats)}

def network():
    proxy = {k: "***" for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy") if os.environ.get(k)}  # 只报存在，不回传值
    dns_ok, dns_ms = False, None
    t0 = time.time()
    try:
        socket.gethostbyname("www.microsoft.com"); dns_ok = True
        dns_ms = int((time.time() - t0) * 1000)
    except Exception: pass
    return {"dns_ok": dns_ok, "dns_ms": dns_ms, "proxy_env": proxy,
            "hostname": socket.gethostname()}

def drivers():
    if IS_WIN:
        d = ps_json("""Get-CimInstance Win32_PnPEntity|Where-Object{$_.ConfigManagerErrorCode -ne 0}|
        Select-Object Name,ConfigManagerErrorCode|ConvertTo-Json""")
        items = d if isinstance(d, list) else ([d] if d else [])
        return {"platform": "windows", "problem_devices": items,
                "note": "驱动只从厂商官方来源下载，安装前备份、失败回滚"}
    return {"platform": platform.system().lower(), "problem_devices": [],
            "note": "驱动管理为 Windows 功能；本平台由系统包管理器维护，不在此伪造检测"}

def startup_items():
    if IS_WIN:
        d = ps_json("Get-CimInstance Win32_StartupCommand|Select-Object Name,Command,Location|ConvertTo-Json")
        return d if isinstance(d, list) else ([d] if d else [])
    return []

def privacy():
    if IS_WIN:
        d = ps_json("""$c='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore';
        @{camera=(Get-ItemProperty "$c\\webcam" -ErrorAction SilentlyContinue).Value;
          mic=(Get-ItemProperty "$c\\microphone" -ErrorAction SilentlyContinue).Value;
          adid=(Get-ItemProperty 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\AdvertisingInfo' -ErrorAction SilentlyContinue).Enabled}|ConvertTo-Json""")
        return {"platform": "windows", **(d or {})}
    return {"platform": platform.system().lower(), "camera": UNAVAIL, "mic": UNAVAIL,
            "note": "摄像头/麦克风权限为 Windows 功能"}

def large_files(limit=10):
    home = Path.home(); found = []
    deadline = time.time() + 4
    for root, dirs, files in os.walk(home):
        if time.time() > deadline: break
        dirs[:] = [d for d in dirs if not d.startswith(".")][:50]
        for f in files[:200]:
            try:
                p = Path(root) / f; s = p.stat().st_size
                if s > 50 * 1024 * 1024: found.append({"path": str(p), "size": s})
            except Exception: pass
    return sorted(found, key=lambda x: -x["size"])[:limit]

def scan():
    h, j, n = hardware(), junk(), network()
    deductions, checks = [], []
    def check(name, ok, detail, points=0):
        checks.append({"name": name, "ok": ok, "detail": detail})
        if not ok and points: deductions.append({"item": name, "points": points, "reason": detail})
    for d in h["disks"]:
        check(f"磁盘 {d['mount']}", d["percent"] < 90, f"已用 {d['percent']}%", 15 if d["percent"] >= 95 else 8)
    m = h["memory"]
    if m["total"]:
        pct = m["used"] / m["total"] * 100
        check("内存占用", pct < 90, f"{pct:.0f}%", 10)
    check("临时垃圾", j["total"] < 2 * 1024**3, f"{j['total']/1024**3:.2f} GB", 8)
    check("DNS 解析", n["dns_ok"], f"{n['dns_ms']} ms" if n["dns_ok"] else "解析失败", 15)
    check("代理残留", not n["proxy_env"], "无环境代理" if not n["proxy_env"] else str(list(n["proxy_env"])), 5)
    st = startup_items()
    if IS_WIN: check("开机启动项", len(st) <= 15, f"{len(st)} 项", 8)
    score = max(0, 100 - sum(d["points"] for d in deductions))
    return {"score": score, "deductions": deductions, "checks": checks,
            "hardware": h, "junk_total": j["total"], "startup_count": len(st)}

def log_op(action, result):
    with open(DATA / "ops.log", "a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": int(time.time()), "action": action, "result": result},
                           ensure_ascii=False) + "\n")

def do_action(action, payload):
    if not payload.get("confirm"):
        return {"ok": False, "error": "需要用户确认（confirm=true）"}
    if action == "clean_junk":
        removed = freed = 0
        for d in junk_dirs():
            for root, _, files in os.walk(d):
                for fn in files:
                    p = Path(root) / fn
                    try:
                        if time.time() - p.stat().st_mtime < 86400: continue  # 不碰当天文件
                        freed += p.stat().st_size; p.unlink(); removed += 1
                    except Exception: pass
        r = {"ok": True, "removed_files": removed, "freed_bytes": freed}
    elif action == "flush_dns":
        if IS_WIN: run(["ipconfig", "/flushdns"]); r = {"ok": True}
        else: r = {"ok": False, "error": "本平台无需/不支持在此刷新 DNS"}
    elif action == "create_restore_point":
        if IS_WIN:
            out = run(["powershell", "-NoProfile", "-Command",
                       "Checkpoint-Computer -Description 'JOVQO PC Doctor' -RestorePointType MODIFY_SETTINGS"], 120)
            r = {"ok": True, "detail": out[:200] or "已请求创建（需管理员权限）"}
        else: r = {"ok": False, "error": "还原点为 Windows 功能"}
    elif action in ("sfc_scan", "winsock_reset"):
        r = {"ok": False, "error": "需管理员权限运行，正式版以提权进程执行；此处不假装已修复",
             "command": "sfc /scannow" if action == "sfc_scan" else "netsh winsock reset"}
    else:
        r = {"ok": False, "error": f"未知操作 {action}"}
    log_op(action, r)
    return r


# --- OTA 进度状态（检查→下载→校验→备份→安装→完成，可取消）---
# 前端轮询 GET /api/ota/progress；POST /api/ota/apply 必须 confirm=true；
# POST /api/ota/cancel 置取消事件。JOVQO_OTA_API / JOVQO_OTA_TARGET 仅供
# 本地 dummy 演练注入（模拟 Releases API / 替换目标），生产不设置。
_ota_lock = threading.Lock()
_ota_cancel = None
# seq 单调递增：前端丢弃乱序/过期的轮询响应；boot 标识本进程，OTA 重启后
# 前端据此识别"已重启"而不是把新进程的 idle 当过期响应丢掉。
_ota_seq = 0
_ota_boot = f"{os.getpid()}-{int(time.time())}"
_ota_state = {"running": False, "stage": "idle", "downloaded": 0, "total": 0,
              "percent": None, "speed_bps": 0.0, "eta_sec": None,
              "version": "", "reason": "", "result": None,
              "cancelling": False}

def _ota_on_progress(event):
    # worker 只发信号更新状态字典，不碰 UI、不阻塞下载（回调在 ota.py 已吞错）
    global _ota_seq
    with _ota_lock:
        for k in ("stage", "downloaded", "total", "percent", "speed_bps",
                  "eta_sec", "version", "reason"):
            if k in event:
                # 空 version/reason 不覆盖已知值（check 阶段事件不带目标版本）
                if k in ("version", "reason") and not event[k] and _ota_state[k]:
                    continue
                _ota_state[k] = event[k]
        _ota_seq += 1

def ota_progress_snapshot():
    with _ota_lock:
        return {"current": VERSION, "seq": _ota_seq, "boot": _ota_boot,
                **_ota_state}

def _ota_finish(result):
    global _ota_seq
    with _ota_lock:
        _ota_state["running"] = False
        _ota_state["cancelling"] = False
        _ota_state["result"] = result
        _ota_seq += 1
        if result.get("status") in ("updated", "scheduled"):
            _ota_state["stage"] = "done" if result["status"] == "updated" else "installing"
            _ota_state["percent"] = 100.0
        elif result.get("status") == "cancelled":
            _ota_state["stage"] = "cancelled"
        elif result.get("status") in ("latest", "no_release"):
            # 已是最新/暂无发布不是失败，别让 UI 显示【失败】
            _ota_state["stage"] = "done"
        elif _ota_state["stage"] not in ("failed", "cancelled"):
            _ota_state["stage"] = "failed"
            _ota_state["reason"] = result.get("reason") or result.get("status") or ""

def _ota_worker(cancel_event):
    import ota
    api = os.environ.get("JOVQO_OTA_API", "").strip() or None
    target_env = os.environ.get("JOVQO_OTA_TARGET", "").strip()
    try:
        check = ota.check_latest(VERSION, releases_api=api,
                                 progress=_ota_on_progress,
                                 cancel_event=cancel_event)
        if check.get("status") != "update":
            _ota_finish(check); return
        info = ota.UpdateInfo(**check["update"])
        if target_env:
            target = Path(target_env)
        elif getattr(sys, "frozen", False):
            target = Path(sys.executable)
        else:
            _ota_finish({"status": "refused", "reason": "dev_mode",
                         "version": info.version}); return
        result = ota.apply_update(info, target, VERSION, confirmed=True,
                                  dest_dir=target.parent,
                                  progress=_ota_on_progress,
                                  cancel_event=cancel_event)
        _ota_finish(result)
    except Exception as e:
        _ota_finish({"status": "refused", "reason": "download_failed",
                     "detail": type(e).__name__})

def start_ota_apply(payload):
    global _ota_cancel, _ota_seq
    if not payload.get("confirm"):
        return {"ok": False, "error": "需要用户确认（confirm=true）"}
    with _ota_lock:
        if _ota_state["running"]:
            return {"ok": False, "error": "already_running",
                    "progress": {"current": VERSION, "seq": _ota_seq,
                                 "boot": _ota_boot, **_ota_state}}
        _ota_state.update({"running": True, "stage": "checking", "downloaded": 0,
                           "total": 0, "percent": None, "speed_bps": 0.0,
                           "eta_sec": None, "version": "", "reason": "",
                           "result": None, "cancelling": False})
        _ota_seq += 1
        _ota_cancel = threading.Event()
        cancel_event = _ota_cancel
    threading.Thread(target=_ota_worker, args=(cancel_event,),
                     daemon=True, name="ota-apply").start()
    return {"ok": True, "progress": ota_progress_snapshot()}

def cancel_ota():
    # 只置取消事件并标记 cancelling；真正停下由 worker 确认后发 cancelled，
    # 前端据 cancelling 显示"正在取消"，不假报已取消（阻塞读最长等 stall 超时）
    global _ota_seq
    with _ota_lock:
        running = _ota_state["running"]
        ev = _ota_cancel
        if running and ev is not None:
            _ota_state["cancelling"] = True
            _ota_seq += 1
    if not running or ev is None:
        return {"ok": False, "error": "not_running",
                "progress": ota_progress_snapshot()}
    ev.set()
    return {"ok": True, "progress": ota_progress_snapshot()}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            body = (ROOT / "static/index.html").read_bytes()
            self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        elif path == "/icon.png":
            body = (ROOT / "static/icon.png").read_bytes()
            self.send_response(200); self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        elif path == "/api/system": self.send_json({"version": VERSION, **hardware()})
        elif path == "/api/scan": self.send_json(scan())
        elif path == "/api/junk": self.send_json(junk())
        elif path == "/api/network": self.send_json(network())
        elif path == "/api/drivers": self.send_json(drivers())
        elif path == "/api/startup": self.send_json({"items": startup_items()})
        elif path == "/api/privacy": self.send_json(privacy())
        elif path == "/api/disk": self.send_json({"disks": disks(), "large_files": large_files()})
        elif path == "/api/ota/check":
            import ota
            api = os.environ.get("JOVQO_OTA_API", "").strip() or None
            self.send_json({"current": VERSION,
                            **ota.check_latest(VERSION, releases_api=api)})
        elif path == "/api/ota/progress":
            self.send_json(ota_progress_snapshot())
        elif path == "/api/log":
            p = DATA / "ops.log"
            self.send_json({"entries": p.read_text(encoding="utf-8").splitlines()[-50:] if p.exists() else []})
        elif path == "/api/report":
            s = scan()
            text = (f"JOVQO 电脑管家检测报告 v{VERSION}\n健康分 {s['score']}\n"
                    + "\n".join(f"- {c['name']}: {'正常' if c['ok'] else '异常'} {c['detail']}" for c in s["checks"])
                    + "\n扣分项:\n" + "\n".join(f"- {d['item']} -{d['points']} {d['reason']}" for d in s["deductions"]))
            body = text.encode()
            self.send_response(200); self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", "attachment; filename=jovqo-report.txt")
            self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
        else: self.send_json({"error": "not found"}, 404)
    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        try: payload = json.loads(self.rfile.read(length) or b"{}")
        except Exception: payload = {}
        if path == "/api/action":
            self.send_json(do_action(str(payload.get("action") or ""), payload))
        elif path == "/api/ota/apply":
            self.send_json(start_ota_apply(payload))
        elif path == "/api/ota/cancel":
            self.send_json(cancel_ota())
        else: self.send_json({"error": "not found"}, 404)

if __name__ == "__main__":
    port = int(os.environ.get("JOVQO_PORT", "3870"))
    print(f"JOVQO 电脑管家 v{VERSION} http://127.0.0.1:{port}/")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
