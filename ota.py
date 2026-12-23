"""JOVQO 电脑管家 OTA：GitHub Releases 检查 → 显示版本/日志 → 用户确认 → 下载 →
SHA-256 校验 → 备份 → 替换 → 失败回滚。署名：JOVQO。

安全边界（OTA 标准）：
- 只查 github.com/K-Aviqo/jovqo-pc-doctor 官方仓库 Releases；
- 资产必须带与 exe 同名的 .sha256 校验文件（<exe名>.sha256），无则拒绝；
- apply_update 未经 confirmed=True 一律拒绝，不下载、不动文件；
- 校验不过删除下载文件、绝不替换；替换前备份（.bak-ota-<时间>），失败回滚；
- 仓库无 Release（404）如实返回 no_release，不编造、不静默吞掉；
- 检查更新不用 GitHub REST API（未认证限流会返回 403）：R2 优先——
  先试自有 CDN manifest https://jovqo.pages.dev/ota/<仓库名>.json
  （字段 version/asset/sha256/size/notes，严格校验，≤5 秒）；
  失败/不合格再依次试 gh-proxy.com → gh-proxy.org 前缀镜像的
  releases.atom（镜像对 latest 页的重定向失效，不能用镜像拼
  latest 页）；镜像全失败后试检查兜底 manifest（jsDelivr 仓库根
  ota.json，≤5 秒，只拿版本号）；再失败才直连 releases/latest
  不跟随重定向从 Location 拿 tag，最后直连 atom 兜底。直连在
  大陆常超时拖死整条链，故直连只作最后兜底且超时压到 3 秒，
  镜像检查每源 ≤8 秒；任一成功即用，全部失败返回 error 并带
  逐源摘要，全部 404 如实返回 no_release；
- 下载/.sha256 同样 R2 优先：先试
  https://jovqo.pages.dev/ota/files/<仓库名>/<版本>/<资产名>
  及同名 .sha256，再 gh-proxy.com → gh-proxy.org 镜像、直连最后
  （仅本仓 github.com 的 https 下载 URL 派生 R2 地址/加镜像前缀，
  其它 URL 只直连），直连源超时 3 秒；不开 VPN 也能检查/下载，
  R2 与镜像都只是传输通道，校验标准不放松（manifest 的 sha256
  与 .sha256 文件、下载文件三方比对）；
- 所有请求显式禁用系统/环境代理（ProxyHandler({})）：关 VPN 后
  Windows 系统代理常残留指向已死端口，urllib 默认吃系统代理会让
  镜像请求一起死；OTA 一律直连所选来源，不经任何代理；
- 资产名固定（CI 命名规则 jovqo-pc-doctor-windows-v<版本>.exe），按 tag 拼 download 与
  同名 .sha256 URL；无 API digest，expected_sha256 置空，.sha256
  校验仍强制，无校验文件/校验不一致一律拒绝并删文件（本地 dummy
  注入的旧 JSON 路径若带 digest，仍与 .sha256 文件、下载文件
  三方比对）；
- 不静默安装：确认弹窗由 UI 负责，确认结果以 confirmed 参数传入本模块。

进度回调（2026-12-23 进度条标准）：
- progress(event_dict) 可选回调，event 字段：
  stage: checking|downloading|verifying|backup|installing|done|failed|cancelled
  downloaded/total: 已下载/总字节（total=0 表示服务器未给 Content-Length）
  percent: 0-100 一位小数；total 未知且未完成时为 None（UI 显示不定进度）
  speed_bps: 下载速度（字节/秒，指数平滑）；eta_sec: 预计剩余秒（未知为 None）
  version / reason: 目标版本 / 失败或取消原因（无则空串）
- cancel_event: threading.Event（或带 is_set() 的对象）；下载分块间、
  校验前、备份/安装前检查，置位即删残留、发 cancelled 事件并返回
  {status: cancelled}，当前版本不受影响。回调自身抛错不影响更新流程。
- script 模式（Windows 运行中替换）：backup/installing 事件在生成并启动
  替换脚本时发出，done 要等重启后新版自报，apply_update 返回 scheduled，
  不假发 done。direct 模式完整发出 …→backup→installing→done。
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import shutil
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

REPO = "K-Aviqo/jovqo-pc-doctor"
RELEASES_LATEST_URL = f"https://github.com/{REPO}/releases/latest"
RELEASES_ATOM_URL = f"https://github.com/{REPO}/releases.atom"
_ASSET_NAME_TEMPLATE = "jovqo-pc-doctor-windows-v{version}.exe"  # CI 固定资产名
_UA = {"User-Agent": "JOVQO-PCDoctor-OTA",
       "Accept": "text/html,application/atom+xml,*/*"}
_DOWNLOAD_NAME = "JOVQO-PCDoctor-update.exe"  # 下载落盘文件名
_SCRIPT_NAME = "jovqo-pcdoctor-ota-updater.bat"
_CHUNK = 256 * 1024          # 分块大小：进度粒度与开销的折中
_EMIT_INTERVAL = 0.1         # 下载进度回调最小间隔（秒），首/末帧必发
# 国内镜像前缀（拼在完整 GitHub URL 前面；顺序即尝试顺序，镜像优先、
# 直连最后。2026-12-23 内容复核：只有这两家返回合法 atom，其余
# 候选镜像为停放页/网站 UI/超时，已全部移除，不许加回）
MIRROR_PREFIXES = ("https://gh-proxy.com/", "https://gh-proxy.org/")
# R2 优先链（自有 CDN，经 jovqo.pages.dev/ota/ 提供）：检查先试
# R2 manifest（version/asset/sha256/size/notes 全字段严格校验），
# 下载先试 R2 files；失败才走 gh-proxy 镜像 → 直连兜底。
_REPO_NAME = REPO.split("/", 1)[1]
R2_OTA_BASE = "https://jovqo.pages.dev/ota"
R2_MANIFEST_URL = f"{R2_OTA_BASE}/{_REPO_NAME}.json"
# 检查兜底 manifest（仅检查拿版本号、下载不变）：仓库根 ota.json
# 形如 {"version": "x.y.z"}，发版时随仓库同步更新，jsDelivr 读
# main 分支。pages.dev 同一地址已作 R2 manifest 首试，不再重复。
MANIFEST_URLS = (f"https://cdn.jsdelivr.net/gh/{REPO}@main/ota.json",)
_GITHUB_HOSTS = frozenset({"github.com"})
_DIRECT_TIMEOUT = 3.0         # 直连源超时上限（检查/.sha256/下载 stall）
_CHECK_DIRECT_TIMEOUT = _DIRECT_TIMEOUT  # 检查直连兜底短超时
_CHECK_MIRROR_TIMEOUT = 8.0   # 检查镜像每源超时上限
_CHECK_MANIFEST_TIMEOUT = 5.0  # 检查 manifest 每源超时上限
_SHA_FETCH_TIMEOUT = 15.0     # .sha256 小文件镜像单来源超时
_DOWNLOAD_STALL_TIMEOUT = 30.0  # 下载镜像单来源无数据超时（非总时长），超时换源

STAGES = ("checking", "downloading", "verifying", "backup",
          "installing", "done", "failed", "cancelled")


@dataclass
class UpdateInfo:
    version: str
    download_url: str
    sha256_url: str
    notes: str = ""
    expected_sha256: str = ""  # R2 manifest 的 sha256 / dummy JSON digest；镜像路径为空
    asset: str = ""            # 资产文件名（R2 manifest 给出时填）
    size: int = 0              # 资产字节数（R2 manifest 给出时填，未知为 0）
    fallback_download_url: str = ""  # R2 下载失败时的 GitHub 兜底 URL
    fallback_sha256_url: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


class _Cancelled(Exception):
    pass


def _is_cancelled(cancel_event) -> bool:
    if cancel_event is None:
        return False
    is_set = getattr(cancel_event, "is_set", None)
    return bool(is_set()) if callable(is_set) else bool(cancel_event())


def _emit(progress, stage: str, downloaded: int = 0, total: int = 0,
          speed_bps: float = 0.0, eta_sec=None, version: str = "",
          reason: str = "") -> None:
    if progress is None:
        return
    if total:
        percent = round(min(downloaded, total) / total * 100, 1)
    elif stage == "done":
        percent = 100.0
    else:
        percent = None
    event = {"stage": stage, "downloaded": int(downloaded), "total": int(total),
             "percent": percent, "speed_bps": float(speed_bps or 0.0),
             "eta_sec": eta_sec, "version": version, "reason": reason}
    try:
        progress(event)
    except Exception:
        pass  # UI 回调出错绝不能中断更新本身


def _ver_tuple(v: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", v or "")) or (0,)


def is_newer(remote: str, current: str) -> bool:
    a, b = _ver_tuple(remote), _ver_tuple(current)
    n = max(len(a), len(b))
    return a + (0,) * (n - len(a)) > b + (0,) * (n - len(b))

def _r2_file_url(version: str, asset: str) -> str:
    """R2 文件地址：<R2_OTA_BASE>/files/<仓库名>/<版本>/<资产名>。"""
    return (f"{R2_OTA_BASE}/files/{_REPO_NAME}/"
            f"{urllib.parse.quote(version)}/{urllib.parse.quote(asset)}")


def _derive_r2_url(url: str) -> str:
    """本仓 GitHub 下载 URL → 对应 R2 文件 URL；非本仓下载 URL 返回
    空串（任意 URL 不派生、也不送镜像）。"""
    parsed = urllib.parse.urlparse(url)
    if (parsed.hostname or "").lower() not in _GITHUB_HOSTS \
            or parsed.scheme != "https":
        return ""
    m = re.fullmatch(r"/[^/]+/" + re.escape(_REPO_NAME) +
                     r"/releases/download/v([^/]+)/([^/]+)", parsed.path)
    if not m:
        return ""
    return _r2_file_url(urllib.parse.unquote(m.group(1)),
                        urllib.parse.unquote(m.group(2)))


def _parse_r2_file_url(url: str) -> tuple[str, str]:
    """R2 文件 URL → (version, asset)；不是本仓 R2 文件 URL 返回 ("","")。"""
    parsed = urllib.parse.urlparse(url)
    if (parsed.hostname or "").lower() != "jovqo.pages.dev" \
            or parsed.scheme != "https":
        return "", ""
    m = re.fullmatch(r"/ota/files/" + re.escape(_REPO_NAME) +
                     r"/([^/]+)/([^/]+)", parsed.path)
    if not m:
        return "", ""
    return (urllib.parse.unquote(m.group(1)),
            urllib.parse.unquote(m.group(2)))


def _source_urls(url: str, fallback_url: str = "") -> list[tuple[str, str]]:
    """来源链：[(来源名, URL)]，R2 优先 → 各镜像前缀 → 直连最后。
    本仓 GitHub 下载 URL 先派生 R2 文件地址首试；R2 文件 URL 后接
    fallback_url（或按版本/资产名拼的本仓 GitHub URL）的镜像/直连
    链。只给 github.com 的 https URL 加镜像前缀，其它 URL 只直连
    （本地 dummy 测试注入的地址不受影响，也不会把任意 URL 送去
    镜像或 R2）。"""
    version, asset = _parse_r2_file_url(url)
    if version and asset:
        chain = [("r2", url)]
        fb = fallback_url or (
            f"https://github.com/{REPO}/releases/download/"
            f"v{version}/{asset}")
        for item in _source_urls(fb):
            if item[1] not in {u for _s, u in chain}:
                chain.append(item)
        return chain
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    if host not in _GITHUB_HOSTS or not url.lower().startswith("https://"):
        return [("direct", url)]
    chain = []
    r2_url = _derive_r2_url(url)
    if r2_url:
        chain.append(("r2", r2_url))
    chain += [(urllib.parse.urlparse(p).hostname or p, p + url)
              for p in MIRROR_PREFIXES] + [("direct", url)]
    return chain


def _open_url(url: str, timeout: float):
    """统一出口（dummy 测试可注入假传输层）。ProxyHandler({}) 显式
    禁用系统/环境代理：关 VPN 后系统代理残留指向死端口时，默认
    opener 会让镜像请求一起死，OTA 必须直连所选来源。"""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers=_UA)
    return opener.open(req, timeout=timeout)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """不跟随重定向：301/302/303/307/308 原样返回响应，由调用方读
    status 与 Location 头（urllib 默认跟随，拿不到中间的 tag）。"""

    def _capture(self, req, fp, code, msg, headers):
        return fp

    http_error_301 = http_error_302 = http_error_303 = _capture
    http_error_307 = http_error_308 = _capture


def _open_url_no_redirect(url: str, timeout: float):
    """不跟随重定向的统一出口（dummy 测试可注入假传输层）。
    同样 ProxyHandler({}) 禁系统/环境代理。"""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         _NoRedirectHandler)
    req = urllib.request.Request(url, headers=_UA)
    return opener.open(req, timeout=timeout)


class _BadPayload(Exception):
    """来源返回了但内容不合格（坏 JSON / 坏校验文件等），换下一个来源。"""

    def __init__(self, kind: str):
        super().__init__(kind)
        self.kind = kind


class _FetchFailed(Exception):
    """全部来源失败；failures 为 ["direct:http_403", "gh-proxy.com:URLError", …]。"""

    def __init__(self, failures: list[str]):
        super().__init__("; ".join(failures))
        self.failures = failures


def _failure_kind(e: Exception) -> str:
    if isinstance(e, _BadPayload):
        return e.kind
    if isinstance(e, urllib.error.HTTPError):
        return f"http_{e.code}"
    if str(e) == "short_read":
        return "short_read"
    return type(e).__name__


def _fetch_validated(url: str, timeout: float, validate, cancel_event=None,
                     direct_timeout: float | None = None,
                     max_bytes: int = 4 << 20, fallback_url: str = ""):
    """沿来源链抓小文件（.sha256 / dummy JSON）并用 validate(bytes) 校验内容；
    网络错误/超时/HTTP 错误/内容不合格都换下一个来源。成功返回
    (validate 结果, 成功来源名, 此前失败摘要)；全部失败抛 _FetchFailed，
    取消抛 _Cancelled。"""
    failures: list[str] = []
    for source, cand in _source_urls(url, fallback_url):
        if _is_cancelled(cancel_event):
            raise _Cancelled
        t = timeout
        if source == "direct" and direct_timeout is not None:
            t = min(timeout, direct_timeout)
        try:
            with _open_url(cand, t) as resp:
                raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise _BadPayload("too_large")
            return validate(raw), source, failures
        except _Cancelled:
            raise
        except Exception as e:
            failures.append(f"{source}:{_failure_kind(e)}")
    raise _FetchFailed(failures)


def _pick_exe_name(assets: dict) -> str:
    """电脑管家：任意 exe 均可，多个时优先名字含 windows 的。"""
    exes = [n for n in assets if n.lower().endswith(".exe")]
    return next((n for n in exes if "windows" in n.lower()),
                exes[0] if exes else "")


def _version_from_tag(tag: str) -> str:
    """tag（v4.2.4 / 4.2.4）→ 纯数字版本串；格式不对返回空串。"""
    m = re.fullmatch(r"v?(\d+(?:\.\d+)*)", (tag or "").strip())
    return m.group(1) if m else ""


def _tag_from_location(location: str) -> str:
    """从 .../releases/tag/vX.Y.Z 形式的 URL 里提取版本；无则空串。"""
    m = re.search(r"/releases/tag/([^/?#]+)", location or "")
    if not m:
        return ""
    return _version_from_tag(urllib.parse.unquote(m.group(1)))


def _strip_html(text: str) -> str:
    """atom content 是 HTML 转义的发布说明：去标签、块级元素换行、去空行。"""
    text = html.unescape(text or "")
    text = re.sub(r"(?i)<br\s*/?>", "\n", text)
    text = re.sub(r"(?i)</(p|li|h[1-6]|div|tr)>", "\n", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = html.unescape(text)
    lines = [ln.strip() for ln in text.splitlines()]
    return "\n".join(ln for ln in lines if ln).strip()


def parse_atom_latest(raw: bytes) -> tuple[str, str, str]:
    """解析 releases.atom 首个 entry，返回 (version, title, notes)。
    notes 为 content 去标签后截断 2000 字（content 空则用 title）。
    无 entry 抛 _BadPayload(no_entries)，坏 XML / 无 tag 抛 bad_atom，
    调用方换下一个来源。"""
    try:
        root = ET.fromstring(raw)
    except Exception:
        raise _BadPayload("bad_atom")
    entry = next((el for el in root.iter()
                  if el.tag.rsplit("}", 1)[-1] == "entry"), None)
    if entry is None:
        raise _BadPayload("no_entries")
    version = title = notes = ""
    for child in entry:
        name = child.tag.rsplit("}", 1)[-1]
        if name == "link" and not version:
            version = _tag_from_location(child.get("href") or "")
        elif name == "title":
            title = (child.text or "").strip()
        elif name == "content":
            notes = _strip_html(child.text or "")[:2000]
        elif name == "id" and not version:
            m = re.search(r"/v(\d+(?:\.\d+)*)$", (child.text or "").strip())
            if m:
                version = m.group(1)
    if not version:
        raise _BadPayload("bad_atom")
    return version, title, notes or title


def parse_manifest_version(raw: bytes) -> str:
    """解析检查兜底 manifest {"version": "x.y.z"}，返回纯数字版本串。
    坏 JSON / 非对象 / version 非字符串 / 版本格式不对一律抛
    _BadPayload(bad_manifest)，调用方换下一个来源。manifest 只
    提供版本号，下载 URL 仍按固定资产名拼（见 _asset_urls）。"""
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise _BadPayload("bad_manifest")
    if not isinstance(data, dict) or not isinstance(data.get("version"), str):
        raise _BadPayload("bad_manifest")
    version = _version_from_tag(data["version"])
    if not version:
        raise _BadPayload("bad_manifest")
    return version


def parse_r2_manifest(raw: bytes) -> dict:
    """解析 R2 manifest {version, asset, sha256, size, notes}，严格
    校验：version 格式合法、asset 为安全文件名（无路径分隔/穿越、
    .exe 结尾）、sha256 为 64 位 hex、size 为正整数、notes 可选
    字符串。任一不合格抛 _BadPayload(bad_r2_manifest)，调用方落到
    镜像链（旧版只有 version 的 manifest 也走这条路）。"""
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        raise _BadPayload("bad_r2_manifest")
    if not isinstance(data, dict):
        raise _BadPayload("bad_r2_manifest")
    version = _version_from_tag(data.get("version")
                                if isinstance(data.get("version"), str)
                                else "")
    asset = data.get("asset")
    sha256 = data.get("sha256")
    size = data.get("size")
    notes = data.get("notes", "")
    if not version:
        raise _BadPayload("bad_r2_manifest")
    if (not isinstance(asset, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*\.exe", asset)
            or ".." in asset):
        raise _BadPayload("bad_r2_manifest")
    if not isinstance(sha256, str):
        raise _BadPayload("bad_r2_manifest")
    sha256 = sha256.strip().lower()
    if sha256.startswith("sha256:"):
        sha256 = sha256[len("sha256:"):]
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise _BadPayload("bad_r2_manifest")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise _BadPayload("bad_r2_manifest")
    if not isinstance(notes, str):
        raise _BadPayload("bad_r2_manifest")
    return {"version": version, "asset": asset, "sha256": sha256,
            "size": size, "notes": notes[:2000]}


def _asset_urls(version: str) -> tuple[str, str]:
    """按 CI 固定资产名拼 (download_url, sha256_url)。"""
    name = _ASSET_NAME_TEMPLATE.format(version=version)
    url = f"https://github.com/{REPO}/releases/download/v{version}/{name}"
    return url, url + ".sha256"


def _fetch_latest_tag(timeout: float, cancel_event=None):
    """拿最新版本，R2 优先顺序：(a) R2 manifest（≤5 秒，全字段
    严格校验，成功时附带 manifest dict）；(b) 两镜像前缀拼
    releases.atom 解析首个 entry（每源 ≤8 秒）；(c) 检查兜底
    manifest jsDelivr（≤5 秒，只拿版本号，notes 为空）；(d) 直连
    releases/latest 不跟随重定向解析 Location；(e) 直连 atom
    兜底。直连两处超时都压到 3 秒——大陆直连常超时，不能让它
    拖死整条链。任一成功返回
    (version, notes, source, 此前失败摘要, R2 manifest|None)；
    全部失败抛 _FetchFailed（逐源摘要），取消抛 _Cancelled。"""
    plan = [("r2-manifest", "r2", "r2manifest", R2_MANIFEST_URL,
             min(timeout, _CHECK_MANIFEST_TIMEOUT))]
    plan += [(urllib.parse.urlparse(p).hostname or p,
             urllib.parse.urlparse(p).hostname or p, "atom",
             p + RELEASES_ATOM_URL, min(timeout, _CHECK_MIRROR_TIMEOUT))
            for p in MIRROR_PREFIXES]
    plan += [(urllib.parse.urlparse(u).hostname or u,
              urllib.parse.urlparse(u).hostname or u, "manifest",
              u, min(timeout, _CHECK_MANIFEST_TIMEOUT))
             for u in MANIFEST_URLS]
    plan.append(("direct-redirect", "direct", "redirect",
                 RELEASES_LATEST_URL, min(timeout, _CHECK_DIRECT_TIMEOUT)))
    plan.append(("direct-atom", "direct", "atom", RELEASES_ATOM_URL,
                 min(timeout, _CHECK_DIRECT_TIMEOUT)))
    failures: list[str] = []
    for label, source, kind, url, t in plan:
        if _is_cancelled(cancel_event):
            raise _Cancelled
        try:
            if kind == "redirect":
                try:
                    with _open_url_no_redirect(url, t) as resp:
                        status = (getattr(resp, "status", None)
                                  or getattr(resp, "code", None) or 200)
                        headers = getattr(resp, "headers", None)
                        location = (headers.get("Location")
                                    if headers is not None else "") or ""
                except urllib.error.HTTPError as e:
                    if e.code not in (301, 302, 303, 307, 308):
                        raise
                    location = (e.headers.get("Location")
                                if e.headers is not None else "") or ""
                    status = e.code
                if status in (301, 302, 303, 307, 308):
                    version = _tag_from_location(location)
                    if version:
                        return version, "", source, failures, None
                    raise _BadPayload("bad_redirect")
                if status >= 400:
                    raise urllib.error.HTTPError(url, status, "http",
                                                 None, None)
                raise _BadPayload("bad_redirect")  # 200 无重定向，拿不到 tag
            if kind in ("manifest", "r2manifest"):
                with _open_url(url, t) as resp:
                    raw = resp.read((64 << 10) + 1)
                if len(raw) > (64 << 10):
                    raise _BadPayload("too_large")
                if kind == "r2manifest":
                    manifest = parse_r2_manifest(raw)
                    return (manifest["version"], manifest["notes"],
                            source, failures, manifest)
                return parse_manifest_version(raw), "", source, failures, None
            with _open_url(url, t) as resp:
                raw = resp.read((4 << 20) + 1)
            if len(raw) > (4 << 20):
                raise _BadPayload("too_large")
            version, _title, notes = parse_atom_latest(raw)
            return version, notes, source, failures, None
        except _Cancelled:
            raise
        except Exception as e:
            failures.append(f"{label}:{_failure_kind(e)}")
    raise _FetchFailed(failures)


def parse_release_detailed(data: dict, current_version: str) -> tuple[UpdateInfo | None, str]:
    """返回 (UpdateInfo|None, reason)。reason: ok|not_newer|missing_asset|missing_sha256|bad_tag|bad_digest"""
    tag = str(data.get("tag_name") or "").lstrip("vV")
    if not tag:
        return None, "bad_tag"
    if not is_newer(tag, current_version):
        return None, "not_newer"
    assets = {str(a["name"]): a for a in data.get("assets") or []
              if isinstance(a, dict) and a.get("name")}
    exe_name = _pick_exe_name(assets)
    exe_asset = assets.get(exe_name) or {}
    download_url = str(exe_asset.get("browser_download_url") or "")
    if not exe_name or not download_url:
        return None, "missing_asset"
    sha_url = str((assets.get(exe_name + ".sha256") or {})
                  .get("browser_download_url") or "")
    if not sha_url:
        return None, "missing_sha256"
    # GitHub 资产 digest（sha256:<hex>）：有就必须格式正确并存下，下载时
    # 与 .sha256 文件内容、下载文件三方比对；格式坏视为资产不合格，拒绝。
    digest_raw = str(exe_asset.get("digest") or "").strip().lower()
    expected_sha256 = ""
    if digest_raw:
        m = re.fullmatch(r"sha256:([0-9a-f]{64})", digest_raw)
        if not m:
            return None, "bad_digest"
        expected_sha256 = m.group(1)
    return UpdateInfo(tag, download_url, sha_url,
                      str(data.get("body") or "")[:2000],
                      expected_sha256), "ok"


def parse_release(data: dict, current_version: str) -> UpdateInfo | None:
    """兼容旧接口；新代码请用 parse_release_detailed / check_latest 拿拒绝原因。"""
    return parse_release_detailed(data, current_version)[0]


def check_latest(current_version: str, timeout: float = 10.0,
                 releases_api: str | None = None,
                 progress=None, cancel_event=None) -> dict:
    """统一 status dict：
    {status: update, update: {version, download_url, sha256_url, notes,
                              expected_sha256}, source}
    {status: latest, version, source}    已是最新（或远端不比当前新）
    {status: no_release, detail}         全部来源 404，如实返回
    {status: refused, reason, version, source} 仅 dummy JSON 注入路径：
                                         有新版但资产不合格，拒绝
    {status: error, detail}              全部来源失败，detail 带逐源摘要
    {status: cancelled}                  cancel_event 已置位
    生产路径不用 GitHub REST API（未认证限流 403）：R2 manifest
    首试（全字段严格校验，download/sha256 URL 指向 R2 files、
    expected_sha256 为 manifest 的 sha256、GitHub URL 作兜底）→
    两镜像 releases.atom → 检查兜底 manifest（jsDelivr，仅拿
    版本号）→ 直连 releases/latest 重定向拿 tag → 直连 atom
    兜底（见 _fetch_latest_tag），manifest 每源 ≤5 秒、镜像每源
    ≤8 秒、直连 3 秒；非 R2 来源资产 URL 按 CI 固定资产名拼，
    expected_sha256 置空（.sha256 校验仍强制，下载仍先试 R2
    files）。source 为成功来源（r2 / direct / 镜像或 manifest
    域名）。releases_api 仅供本地
    dummy 测试注入，注入时走旧 JSON 解析路径，生产勿传。"""
    _emit(progress, "checking")
    if _is_cancelled(cancel_event):
        _emit(progress, "cancelled", reason="cancelled")
        return {"status": "cancelled"}
    if releases_api:
        def _validate(raw: bytes) -> dict:
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                raise _BadPayload("bad_payload")
            if not isinstance(data, dict):
                raise _BadPayload("bad_payload")
            return data

        try:
            data, source, _failures = _fetch_validated(
                releases_api, timeout, _validate,
                cancel_event=cancel_event,
                direct_timeout=_CHECK_DIRECT_TIMEOUT)
        except _Cancelled:
            _emit(progress, "cancelled", reason="cancelled")
            return {"status": "cancelled"}
        except _FetchFailed as e:
            if e.failures and all(f.endswith(":http_404")
                                  for f in e.failures):
                return {"status": "no_release",
                        "detail": "HTTP 404; " + "; ".join(e.failures)}
            _emit(progress, "failed", reason="check_failed")
            return {"status": "error", "detail": "; ".join(e.failures)}
        info, reason = parse_release_detailed(data, current_version)
        version = str(data.get("tag_name") or "").lstrip("vV")
        if info:
            return {"status": "update", "update": info.to_dict(),
                    "source": source}
        if reason == "not_newer":
            return {"status": "latest", "version": version, "source": source}
        return {"status": "refused", "reason": reason, "version": version,
                "source": source}
    try:
        version, notes, source, _failures, manifest = _fetch_latest_tag(
            timeout, cancel_event=cancel_event)
    except _Cancelled:
        _emit(progress, "cancelled", reason="cancelled")
        return {"status": "cancelled"}
    except _FetchFailed as e:
        kinds = [f.rsplit(":", 1)[-1] for f in e.failures]
        if e.failures and all(k in ("http_404", "no_entries") for k in kinds) \
                and "http_404" in kinds:
            return {"status": "no_release",
                    "detail": "HTTP 404; " + "; ".join(e.failures)}
        _emit(progress, "failed", reason="check_failed")
        return {"status": "error", "detail": "; ".join(e.failures)}
    if not is_newer(version, current_version):
        return {"status": "latest", "version": version, "source": source}
    if manifest:
        fb_download, fb_sha = _asset_urls(version)
        # 资产名以 manifest 为准拼 GitHub 兜底（与 CI 固定名一致时
        # 与 _asset_urls 相同；不一致时兜底仍指向同一资产名）
        fb_download = (f"https://github.com/{REPO}/releases/download/"
                       f"v{version}/{manifest['asset']}")
        fb_sha = fb_download + ".sha256"
        r2_download = _r2_file_url(version, manifest["asset"])
        info = UpdateInfo(version, r2_download, r2_download + ".sha256",
                          notes, manifest["sha256"],
                          asset=manifest["asset"], size=manifest["size"],
                          fallback_download_url=fb_download,
                          fallback_sha256_url=fb_sha)
    else:
        download_url, sha256_url = _asset_urls(version)
        info = UpdateInfo(version, download_url, sha256_url, notes, "")
    return {"status": "update", "update": info.to_dict(), "source": source}


def verify_sha256(path: Path, expected: str) -> bool:
    if not re.fullmatch(r"[0-9a-f]{64}", (expected or "").strip().lower()):
        return False
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest().lower() == expected.strip().lower()


def _download_verified_detailed(info: UpdateInfo, dest_dir: Path,
                                timeout: float = 120.0, progress=None,
                                cancel_event=None) -> tuple[Path | None, str, str, int]:
    """下载+校验。返回 (路径|None, reason, detail, total_bytes)。
    reason: ok|cancelled|missing_sha256|bad_checksum_file|checksum_failed|download_failed。
    detail: ok 时为成功来源（direct/镜像域名）；失败时为各来源失败摘要或
    digest_mismatch。失败/取消一律删除残留；阶段事件在此发出
    （downloading/verifying/failed/cancelled）。
    .sha256 与 exe 都沿来源链（镜像→直连最后）尝试，某来源传输失败/超时/中断
    就换下一个重下（进度 downloaded 归零重发）；但校验不一致（.sha256
    内容与 digest 不符、或下载文件哈希不符）一律立即拒绝并删文件，
    不换源、不安装——镜像只是传输通道，校验标准不放松。"""
    if not info.sha256_url or not info.download_url:
        _emit(progress, "failed", version=info.version, reason="missing_sha256")
        return None, "missing_sha256", "", 0
    digest = (info.expected_sha256 or "").strip().lower()
    if digest.startswith("sha256:"):
        digest = digest[len("sha256:"):]
    if digest and not re.fullmatch(r"[0-9a-f]{64}", digest):
        _emit(progress, "failed", version=info.version,
              reason="bad_checksum_file")
        return None, "bad_checksum_file", "bad_digest", 0
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / _DOWNLOAD_NAME
    downloaded = total = 0
    try:
        if _is_cancelled(cancel_event):
            raise _Cancelled

        def _validate_sha(raw: bytes) -> str:
            parts = raw.decode("utf-8", "replace").split()
            exp = parts[0].strip().lower() if parts else ""
            if not re.fullmatch(r"[0-9a-f]{64}", exp):
                raise _BadPayload("bad_checksum_file")
            return exp

        try:
            expected_from_file, _sha_source, _f = _fetch_validated(
                info.sha256_url, min(timeout, _SHA_FETCH_TIMEOUT),
                _validate_sha, cancel_event=cancel_event,
                direct_timeout=_DIRECT_TIMEOUT,
                fallback_url=info.fallback_sha256_url)
        except _FetchFailed as e:
            dest.unlink(missing_ok=True)
            if e.failures and all(
                    f.endswith(":bad_checksum_file") for f in e.failures):
                _emit(progress, "failed", version=info.version,
                      reason="bad_checksum_file")
                return None, "bad_checksum_file", "; ".join(e.failures), 0
            _emit(progress, "failed", version=info.version,
                  reason="download_failed")
            return None, "download_failed", "; ".join(e.failures), 0
        if digest and expected_from_file != digest:
            # .sha256 文件内容与 Release digest 不一致：拒绝，不下载 exe
            dest.unlink(missing_ok=True)
            _emit(progress, "failed", version=info.version,
                  reason="checksum_failed")
            return None, "checksum_failed", "digest_mismatch", 0
        expected = digest or expected_from_file
        if _is_cancelled(cancel_event):
            raise _Cancelled
        failures: list[str] = []
        source = "direct"
        speed = 0.0
        for source, cand in _source_urls(info.download_url,
                                         info.fallback_download_url):
            if _is_cancelled(cancel_event):
                raise _Cancelled
            downloaded = total = 0
            speed = 0.0
            # 首源与换源都归零重发进度，UI 不会看到假的已下载量；
            # R2 manifest 给了 size 时先用它作总长提示（Content-Length
            # 到达后以实际值为准）
            _emit(progress, "downloading", 0, info.size or 0,
                  version=info.version)
            stall = min(timeout, _DOWNLOAD_STALL_TIMEOUT)
            if source == "direct":
                stall = min(stall, _DIRECT_TIMEOUT)  # 直连兜底源不拖
            try:
                last_emit = last_tick = time.monotonic()
                with _open_url(cand, stall) as resp, open(dest, "wb") as f:
                    try:
                        total = int(resp.headers.get("Content-Length") or 0)
                    except (TypeError, ValueError):
                        total = 0
                    _emit(progress, "downloading", 0, total,
                          version=info.version)
                    while True:
                        if _is_cancelled(cancel_event):
                            raise _Cancelled
                        chunk = resp.read(_CHUNK)
                        if not chunk:
                            break
                        f.write(chunk)
                        downloaded += len(chunk)
                        now = time.monotonic()
                        dt = now - last_tick
                        if dt > 0:
                            instant = len(chunk) / dt
                            speed = (instant if speed == 0
                                     else speed * 0.7 + instant * 0.3)
                        last_tick = now
                        if (now - last_emit >= _EMIT_INTERVAL
                                or (total and downloaded >= total)):
                            eta = ((total - downloaded) / speed
                                   if total and speed > 0 else None)
                            _emit(progress, "downloading", downloaded, total,
                                  speed,
                                  round(eta, 1) if eta is not None else None,
                                  version=info.version)
                            last_emit = now
                if total and downloaded < total:
                    raise IOError("short_read")
            except _Cancelled:
                raise
            except Exception as e:
                failures.append(f"{source}:{_failure_kind(e)}")
                dest.unlink(missing_ok=True)
                continue
            break
        else:
            _emit(progress, "failed", version=info.version,
                  reason="download_failed")
            return None, "download_failed", "; ".join(failures), total
        total = total or downloaded
        _emit(progress, "downloading", downloaded, total, speed, 0.0,
              version=info.version)
        if _is_cancelled(cancel_event):
            raise _Cancelled
        _emit(progress, "verifying", downloaded, total, version=info.version)
        if not verify_sha256(dest, expected):
            dest.unlink(missing_ok=True)
            _emit(progress, "failed", downloaded, total, version=info.version,
                  reason="checksum_failed")
            return None, "checksum_failed", "", total
        return dest, "ok", source, total
    except _Cancelled:
        dest.unlink(missing_ok=True)
        _emit(progress, "cancelled", downloaded, total, version=info.version,
              reason="cancelled")
        return None, "cancelled", "", total
    except Exception as e:
        dest.unlink(missing_ok=True)
        _emit(progress, "failed", downloaded, total, version=info.version,
              reason="download_failed")
        return None, "download_failed", type(e).__name__, total


def download_verified(info: UpdateInfo, dest_dir: Path,
                      timeout: float = 120.0, progress=None,
                      cancel_event=None) -> Path | None:
    """下载 exe 并校验 SHA-256，通过返回路径；无校验地址/校验失败/下载失败/
    用户取消一律删除残留并返回 None（拒绝替换）。要区分原因用 apply_update。"""
    path, _reason, _detail, _total = _download_verified_detailed(
        info, dest_dir, timeout=timeout, progress=progress,
        cancel_event=cancel_event)
    return path


def make_backup_path(current_exe: Path, now: datetime | None = None) -> Path:
    """备份命名：<exe名>.bak-ota-YYYYMMDD-HHMMSS，同秒冲突追加 -1/-2…"""
    stamp = (now or datetime.now()).strftime("%Y%m%d-%H%M%S")
    base = current_exe.with_name(f"{current_exe.name}.bak-ota-{stamp}")
    cand, i = base, 1
    while cand.exists():
        cand = base.with_name(f"{base.name}-{i}")
        i += 1
    return cand


def build_updater_script(current_exe: Path, new_exe: Path, backup_exe: Path) -> str:
    """Windows 替换脚本：等主程序退出（最多约 60s）→备份→替换→启动；
    备份失败重启旧版退出；替换失败用备份回滚并重启旧版。"""
    # 每一步落日志到脚本同目录 jovqo-ota-updater.log：更新失败不再静默无痕
    return f"""@echo off
setlocal
set "_log=%~dp0jovqo-ota-updater.log"
echo [%date% %time%] ota updater start: {current_exe.name} >> "%_log%"
set /a _tries=0
:wait
tasklist /FI "IMAGENAME eq {current_exe.name}" | find /I "{current_exe.name}" >nul || goto replace
set /a _tries+=1
if %_tries% GEQ 60 (echo [%date% %time%] timeout waiting for exit, gave up >> "%_log%" & exit /b 1)
timeout /t 1 /nobreak >nul
goto wait
:replace
copy /Y "{current_exe}" "{backup_exe}" >nul || (echo [%date% %time%] backup failed, restart old >> "%_log%" & start "" "{current_exe}" & exit /b 1)
copy /Y "{new_exe}" "{current_exe}" >nul || (echo [%date% %time%] replace failed, rollback >> "%_log%" & copy /Y "{backup_exe}" "{current_exe}" >nul & start "" "{current_exe}" & exit /b 1)
echo [%date% %time%] replaced ok, backup: {backup_exe.name} >> "%_log%"
start "" "{current_exe}"
del "{new_exe}" >nul 2>&1
"""


def _direct_replace(current_exe: Path, new_exe: Path, backup_exe: Path,
                    replace_fn=None, progress=None, cancel_event=None,
                    version: str = "", total: int = 0) -> dict:
    """Python 内备份+替换+回滚（exe 未运行时可用；dummy 测试走这条）。
    replace_fn 仅供测试注入替换失败。阶段事件：backup→installing→done/failed/cancelled。"""
    _emit(progress, "backup", total, total, version=version)
    shutil.copy2(current_exe, backup_exe)
    if _is_cancelled(cancel_event):
        _emit(progress, "cancelled", total, total, version=version,
              reason="cancelled")
        return {"status": "cancelled", "backup": str(backup_exe)}
    _emit(progress, "installing", total, total, version=version)
    try:
        (replace_fn or (lambda s, d: shutil.copy2(s, d)))(new_exe, current_exe)
    except Exception as e:
        shutil.copy2(backup_exe, current_exe)  # 回滚
        _emit(progress, "failed", total, total, version=version,
              reason="rolled_back")
        return {"status": "rolled_back", "backup": str(backup_exe),
                "detail": type(e).__name__}
    _emit(progress, "done", total, total, version=version)
    return {"status": "updated", "backup": str(backup_exe)}


def apply_update(info: UpdateInfo, current_exe: Path, current_version: str,
                 confirmed: bool = False, dest_dir: Path | None = None,
                 mode: str = "auto", launcher=None, replace_fn=None,
                 timeout: float = 120.0, progress=None,
                 cancel_event=None) -> dict:
    """确认门入口。confirmed 不是 True → 直接拒绝（不联网、不动文件）。
    mode: auto=Windows 走替换脚本（运行中 exe 无法自覆盖，脚本等退出后替换），
          其它平台 direct；script=强制生成 .bat 交 launcher 启动（launcher 缺省
          用 subprocess.Popen）；direct=Python 内备份替换回滚。
    返回 status: refused(reason=not_confirmed|missing_sha256|not_newer|
    bad_checksum_file|checksum_failed|download_failed|launcher_failed) |
    cancelled | updated | rolled_back | scheduled。"""
    if confirmed is not True:
        _emit(progress, "failed", version=info.version, reason="not_confirmed")
        return {"status": "refused", "reason": "not_confirmed"}
    _emit(progress, "checking", version=info.version)
    if not info.sha256_url:
        _emit(progress, "failed", version=info.version, reason="missing_sha256")
        return {"status": "refused", "reason": "missing_sha256"}
    if not is_newer(info.version, current_version):
        _emit(progress, "failed", version=info.version, reason="not_newer")
        return {"status": "refused", "reason": "not_newer"}
    if _is_cancelled(cancel_event):
        _emit(progress, "cancelled", version=info.version, reason="cancelled")
        return {"status": "cancelled", "reason": "cancelled"}
    current_exe = Path(current_exe)
    dest_dir = Path(dest_dir) if dest_dir else current_exe.parent
    new_exe, reason, detail, total = _download_verified_detailed(
        info, dest_dir, timeout=timeout, progress=progress,
        cancel_event=cancel_event)
    if new_exe is None:
        if reason == "cancelled":
            return {"status": "cancelled", "reason": "cancelled"}
        return {"status": "refused", "reason": reason, "detail": detail}
    if _is_cancelled(cancel_event):
        new_exe.unlink(missing_ok=True)
        _emit(progress, "cancelled", total, total, version=info.version,
              reason="cancelled")
        return {"status": "cancelled", "reason": "cancelled"}
    backup_exe = make_backup_path(current_exe)
    use_script = mode == "script" or (mode == "auto" and sys.platform == "win32")
    if use_script:
        # 脚本在主程序退出后才真正备份/替换；此处事件表示已进入该阶段，
        # done 不在此发出（重启后由新版版本号确认）。
        _emit(progress, "backup", total, total, version=info.version)
        script = dest_dir / _SCRIPT_NAME
        try:
            script.write_text(build_updater_script(current_exe, new_exe, backup_exe),
                              encoding="utf-8")
            _emit(progress, "installing", total, total, version=info.version)
            if launcher is not None:
                launcher(script)
            else:
                import subprocess
                subprocess.Popen(["cmd", "/c", str(script)],
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except Exception as e:
            _emit(progress, "failed", total, total, version=info.version,
                  reason="launcher_failed")
            return {"status": "refused", "reason": "launcher_failed",
                    "detail": type(e).__name__}
        return {"status": "scheduled", "backup": str(backup_exe),
                "script": str(script), "version": info.version,
                "source": detail}
    result = _direct_replace(current_exe, new_exe, backup_exe,
                             replace_fn=replace_fn, progress=progress,
                             cancel_event=cancel_event,
                             version=info.version, total=total)
    result["version"] = info.version
    result["source"] = detail
    if result["status"] in ("updated", "cancelled"):
        new_exe.unlink(missing_ok=True)
    return result
