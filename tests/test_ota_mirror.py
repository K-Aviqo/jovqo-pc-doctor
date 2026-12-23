"""JOVQO OTA dummy 测试（假传输层，不联网、不打包）。

覆盖：不用 GitHub REST API 的检查路径（两镜像 releases.atom 优先、
镜像全失败→检查兜底 manifest（jsDelivr→jovqo.pages.dev，仅拿
版本号、下载不变）→直连 releases/latest 重定向拿 tag、坏重定向→
直连 atom 兜底、atom/manifest 解析、资产 URL 拼接）、来源链
镜像优先直连最后与仅
github.com URL 加镜像前缀、显式禁用系统代理、镜像
检查+下载+校验通过（含下载中断换源、进度归零重发）、镜像给错
sha256 拒绝、dummy JSON 注入兼容（含 digest 三方比对/坏 digest）、
全部来源失败 error（逐源摘要）/ 全部 404 no_release、取消不换源、
版本号。运行：python3 tests/test_ota_mirror.py（或 pytest）。
"""
from __future__ import annotations

import contextlib
import email.message
import hashlib
import html
import importlib.util
import json
import os
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_OTA_PATH = ROOT / "core/ota_update.py"
if not _OTA_PATH.exists():
    _OTA_PATH = ROOT / "ota.py"
_spec = importlib.util.spec_from_file_location("ota_under_test", _OTA_PATH)
mod = importlib.util.module_from_spec(_spec)
sys.modules["ota_under_test"] = mod
_spec.loader.exec_module(mod)

IS_VPN = mod.REPO.endswith("jovqo-vpn")
EXE = ("jovqo-vpn-windows-v9.9.9.exe" if IS_VPN
       else "jovqo-pc-doctor-windows-v9.9.9.exe")
CURRENT = "4.2.9" if IS_VPN else "1.0.6"
PAYLOAD = (b"JOVQO-OTA-MIRROR-" * 40_000)[:600_001]
GOOD_SHA = hashlib.sha256(PAYLOAD).hexdigest()
WRONG_SHA = hashlib.sha256(b"tampered").hexdigest()
LATEST_URL = mod.RELEASES_LATEST_URL
ATOM_URL = mod.RELEASES_ATOM_URL
TAG_URL = f"https://github.com/{mod.REPO}/releases/tag/v9.9.9"
DUMMY_API = "http://127.0.0.1:9/releases/latest"  # 本地 dummy JSON 注入点
DL_URL = f"https://github.com/K-Aviqo/dummy/releases/download/v9.9.9/{EXE}"
SHA_URL = DL_URL + ".sha256"
REAL_DL_URL = f"https://github.com/{mod.REPO}/releases/download/v9.9.9/{EXE}"
REAL_SHA_URL = REAL_DL_URL + ".sha256"
M1, M2 = mod.MIRROR_PREFIXES
MIRRORS = [M1, M2]
MIRROR_HOSTS = ["gh-proxy.com", "gh-proxy.org"]
_REPO_NAME = mod.REPO.split("/", 1)[1]
MANIFEST_JSDELIVR = f"https://cdn.jsdelivr.net/gh/{mod.REPO}@main/ota.json"
# R2 manifest 首试地址（旧 pages manifest 同址，现为全字段 R2 manifest）
R2_MANIFEST = f"https://jovqo.pages.dev/ota/{_REPO_NAME}.json"
MANIFEST_PAGES = R2_MANIFEST
MANIFESTS = [MANIFEST_JSDELIVR]
R2_DL_URL = f"https://jovqo.pages.dev/ota/files/{_REPO_NAME}/9.9.9/{EXE}"
R2_SHA_URL = R2_DL_URL + ".sha256"


def mirror_atom_failures(exc=None):
    exc = exc or urllib.error.URLError("blocked")
    return {m + ATOM_URL: exc for m in MIRRORS}


def manifest_failures(exc=None):
    # R2 manifest + jsDelivr 兜底 manifest 全失败
    exc = exc or urllib.error.URLError("blocked")
    return {u: exc for u in [R2_MANIFEST] + MANIFESTS}


def release_json(digest: bool = True) -> bytes:
    exe = {"name": EXE, "browser_download_url": DL_URL}
    if digest:
        exe["digest"] = f"sha256:{GOOD_SHA}"
    data = {"tag_name": "v9.9.9", "body": "dummy notes", "assets": [
        exe, {"name": EXE + ".sha256", "browser_download_url": SHA_URL}]}
    return json.dumps(data).encode()


def atom_xml(version: str = "9.9.9", title: str | None = None,
             content: str = "<p>dummy notes</p>") -> bytes:
    title = title or f"JOVQO v{version}"
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>tag:github.com,2008:https://github.com/{mod.REPO}/releases</id>
  <link rel="alternate" type="text/html"
        href="https://github.com/{mod.REPO}/releases"/>
  <entry>
    <id>tag:github.com,2008:Repository/1/v{version}</id>
    <link rel="alternate" type="text/html"
          href="https://github.com/{mod.REPO}/releases/tag/v{version}"/>
    <title>{title}</title>
    <content type="html">{html.escape(content)}</content>
  </entry>
  <entry>
    <id>tag:github.com,2008:Repository/1/v0.0.1</id>
    <link rel="alternate"
          href="https://github.com/{mod.REPO}/releases/tag/v0.0.1"/>
    <title>old</title><content type="html">old</content>
  </entry>
</feed>""".encode()


class FakeResp:
    def __init__(self, body: bytes, fail_after: int | None = None,
                 status: int = 200, headers: dict | None = None):
        self.body, self.fail_after, self.pos = body, fail_after, 0
        self.status = self.code = status
        self.headers = {"Content-Length": str(len(body)), **(headers or {})}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n: int = -1) -> bytes:
        if self.fail_after is not None and self.pos >= self.fail_after:
            raise ConnectionResetError("interrupted")
        end = len(self.body) if n is None or n < 0 else min(len(self.body),
                                                             self.pos + n)
        if self.fail_after is not None:
            end = min(end, self.fail_after)
        chunk = self.body[self.pos:end]
        self.pos = end
        return chunk


class FakeTransport:
    """routes: url -> bytes | (bytes, fail_after) |
    ("redirect", location) | Exception。"""

    def __init__(self, routes: dict):
        self.routes, self.calls, self.unexpected = routes, [], []

    def __call__(self, url: str, timeout: float):
        self.calls.append((url, timeout))
        if url not in self.routes:
            self.unexpected.append(url)
            raise urllib.error.URLError("unexpected url")
        action = self.routes[url]
        if isinstance(action, Exception):
            raise action
        if isinstance(action, tuple):
            if action and action[0] == "redirect":
                return FakeResp(b"", status=302,
                                headers={"Location": action[1]})
            return FakeResp(action[0], fail_after=action[1])
        return FakeResp(action)

    @property
    def urls(self) -> list[str]:
        return [u for u, _t in self.calls]


@contextlib.contextmanager
def fake_net(routes: dict):
    transport = FakeTransport(routes)
    old = (mod._open_url, mod._open_url_no_redirect, mod._EMIT_INTERVAL)
    mod._open_url = mod._open_url_no_redirect = transport
    mod._EMIT_INTERVAL = 0.0
    try:
        yield transport
    finally:
        (mod._open_url, mod._open_url_no_redirect,
         mod._EMIT_INTERVAL) = old


def http_error(code: int, url: str, headers: dict | None = None):
    hdrs = None
    if headers:
        hdrs = email.message.Message()
        for k, v in headers.items():
            hdrs[k] = v
    return urllib.error.HTTPError(url, code, "dummy", hdrs, None)


def make_target(d: str) -> Path:
    target = Path(d) / "current.exe"
    target.write_bytes(b"OLD-VERSION")
    return target



def test_source_urls_only_github():
    assert mod._GITHUB_HOSTS == frozenset({"github.com"})
    urls = mod._source_urls(DL_URL)
    # 镜像优先、直连最后（大陆直连常超时，不能排前面拖死整条链）
    assert [s for s, _u in urls] == MIRROR_HOSTS + ["direct"], urls
    for (source, url), prefix in zip(urls, MIRRORS):
        assert url == prefix + DL_URL, (source, url)
    assert urls[-1] == ("direct", DL_URL)
    assert mod._source_urls(ATOM_URL)[0][1] == M1 + ATOM_URL
    # 非 GitHub URL 只直连，绝不送镜像
    assert mod._source_urls("https://example.com/a.exe") == [
        ("direct", "https://example.com/a.exe")]
    assert mod._source_urls("http://127.0.0.1:9/releases/latest") == [
        ("direct", "http://127.0.0.1:9/releases/latest")]
    assert mod._source_urls(M1 + DL_URL) == [("direct", M1 + DL_URL)]



def test_redirect_latest_tag():
    # 镜像+manifest 全失败后才直连 releases/latest 不跟随重定向，
    # 从 Location 拿 tag
    routes = {**mirror_atom_failures(), **manifest_failures(),
              LATEST_URL: ("redirect", TAG_URL)}
    with fake_net(routes) as net:
        check = mod.check_latest(CURRENT)
        assert check["status"] == "update", check
        assert check["source"] == "direct", check
        assert check["update"]["version"] == "9.9.9", check
        assert check["update"]["notes"] == "", check
        assert check["update"]["expected_sha256"] == "", check
        assert check["update"]["download_url"] == REAL_DL_URL, check
        assert check["update"]["sha256_url"] == REAL_SHA_URL, check
        # 顺序：R2 manifest（5 秒）→ 两镜像 atom（每源 8 秒）→
        # jsDelivr manifest（5 秒）→ 直连重定向（3 秒）
        assert net.calls == [(R2_MANIFEST, 5.0)] + \
            [(m + ATOM_URL, 8.0) for m in MIRRORS] + \
            [(u, 5.0) for u in MANIFESTS] + [(LATEST_URL, 3.0)], net.calls
        assert net.unexpected == [], net.unexpected
    # 已是最新版
    with fake_net(routes):
        check = mod.check_latest("9.9.9")
        assert check == {"status": "latest", "version": "9.9.9",
                         "source": "direct"}, check
    # 重定向以 HTTPError 形态抛出时同样能拿 tag
    routes = {**mirror_atom_failures(), **manifest_failures(),
              LATEST_URL: http_error(302, LATEST_URL, {"Location": TAG_URL})}
    with fake_net(routes):
        check = mod.check_latest(CURRENT)
        assert check["status"] == "update", check
        assert check["update"]["version"] == "9.9.9", check


def test_atom_parse_and_asset_urls():
    version, title, notes = mod.parse_atom_latest(atom_xml(
        content="<p>修复 &amp; 优化</p><ul><li>一</li><li>二</li></ul>"))
    assert version == "9.9.9" and title == "JOVQO v9.9.9", (version, title)
    assert "修复 & 优化" in notes and "一" in notes and "二" in notes, notes
    assert "<p>" not in notes and "&amp;" not in notes, notes
    assert mod._asset_urls("9.9.9") == (REAL_DL_URL, REAL_SHA_URL)
    for raw, kind in ((b'<feed xmlns="http://www.w3.org/2005/Atom"></feed>',
                       "no_entries"),
                      (b"not xml", "bad_atom")):
        try:
            mod.parse_atom_latest(raw)
        except mod._BadPayload as e:
            assert e.kind == kind, (raw, e.kind)
        else:
            raise AssertionError(f"expected _BadPayload({kind}) for {raw!r}")



def test_mirror_atom_first_and_direct_atom_fallback():
    # R2 manifest 失败后第一个镜像 atom 成功即用，根本不碰直连
    routes = {R2_MANIFEST: urllib.error.URLError("blocked"),
              M1 + ATOM_URL: atom_xml()}
    with fake_net(routes) as net:
        check = mod.check_latest(CURRENT)
        assert check["status"] == "update", check
        assert check["source"] == "gh-proxy.com", check
        assert check["update"]["notes"] == "dummy notes", check
        assert net.calls == [(R2_MANIFEST, 5.0), (M1 + ATOM_URL, 8.0)], \
            net.calls
    # 镜像+manifest 全失败 + 直连 latest 返回 200 无重定向（拿不到
    # tag）→ 直连 atom 最后兜底（3 秒）
    routes = {**mirror_atom_failures(), **manifest_failures(),
              LATEST_URL: b"<html>no redirect</html>",
              ATOM_URL: atom_xml()}
    with fake_net(routes) as net:
        check = mod.check_latest(CURRENT)
        assert check["status"] == "update", check
        assert check["source"] == "direct", check
        assert check["update"]["notes"] == "dummy notes", check
        assert net.calls[-2:] == [(LATEST_URL, 3.0), (ATOM_URL, 3.0)], net.calls



def test_mirror_first_check_download_verify():
    routes = {
        R2_MANIFEST: urllib.error.URLError("blocked"),
        R2_SHA_URL: urllib.error.URLError("blocked"),
        R2_DL_URL: urllib.error.URLError("blocked"),
        M1 + ATOM_URL: atom_xml(content="<p>mirror notes</p>"),
        M1 + REAL_SHA_URL: f"{GOOD_SHA}  {EXE}\n".encode(),
        M1 + REAL_DL_URL: (PAYLOAD, 300_000),   # 第一镜像下载中途中断
        M2 + REAL_DL_URL: PAYLOAD,              # 第二镜像重下成功
    }
    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        check = mod.check_latest(CURRENT)
        assert check["status"] == "update", check
        assert check["source"] == "gh-proxy.com", check
        assert check["update"]["expected_sha256"] == "", check
        assert check["update"]["notes"] == "mirror notes", check
        assert check["update"]["download_url"] == REAL_DL_URL, check
        assert check["update"]["sha256_url"] == REAL_SHA_URL, check
        assert net.calls == [(R2_MANIFEST, 5.0), (M1 + ATOM_URL, 8.0)], \
            net.calls
        info = mod.UpdateInfo(**check["update"])
        events = []
        result = mod.apply_update(info, target, CURRENT, confirmed=True,
                                  mode="direct", progress=events.append)
        assert result["status"] == "updated", result
        assert result["source"] == "gh-proxy.org", result
        assert target.read_bytes() == PAYLOAD
        assert Path(result["backup"]).read_bytes() == b"OLD-VERSION"
        assert net.unexpected == [], net.unexpected
        # 全程没碰直连：exe 先试 R2（失败）→第一→第二镜像
        exe_calls = [u for u in net.urls if u.endswith(EXE)]
        assert exe_calls == [R2_DL_URL, M1 + REAL_DL_URL,
                             M2 + REAL_DL_URL], exe_calls
        assert REAL_DL_URL not in net.urls and REAL_SHA_URL not in net.urls
        # 换源时 downloaded 归零重发，最终 100%
        dl = [e["downloaded"] for e in events if e["stage"] == "downloading"]
        assert any(v > 0 for v in dl), dl
        first_positive = next(i for i, v in enumerate(dl) if v > 0)
        assert 0 in dl[first_positive:], dl
        assert dl[-1] == len(PAYLOAD), dl


def test_direct_last_with_short_timeout():
    # 镜像全失败才轮到直连，且 .sha256/下载直连源超时都压到 3 秒
    info = mod.UpdateInfo("9.9.9", DL_URL, SHA_URL)
    routes = {m + SHA_URL: urllib.error.URLError("blocked") for m in MIRRORS}
    routes[SHA_URL] = f"{GOOD_SHA}  {EXE}\n".encode()
    routes.update({m + DL_URL: urllib.error.URLError("blocked")
                   for m in MIRRORS})
    routes[DL_URL] = PAYLOAD
    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        result = mod.apply_update(info, target, CURRENT, confirmed=True,
                                  mode="direct")
        assert result["status"] == "updated", result
        assert result["source"] == "direct", result
        assert target.read_bytes() == PAYLOAD
        assert net.urls == [m + SHA_URL for m in MIRRORS] + [SHA_URL] + \
            [m + DL_URL for m in MIRRORS] + [DL_URL], net.urls
        timeouts = dict(net.calls)
        assert timeouts[SHA_URL] == 3.0, net.calls   # sha 直连 3 秒
        assert timeouts[DL_URL] == 3.0, net.calls    # 下载直连 stall 3 秒
        assert timeouts[M1 + SHA_URL] == 15.0, net.calls
        assert timeouts[M1 + DL_URL] == 30.0, net.calls


def test_dummy_releases_api_json_compat():
    # releases_api 注入仍走旧 JSON 解析路径（本地 dummy 演练），
    # 非 github.com 地址只直连、不送镜像
    with fake_net({DUMMY_API: release_json(digest=True)}) as net:
        check = mod.check_latest(CURRENT, releases_api=DUMMY_API)
        assert check["status"] == "update", check
        assert check["source"] == "direct", check
        assert check["update"]["expected_sha256"] == GOOD_SHA, check
        assert check["update"]["download_url"] == DL_URL, check
        assert net.urls == [DUMMY_API], net.urls
    with fake_net({DUMMY_API: http_error(404, DUMMY_API)}):
        check = mod.check_latest(CURRENT, releases_api=DUMMY_API)
        assert check["status"] == "no_release", check



def test_mirror_wrong_sha256_refused():
    # 无 digest：镜像给错 .sha256 → 校验失败拒绝，不换源继续试、不安装
    info = mod.UpdateInfo("9.9.9", DL_URL, SHA_URL)
    routes = {
        M1 + SHA_URL: f"{WRONG_SHA}  {EXE}\n".encode(),
        M1 + DL_URL: PAYLOAD,
    }
    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        result = mod.apply_update(info, target, CURRENT, confirmed=True,
                                  mode="direct")
        assert result["status"] == "refused", result
        assert result["reason"] == "checksum_failed", result
        assert target.read_bytes() == b"OLD-VERSION"
        assert not list(Path(d).glob("*-update.exe")), "残留未删"
        assert not any(u.startswith(M2) for u in net.urls), net.urls
        assert DL_URL not in net.urls and SHA_URL not in net.urls, net.urls
    # 有 digest 且 .sha256 与 digest 一致、但镜像 exe 被篡改 → 同样拒绝
    info = mod.UpdateInfo("9.9.9", DL_URL, SHA_URL, "", GOOD_SHA)
    routes = {
        M1 + SHA_URL: f"{GOOD_SHA}  {EXE}\n".encode(),
        M1 + DL_URL: b"tampered-payload",
    }
    with fake_net(routes), tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        result = mod.apply_update(info, target, CURRENT, confirmed=True,
                                  mode="direct")
        assert result["status"] == "refused", result
        assert result["reason"] == "checksum_failed", result
        assert target.read_bytes() == b"OLD-VERSION"
        assert not list(Path(d).glob("*-update.exe")), "残留未删"



def test_digest_sha_file_mismatch_refused():
    # .sha256 文件内容与 Release digest 不一致 → 拒绝，且根本不下载 exe
    info = mod.UpdateInfo("9.9.9", DL_URL, SHA_URL, "", GOOD_SHA)
    routes = {M1 + SHA_URL: f"{WRONG_SHA}  {EXE}\n".encode()}
    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        result = mod.apply_update(info, target, CURRENT, confirmed=True,
                                  mode="direct")
        assert result["status"] == "refused", result
        assert result["reason"] == "checksum_failed", result
        assert result["detail"] == "digest_mismatch", result
        assert target.read_bytes() == b"OLD-VERSION"
        assert not any(u.endswith(EXE) for u in net.urls), net.urls
        assert net.unexpected == [], net.unexpected



def test_all_sources_fail_check_error_and_no_release():
    routes = {
        M1 + ATOM_URL: urllib.error.URLError("blocked"),
        M2 + ATOM_URL: http_error(500, M2 + ATOM_URL),
        MANIFEST_JSDELIVR: TimeoutError("timed out"),
        MANIFEST_PAGES: http_error(403, MANIFEST_PAGES),
        LATEST_URL: http_error(403, LATEST_URL),
        ATOM_URL: urllib.error.URLError("blocked"),
    }
    with fake_net(routes) as net:
        result = mod.check_latest(CURRENT)
        assert result["status"] == "error", result
        for fragment in ("r2-manifest:http_403",
                         "gh-proxy.com:URLError", "gh-proxy.org:http_500",
                         "cdn.jsdelivr.net:TimeoutError",
                         "direct-redirect:http_403",
                         "direct-atom:URLError"):
            assert fragment in result["detail"], result
        # R2 在前、镜像次之、jsDelivr 居中、直连两处在最后
        assert net.urls == [R2_MANIFEST] + \
            [m + ATOM_URL for m in MIRRORS] + MANIFESTS + \
            [LATEST_URL, ATOM_URL], net.urls
    routes = {u: http_error(404, u) for u in (
        [R2_MANIFEST] + [m + ATOM_URL for m in MIRRORS] + MANIFESTS +
        [LATEST_URL, ATOM_URL])}
    with fake_net(routes):
        result = mod.check_latest(CURRENT)
        assert result["status"] == "no_release", result


def test_check_cancelled_no_network():
    cancel = threading.Event()
    cancel.set()
    with fake_net({}) as net:
        result = mod.check_latest(CURRENT, cancel_event=cancel)
        assert result["status"] == "cancelled", result
        assert net.calls == [], net.calls



def test_cancel_does_not_switch_source():
    info = mod.UpdateInfo("9.9.9", DL_URL, SHA_URL)
    routes = {
        M1 + SHA_URL: f"{GOOD_SHA}  {EXE}\n".encode(),
        M1 + DL_URL: PAYLOAD,
    }
    cancel = threading.Event()

    def progress(ev):
        if ev["stage"] == "downloading" and ev["downloaded"] > 0:
            cancel.set()

    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        target = make_target(d)
        result = mod.apply_update(info, target, CURRENT, confirmed=True,
                                  mode="direct", progress=progress,
                                  cancel_event=cancel)
        assert result["status"] == "cancelled", result
        assert target.read_bytes() == b"OLD-VERSION"
        assert not list(Path(d).glob("*-update.exe")), "残留未删"
        assert not any(u.startswith(M2) for u in net.urls), net.urls
        assert DL_URL not in net.urls, net.urls


def test_bad_digest_refused_and_missing_digest_ok():
    data = json.loads(release_json(digest=True))
    data["assets"][0]["digest"] = "sha256:not-hex"
    info, reason = mod.parse_release_detailed(data, CURRENT)
    assert info is None and reason == "bad_digest", (info, reason)
    data = json.loads(release_json(digest=False))
    info, reason = mod.parse_release_detailed(data, CURRENT)
    assert reason == "ok" and info.expected_sha256 == "", (info, reason)



def test_mirror_chain_and_no_proxy_regression():
    # 静态回归（2026-12-23 大陆无 VPN 更新不了）：镜像链为内容复核
    # 返回合法 atom 的两家、停放页/网站 UI/超时的候选镜像与已死
    # 旧镜像不许回来、manifest 兜底两源与 5 秒上限、两处 opener
    # 都显式禁系统代理、不许用会吃系统代理的默认 urlopen、镜像排
    # 在直连前、直连 3 秒。
    src = _OTA_PATH.read_text(encoding="utf-8")
    assert mod.MIRROR_PREFIXES == tuple(
        f"https://{h}/" for h in MIRROR_HOSTS), mod.MIRROR_PREFIXES
    for dead in ("gh.llkk.cc", "gh.idayer.com", "ghproxy.vip",
                 "gh" + "fast"):
        assert dead not in src, f"已删镜像不许回来: {dead}"
    assert mod.MANIFEST_URLS == (MANIFEST_JSDELIVR,), mod.MANIFEST_URLS
    assert mod.R2_MANIFEST_URL == R2_MANIFEST, mod.R2_MANIFEST_URL
    assert mod.R2_OTA_BASE == "https://jovqo.pages.dev/ota"
    assert mod._CHECK_MANIFEST_TIMEOUT == 5.0
    assert src.count("ProxyHandler({})") >= 2, "两处 opener 都要禁代理"
    assert "urlopen" not in src, "默认 urlopen 会吃系统代理残留"
    assert mod._DIRECT_TIMEOUT == 3.0
    assert mod._CHECK_DIRECT_TIMEOUT == 3.0
    assert mod._CHECK_MIRROR_TIMEOUT <= 8.0
    names = [s for s, _u in mod._source_urls(DL_URL)]
    assert names.index("gh-proxy.com") < names.index("direct"), names
    assert names[-1] == "direct", names


def test_openers_ignore_system_proxy():
    # 功能回归：系统/环境代理指向死端口时，两个 opener 仍直连成功。
    # 把 getproxies 钉成死代理——默认 opener 会吃它而失败，
    # ProxyHandler({}) 不查它。本地回环服务器，不联网。
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "/ok")
                self.end_headers()
            else:
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    old_getproxies = urllib.request.getproxies
    old_env = {k: os.environ.get(k) for k in ("http_proxy", "https_proxy")}
    urllib.request.getproxies = lambda: {"http": "http://127.0.0.1:9",
                                         "https": "http://127.0.0.1:9"}
    os.environ["http_proxy"] = os.environ["https_proxy"] = "http://127.0.0.1:9"
    try:
        with mod._open_url(base + "/ok", 5.0) as resp:
            assert resp.read() == b"ok"
        with mod._open_url_no_redirect(base + "/redir", 5.0) as resp:
            assert (getattr(resp, "status", None)
                    or getattr(resp, "code", None)) == 302
    finally:
        urllib.request.getproxies = old_getproxies
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        server.shutdown()
        server.server_close()


def test_manifest_fallback_check_and_download_unchanged():
    # R2 manifest + 镜像 atom 全失败 → jsDelivr manifest 拿版本号
    # （5 秒），下载 URL 按固定资产名拼 GitHub 地址，下载仍先试
    # R2 files、失败后镜像兜底。
    routes = {R2_MANIFEST: urllib.error.URLError("blocked"),
              R2_SHA_URL: urllib.error.URLError("blocked"),
              R2_DL_URL: urllib.error.URLError("blocked"),
              **mirror_atom_failures(),
              MANIFEST_JSDELIVR: json.dumps({"version": "9.9.9"}).encode(),
              M1 + REAL_SHA_URL: f"{GOOD_SHA}  {EXE}\n".encode(),
              M1 + REAL_DL_URL: PAYLOAD}
    with fake_net(routes) as net, tempfile.TemporaryDirectory() as d:
        check = mod.check_latest(CURRENT)
        assert check["status"] == "update", check
        assert check["source"] == "cdn.jsdelivr.net", check
        assert check["update"]["version"] == "9.9.9", check
        assert check["update"]["notes"] == "", check
        assert check["update"]["expected_sha256"] == "", check
        assert check["update"]["download_url"] == REAL_DL_URL, check
        assert check["update"]["sha256_url"] == REAL_SHA_URL, check
        # 顺序：R2 manifest（5 秒）→ 两镜像 atom（8 秒）→ jsDelivr
        # manifest（5 秒）即止，不碰直连
        assert net.calls == [(R2_MANIFEST, 5.0)] + \
            [(m + ATOM_URL, 8.0) for m in MIRRORS] + \
            [(MANIFEST_JSDELIVR, 5.0)], net.calls
        target = make_target(d)
        result = mod.apply_update(mod.UpdateInfo(**check["update"]),
                                  target, CURRENT, confirmed=True,
                                  mode="direct")
        assert result["status"] == "updated", result
        assert result["source"] == "gh-proxy.com", result
        assert target.read_bytes() == PAYLOAD
        assert net.unexpected == [], net.unexpected
    # manifest 版本不比当前新 → latest，不误报更新
    with fake_net(routes):
        check = mod.check_latest("9.9.9")
        assert check == {"status": "latest", "version": "9.9.9",
                         "source": "cdn.jsdelivr.net"}, check
    # R2 旧版 version-only manifest 不合格 → 镜像全失败 → jsDelivr
    # 坏内容 → 直连重定向兜底（R2 全字段才算 R2 答案）
    routes = {R2_MANIFEST: json.dumps({"version": "9.9.9"}).encode(),
              **mirror_atom_failures(),
              MANIFEST_JSDELIVR: b"not json",
              LATEST_URL: ("redirect", TAG_URL)}
    with fake_net(routes) as net:
        check = mod.check_latest(CURRENT)
        assert check["status"] == "update", check
        assert check["source"] == "direct", check
        assert check["update"]["download_url"] == REAL_DL_URL, check
        assert net.calls == [(R2_MANIFEST, 5.0)] + \
            [(m + ATOM_URL, 8.0) for m in MIRRORS] + \
            [(MANIFEST_JSDELIVR, 5.0), (LATEST_URL, 3.0)], net.calls
    # manifest 解析：合法版本号通过，坏内容一律 bad_manifest 换源
    assert mod.parse_manifest_version(b'{"version": "9.9.9"}') == "9.9.9"
    for raw in (b"not json", b"{}", b'{"version": "latest"}',
                b'{"version": 999}', b'{"version": ""}', b'["9.9.9"]'):
        try:
            mod.parse_manifest_version(raw)
        except mod._BadPayload as e:
            assert e.kind == "bad_manifest", (raw, e.kind)
        else:
            raise AssertionError(f"expected bad_manifest for {raw!r}")


def test_version():
    repo_root = ROOT.parent if IS_VPN else ROOT
    manifest = json.loads((repo_root / "ota.json").read_text(
        encoding="utf-8"))
    assert manifest == {"version": CURRENT}, manifest
    if IS_VPN:
        models = (ROOT / "core/models.py").read_text(encoding="utf-8")
        assert 'APP_VERSION = "4.2.4"' in models
        vinfo = (ROOT / "build/version_info.txt").read_text(encoding="utf-8")
        assert "4.2.4" in vinfo and "(4, 2, 4, 0)" in vinfo
        assert "4.2.3" not in vinfo
    else:
        app = (ROOT / "app.py").read_text(encoding="utf-8")
        assert 'VERSION = "1.0.6"' in app
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        assert 'id="ver">1.0.6<' in html
        yml = (ROOT / ".github/workflows/release.yml").read_text(
            encoding="utf-8")
        assert "v1.0.6" in yml and "1.0.5" not in yml


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    for name, fn in tests:
        fn()
        print("PASS", name)
    print(f"ALL PASS ({len(tests)} tests)")
