"""JOVQO OTA dummy 测试（假传输层，不联网、不打包）。

覆盖：不用 GitHub REST API 的检查路径（直连 releases/latest 重定向拿
tag、直连失败→镜像 releases.atom、坏重定向→镜像 atom、atom 解析、
资产 URL 拼接）、来源链顺序与仅 github.com URL 加镜像前缀、镜像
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
import sys
import tempfile
import threading
import urllib.error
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
CURRENT = "4.2.4" if IS_VPN else "1.0.3"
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
M1, M2, M3 = mod.MIRROR_PREFIXES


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
    assert [s for s, _u in urls] == [
        "direct", "gh-proxy.com", "gh-proxy.org", "ghfast.top"], urls
    assert urls[0][1] == DL_URL
    assert urls[1][1] == "https://gh-proxy.com/" + DL_URL
    assert urls[2][1] == "https://gh-proxy.org/" + DL_URL
    assert urls[3][1] == "https://ghfast.top/" + DL_URL
    assert mod._source_urls(ATOM_URL)[1][1] == M1 + ATOM_URL
    # 非 GitHub URL 只直连，绝不送镜像
    assert mod._source_urls("https://example.com/a.exe") == [
        ("direct", "https://example.com/a.exe")]
    assert mod._source_urls("http://127.0.0.1:9/releases/latest") == [
        ("direct", "http://127.0.0.1:9/releases/latest")]
    assert mod._source_urls(M1 + DL_URL) == [("direct", M1 + DL_URL)]


def test_redirect_latest_tag():
    # 直连 releases/latest 不跟随重定向，从 Location 拿 tag（响应对象形态）
    with fake_net({LATEST_URL: ("redirect", TAG_URL)}) as net:
        check = mod.check_latest(CURRENT)
        assert check["status"] == "update", check
        assert check["source"] == "direct", check
        assert check["update"]["version"] == "9.9.9", check
        assert check["update"]["notes"] == "", check
        assert check["update"]["expected_sha256"] == "", check
        assert check["update"]["download_url"] == REAL_DL_URL, check
        assert check["update"]["sha256_url"] == REAL_SHA_URL, check
        assert net.calls == [(LATEST_URL, 8.0)], net.calls  # 直连短超时
        assert net.unexpected == [], net.unexpected
    # 已是最新版
    with fake_net({LATEST_URL: ("redirect", TAG_URL)}):
        check = mod.check_latest("9.9.9")
        assert check == {"status": "latest", "version": "9.9.9",
                         "source": "direct"}, check
    # 重定向以 HTTPError 形态抛出时同样能拿 tag
    routes = {LATEST_URL: http_error(302, LATEST_URL, {"Location": TAG_URL})}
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


def test_bad_redirect_falls_to_mirror_atom():
    # 直连 latest 返回 200 无重定向（拿不到 tag）→ 镜像 atom 拿 tag
    routes = {LATEST_URL: b"<html>no redirect</html>",
              M1 + ATOM_URL: atom_xml()}
    with fake_net(routes) as net:
        check = mod.check_latest(CURRENT)
        assert check["status"] == "update", check
        assert check["source"] == "gh-proxy.com", check
        assert check["update"]["notes"] == "dummy notes", check
        assert net.urls == [LATEST_URL, M1 + ATOM_URL], net.urls


def test_direct_fail_mirror_check_download_verify():
    routes = {
        LATEST_URL: urllib.error.URLError("blocked"),  # 直连重定向失败
        M1 + ATOM_URL: atom_xml(content="<p>mirror notes</p>"),
        REAL_SHA_URL: urllib.error.URLError("blocked"),  # 直连校验文件失败
        M1 + REAL_SHA_URL: f"{GOOD_SHA}  {EXE}\n".encode(),
        REAL_DL_URL: (PAYLOAD, 300_000),                 # 直连下载中途中断
        M1 + REAL_DL_URL: PAYLOAD,                       # 镜像重下成功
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
        assert net.calls[0] == (LATEST_URL, 8.0), net.calls  # 直连短超时
        assert net.calls[1][0] == M1 + ATOM_URL, net.calls
        info = mod.UpdateInfo(**check["update"])
        events = []
        result = mod.apply_update(info, target, CURRENT, confirmed=True,
                                  mode="direct", progress=events.append)
        assert result["status"] == "updated", result
        assert result["source"] == "gh-proxy.com", result
        assert target.read_bytes() == PAYLOAD
        assert Path(result["backup"]).read_bytes() == b"OLD-VERSION"
        assert net.unexpected == [], net.unexpected
        # exe 只试了直连→第一个镜像，没有继续乱试
        exe_calls = [u for u in net.urls if u.endswith(EXE)]
        assert exe_calls == [REAL_DL_URL, M1 + REAL_DL_URL], exe_calls
        # 换源时 downloaded 归零重发，最终 100%
        dl = [e["downloaded"] for e in events if e["stage"] == "downloading"]
        assert any(v > 0 for v in dl), dl
        first_positive = next(i for i, v in enumerate(dl) if v > 0)
        assert 0 in dl[first_positive:], dl
        assert dl[-1] == len(PAYLOAD), dl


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
        SHA_URL: urllib.error.URLError("blocked"),
        M1 + SHA_URL: f"{WRONG_SHA}  {EXE}\n".encode(),
        DL_URL: urllib.error.URLError("blocked"),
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
    # 有 digest 且 .sha256 与 digest 一致、但镜像 exe 被篡改 → 同样拒绝
    info = mod.UpdateInfo("9.9.9", DL_URL, SHA_URL, "", GOOD_SHA)
    routes = {
        SHA_URL: f"{GOOD_SHA}  {EXE}\n".encode(),
        DL_URL: urllib.error.URLError("blocked"),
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
    routes = {
        SHA_URL: urllib.error.URLError("blocked"),
        M1 + SHA_URL: f"{WRONG_SHA}  {EXE}\n".encode(),
    }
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
        LATEST_URL: http_error(403, LATEST_URL),
        M1 + ATOM_URL: urllib.error.URLError("blocked"),
        M2 + ATOM_URL: http_error(500, M2 + ATOM_URL),
        M3 + ATOM_URL: TimeoutError("timed out"),
        ATOM_URL: urllib.error.URLError("blocked"),
    }
    with fake_net(routes) as net:
        result = mod.check_latest(CURRENT)
        assert result["status"] == "error", result
        for fragment in ("direct-redirect:http_403", "gh-proxy.com:URLError",
                         "gh-proxy.org:http_500", "ghfast.top:TimeoutError",
                         "direct-atom:URLError"):
            assert fragment in result["detail"], result
        assert net.urls == [LATEST_URL, M1 + ATOM_URL, M2 + ATOM_URL,
                            M3 + ATOM_URL, ATOM_URL], net.urls
    routes = {u: http_error(404, u) for u in (
        LATEST_URL, M1 + ATOM_URL, M2 + ATOM_URL, M3 + ATOM_URL, ATOM_URL)}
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
        SHA_URL: f"{GOOD_SHA}  {EXE}\n".encode(),
        DL_URL: PAYLOAD,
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
        assert not any(u.startswith(M1) for u in net.urls), net.urls


def test_bad_digest_refused_and_missing_digest_ok():
    data = json.loads(release_json(digest=True))
    data["assets"][0]["digest"] = "sha256:not-hex"
    info, reason = mod.parse_release_detailed(data, CURRENT)
    assert info is None and reason == "bad_digest", (info, reason)
    data = json.loads(release_json(digest=False))
    info, reason = mod.parse_release_detailed(data, CURRENT)
    assert reason == "ok" and info.expected_sha256 == "", (info, reason)


def test_version():
    if IS_VPN:
        models = (ROOT / "core/models.py").read_text(encoding="utf-8")
        assert 'APP_VERSION = "4.2.4"' in models
        vinfo = (ROOT / "build/version_info.txt").read_text(encoding="utf-8")
        assert "4.2.4" in vinfo and "(4, 2, 4, 0)" in vinfo
        assert "4.2.3" not in vinfo
    else:
        app = (ROOT / "app.py").read_text(encoding="utf-8")
        assert 'VERSION = "1.0.3"' in app
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        assert 'id="ver">1.0.3<' in html


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    for name, fn in tests:
        fn()
        print("PASS", name)
    print(f"ALL PASS ({len(tests)} tests)")
